from __future__ import annotations

import ipaddress
import socket
import ssl
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urljoin, urlsplit, urlunsplit
import re
import dns.resolver
import httpx
import httpcore
from fastapi import (
    FastAPI,
    HTTPException,
    Depends,
    Header,
    Request
)
import os
import secrets
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address
from pydantic import BaseModel, Field, HttpUrl

app = FastAPI(title="Website Security Scanner", version="1.0.0")
limiter = Limiter(
    key_func=get_remote_address,
    storage_uri=os.getenv(
        "SCANNER_RATE_LIMIT_STORAGE_URI",
        "memory://"
    ),
    headers_enabled=True
)

app.state.limiter = limiter

app.add_exception_handler(
    RateLimitExceeded,
    _rate_limit_exceeded_handler
)
def require_api_key(
    x_api_key: str | None = Header(default=None, alias="X-API-Key")
):
    configured_key = os.getenv("SCANNER_API_KEY")

    if not configured_key:
        raise HTTPException(
            status_code=503,
            detail="API authentication is not configured."
        )

    if not x_api_key or not secrets.compare_digest(
        x_api_key,
        configured_key
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid or missing API key."
        )

    return True
TIMEOUT_SECONDS = 8.0
MAX_REDIRECTS = 5
USER_AGENT = "WebsiteSecurityScanner/1.0"
class PinnedNetworkBackend(httpcore.NetworkBackend):
    """Connect only to an IP address already validated by the scanner."""

    def __init__(self, pinned_ip: str):
        self.pinned_ip = str(ipaddress.ip_address(pinned_ip))
        self.backend = httpcore.SyncBackend()

    def connect_tcp(
        self,
        host,
        port,
        timeout=None,
        local_address=None,
        socket_options=None,
    ):
        return self.backend.connect_tcp(
            host=self.pinned_ip,
            port=port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )

    def connect_unix_socket(
        self,
        path,
        timeout=None,
        socket_options=None,
    ):
        raise OSError("Unix socket connections are disabled.")

    def sleep(self, seconds):
        return self.backend.sleep(seconds)


class PinnedHTTPTransport(httpx.BaseTransport):
    """HTTP transport that connects only to a validated IP address."""

    def __init__(self, pinned_ip: str):
        self.pool = httpcore.ConnectionPool(
            ssl_context=ssl.create_default_context(),
            network_backend=PinnedNetworkBackend(pinned_ip),
            retries=0,
        )

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        core_request = httpcore.Request(
            method=request.method,
            url=httpcore.URL(
                scheme=request.url.raw_scheme,
                host=request.url.raw_host,
                port=request.url.port,
                target=request.url.raw_path,
            ),
            headers=request.headers.raw,
            content=request.stream,
            extensions=request.extensions,
        )

        core_response = self.pool.handle_request(core_request)

        try:
            body = b"".join(core_response.stream)

            return httpx.Response(
                status_code=core_response.status,
                headers=core_response.headers,
                content=body,
                extensions=core_response.extensions,
                request=request,
            )
        finally:
            core_response.stream.close()

    def close(self) -> None:
        self.pool.close()
SECURITY_HEADERS = {
    "Strict-Transport-Security": "Helps enforce HTTPS connections.",
    "Content-Security-Policy": "Helps restrict the sources from which content can load.",
    "X-Content-Type-Options": "Helps prevent MIME-type sniffing.",
    "X-Frame-Options": "Helps reduce clickjacking risk.",
    "Referrer-Policy": "Controls how much referrer information is sent.",
    "Permissions-Policy": "Controls access to selected browser features.",
}


class ScanRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=2048)


def result(name: str, status: str, evidence: Any, explanation: str,
           recommendation: str | None = None) -> dict:
    item = {
        "check_name": name,
        "status": status,
        "evidence": evidence,
        "explanation": explanation,
    }
    if recommendation:
        item["recommended_action"] = recommendation
    return item


def normalize_url(raw: str) -> str:
    raw = raw.strip()
    if not raw:
        raise ValueError("URL is empty.")
    if "://" not in raw:
        raw = "https://" + raw

    parts = urlsplit(raw)
    if parts.scheme.lower() not in {"http", "https"}:
        raise ValueError("Only http:// and https:// URLs are supported.")
    if not parts.hostname:
        raise ValueError("URL must contain a hostname.")
    if parts.username is not None or parts.password is not None:
        raise ValueError("URLs containing usernames or passwords are not allowed.")
    if parts.port is not None and not (1 <= parts.port <= 65535):
        raise ValueError("Port must be between 1 and 65535.")
    if parts.fragment:
        parts = parts._replace(fragment="")
    host = parts.hostname.encode("idna").decode("ascii").lower()
    netloc = f"[{host}]" if ":" in host else host
    if parts.port:
        netloc += f":{parts.port}"
    return urlunsplit((parts.scheme.lower(), netloc, parts.path or "/", parts.query, ""))


def resolve_and_validate_host(host: str) -> list[str]:
    """Resolve host and reject the entire target if any answer is non-public."""
    try:
        literal = ipaddress.ip_address(host)
        addresses = [str(literal)]
    except ValueError:
        addresses = []
        for family in ("A", "AAAA"):
            try:
                answers = dns.resolver.resolve(host, family, lifetime=TIMEOUT_SECONDS)
                addresses.extend(answer.to_text() for answer in answers)
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
                continue
            except Exception as exc:
                raise ValueError(
                    f"DNS {family} lookup failed: {exc}"
                ) from exc

    if not addresses:
        raise ValueError("Hostname did not resolve to an IP address.")

    for address in addresses:
        ip = ipaddress.ip_address(address)
        if not ip.is_global:
            raise ValueError(f"Blocked non-public destination address: {ip}")
    return sorted(set(addresses))


def dns_check(host: str) -> list[dict]:
    output = []
    for record_type in ("A", "AAAA", "MX", "NS", "TXT"):
        try:
            answers = dns.resolver.resolve(host, record_type, lifetime=TIMEOUT_SECONDS)
            values = [answer.to_text() for answer in answers]
            output.append(result(
                f"DNS {record_type}", "PASS", values,
                f"{record_type} records were successfully retrieved."
            ))
        except dns.resolver.NoAnswer:
            output.append(result(
                f"DNS {record_type}", "WARNING", [],
                f"No {record_type} records were returned.",
                f"Confirm whether this domain is expected to publish {record_type} records."
            ))
        except dns.resolver.NXDOMAIN:
            output.append(result(
                f"DNS {record_type}", "FAIL", [],
                "The hostname does not exist in DNS."
            ))
            break
        except Exception as exc:
            output.append(result(
                f"DNS {record_type}", "ERROR", str(exc),
                f"The {record_type} lookup could not be completed."
            ))
    return output


def tls_check(host: str, port: int, addresses: list[str]) -> dict:
    context = ssl.create_default_context()
    last_error = None

    for address in addresses:
        try:
            with socket.create_connection(
                (address, port),
                timeout=TIMEOUT_SECONDS
            ) as raw:

                with context.wrap_socket(
                    raw,
                    server_hostname=host
                ) as secured:

                    cert = secured.getpeercert()
                    not_after = cert.get("notAfter")
                    expiry = None

                    if not_after:
                        expiry_dt = datetime.strptime(
                            not_after,
                            "%b %d %H:%M:%S %Y %Z"
                        ).replace(tzinfo=timezone.utc)

                        expiry = expiry_dt.isoformat()

                    return result(
                        "TLS certificate",
                        "PASS",
                        {
                            "connected_ip": address,
                            "tls_version": secured.version(),
                            "cipher": secured.cipher()[0]
                            if secured.cipher() else None,
                            "expires_at": expiry,
                            "subject": cert.get("subject"),
                            "issuer": cert.get("issuer"),
                        },
                        "TLS connection succeeded using a validated IP address."
                    )

        except Exception as exc:
            last_error = exc

    return result(
        "TLS certificate",
        "FAIL",
        str(last_error),
        "A trusted TLS connection could not be established.",
        "Check the certificate, hostname and TLS configuration."
    )


def scan_target(raw_url: str) -> dict:
    scanned_at = datetime.now(timezone.utc).isoformat()
    checks: list[dict] = []

    try:
        current_url = normalize_url(raw_url)

        # Validate the normalized URL before scanning.
        current_url = validate_scan_url(current_url)

    except ValueError as exc:
        raise ValueError(f"Invalid URL: {exc}") from exc

    checks.append(result(
        "URL validation", "PASS", current_url,
        "The URL uses a supported scheme and has a valid hostname."
    ))

    visited = set()
    response = None
    redirect_chain = []
    final_url = current_url

    try:
        for hop in range(MAX_REDIRECTS + 1):
            if current_url in visited:
                raise ValueError("Redirect loop detected.")
            visited.add(current_url)

            parts = urlsplit(current_url)
            host = parts.hostname
            port = parts.port or (443 if parts.scheme == "https" else 80)

            # Validate every destination, including each redirect target, before requesting it.
            addresses = resolve_and_validate_host(host)
            if hop == 0:
                checks.extend(dns_check(host))

            if parts.scheme == "https" and hop == 0:
                checks.append(tls_check(host, port, addresses))

            last_error = None
            response = None

            for pinned_ip in addresses:
                try:
                    transport = PinnedHTTPTransport(pinned_ip)

                    with httpx.Client(
                         transport=transport,
                         timeout=TIMEOUT_SECONDS,
                         follow_redirects=False,
                         headers={"User-Agent": USER_AGENT},
                         trust_env=False,
                    ) as client:
                         response = client.get(current_url)

                    break

                except (
                    httpcore.NetworkError,
                    httpcore.TimeoutException,
                    httpcore.ProtocolError,
                ) as exc:
                    last_error = exc

            if response is None:
                raise ValueError(
                     f"Connection to validated IP addresses failed: {last_error}"
                )

            final_url = current_url
            if response.status_code in {301, 302, 303, 307, 308}:
                location = response.headers.get("location")
                if not location:
                    raise ValueError("Redirect response did not include a Location header.")
                if hop >= MAX_REDIRECTS:
                    raise ValueError(f"More than {MAX_REDIRECTS} redirects were encountered.")
                next_url = normalize_url(urljoin(current_url, location))
                next_url = validate_scan_url(next_url)
                redirect_chain.append({
                    "from": current_url,
                    "status_code": response.status_code,
                    "to": next_url,
                })
                current_url = next_url
                continue
            break

        checks.append(result(
            "HTTP response and redirects",
            "PASS" if response is not None and response.is_success else "WARNING",
            {
                "status_code": response.status_code if response else None,
                "final_url": final_url,
                "redirects": redirect_chain,
                "resolved_addresses": addresses,
            },
            "The HTTP request completed."
            if response is not None else "No HTTP response was received."
        ))

        if response is not None:
            header_evidence = {}
            for header, purpose in SECURITY_HEADERS.items():
                value = response.headers.get(header)
                header_evidence[header] = value
                if value:
                    checks.append(result(
                        f"Security header: {header}", "PASS", value,
                        purpose
                    ))
                else:
                    checks.append(result(
                        f"Security header: {header}", "WARNING", None,
                        f"{header} was not present in the HTTP response.",
                        f"Consider configuring {header}. {purpose}"
                    ))

        if parts.scheme == "https":
            checks.append(result(
                "HTTPS availability", "PASS", final_url,
                "The target was accessed over HTTPS."
            ))
        else:
            checks.append(result(
                "HTTPS availability", "FAIL", final_url,
                "The target URL uses unencrypted HTTP.",
                "Enable HTTPS and redirect HTTP traffic to HTTPS."
            ))

    except (httpx.TimeoutException, socket.timeout) as exc:
        checks.append(result(
            "HTTP response and redirects", "ERROR", str(exc),
            f"The request exceeded the {TIMEOUT_SECONDS}-second timeout."
        ))
    except Exception as exc:
        checks.append(result(
            "HTTP response and redirects", "FAIL", str(exc),
            "The request was stopped because the destination could not be safely or successfully reached."
        ))

    statuses = [item["status"] for item in checks]
    summary = {
        "total": len(checks),
        "passed": statuses.count("PASS"),
        "warnings": statuses.count("WARNING"),
        "failed": statuses.count("FAIL"),
        "errors": statuses.count("ERROR"),
    }
    overall = "completed"
    if summary["errors"] and not summary["passed"]:
        overall = "failed"
    elif summary["failed"] or summary["warnings"] or summary["errors"]:
        overall = "completed_with_findings"

    return {
        "target": normalize_url(raw_url),
        "scan_status": overall,
        "scanned_at": scanned_at,
        "results": checks,
        "summary": summary,
    }


@app.get("/health")
def health():
    return {"status": "ok", "service": "website-security-scanner", "version": "1.0.0"}

def validate_scan_url(url: str) -> str:

    if not isinstance(url, str) or not url.strip():
        raise ValueError("URL cannot be empty")

    url = url.strip()

    try:
        parsed = urlsplit(url)

        if parsed.port is not None:
            if not 1 <= parsed.port <= 65535:
                raise ValueError("Invalid port")

    except ValueError as exc:
        raise ValueError("Invalid URL format") from exc

    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS URLs are allowed")

    if not parsed.hostname or not parsed.netloc:
        raise ValueError("Invalid URL: hostname is missing")

    if parsed.username or parsed.password:
        raise ValueError("URL credentials are not allowed")

    hostname = parsed.hostname.rstrip(".")

    try:
        ipaddress.ip_address(hostname)

    except ValueError:
        labels = hostname.split(".")

        if len(labels) < 2:
            raise ValueError("Invalid hostname")

        for label in labels:
            if (
                not label
                or len(label) > 63
                or label.startswith("-")
                or label.endswith("-")
                or not all(c.isalnum() or c == "-" for c in label)
            ):
                raise ValueError("Invalid hostname")

    return url
@app.post("/api/v1/scan")
@limiter.limit("10/minute")
@limiter.limit("100/hour")
def scan(
    request: Request,
    scan_request: ScanRequest,
    authenticated: bool = Depends(require_api_key)
):
    try:
        normalized_url = normalize_url(scan_request.url)
        validated_url = validate_scan_url(normalized_url)

        return scan_target(validated_url)

    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc)
        ) from exc
