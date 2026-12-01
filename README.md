# Website Security Scanner — V1 prototype

## Included
- URL validation (HTTP/HTTPS only; rejects embedded credentials).
- DNS A, AAAA, MX, NS and TXT lookups.
- Public-IP validation; rejects loopback, private, link-local, reserved and other non-global addresses.
- HTTPS availability and TLS certificate validation/expiry evidence.
- HTTP response inspection and manual redirect handling (maximum five).
- Re-validates every redirect destination before requesting it.
- Six HTTP security-header checks.
- Request/DNS/TLS timeouts and JSON results with PASS/WARNING/FAIL/ERROR.

## Setup (Windows / Visual Studio Code terminal)
```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
py -m pip install -r requirements.txt
uvicorn app.main:app --reload
```
If PowerShell blocks activation, use `py -m pip install -r requirements.txt` directly,
then run `py -m uvicorn app.main:app --reload`.

Open `http://127.0.0.1:8000/docs`, choose `POST /api/v1/scan`, and submit:
```json
{"url": "https://example.com"}
```

## Important security limitation before production
This prototype resolves and validates public DNS answers before each request and validates
redirect targets. However, HTTPX performs its own DNS resolution when connecting. A hostile
DNS server could theoretically change an answer between validation and connection
(DNS rebinding / time-of-check-to-time-of-use). Production deployment should pin the
validated IP address at the transport/socket layer while preserving the original Host header
and TLS SNI, and should run behind outbound network controls that deny private, loopback,
link-local and cloud-metadata ranges. Do not expose this prototype as a public scanning
service without authentication, rate limiting, concurrency limits, logging, and that
transport-level IP pinning.

## Not yet included
- DNS pinning / rebinding-resistant transport.
- MX/NS/TXT security interpretation (records are retrieved, not scored).
- Advanced TLS policy grading, cipher-suite policy scoring and certificate-chain reporting.
- Rate limiting, authentication, persistent scan history and background jobs.
- Comprehensive automated tests and production deployment configuration.

This is a working prototype, not a penetration-testing tool or a guarantee that a website is secure.
Only scan websites you own or are authorized to assess.
