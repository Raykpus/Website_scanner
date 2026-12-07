import pytest

from main import (
    normalize_url,
    validate_scan_url,
    resolve_and_validate_host,
    PinnedNetworkBackend,
)


def test_adds_https_scheme():
    assert normalize_url("example.com") == "https://example.com/"


def test_rejects_unsupported_scheme():
    with pytest.raises(ValueError):
        normalize_url("ftp://example.com")


def test_rejects_embedded_credentials():
    with pytest.raises(ValueError):
        normalize_url("https://user:pass@example.com")


def test_rejects_invalid_hostname():
    with pytest.raises(ValueError):
        validate_scan_url(normalize_url("not-a-url"))


def test_accepts_valid_https_url():
    url = normalize_url("https://example.com")
    assert validate_scan_url(url) == url


def test_accepts_valid_http_url():
    url = normalize_url("http://example.com")
    assert validate_scan_url(url) == url


def test_rejects_missing_hostname():
    with pytest.raises(ValueError):
        normalize_url("https://")


def test_rejects_empty_url():
    with pytest.raises(ValueError):
        normalize_url("")


def test_blocks_private_ip():
    with pytest.raises(ValueError):
        resolve_and_validate_host("127.0.0.1")


def test_transport_uses_pinned_ip():
    backend = PinnedNetworkBackend("93.184.216.34")
    captured = {}

    class FakeBackend:
        def connect_tcp(self, **kwargs):
            captured.update(kwargs)
            return "connected"

    backend.backend = FakeBackend()

    result = backend.connect_tcp(
        host="attacker.example",
        port=443,
    )

    assert result == "connected"
    assert captured["host"] == "93.184.216.34"
    assert captured["host"] != "attacker.example"
