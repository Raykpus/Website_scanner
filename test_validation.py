import pytest

from app.main import normalize_url, validate_scan_url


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
