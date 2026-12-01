from app.main import normalize_url
import pytest

def test_adds_https_scheme():
    assert normalize_url("example.com") == "https://example.com/"

def test_rejects_unsupported_scheme():
    with pytest.raises(ValueError):
        normalize_url("ftp://example.com")

def test_rejects_embedded_credentials():
    with pytest.raises(ValueError):
        normalize_url("https://user:pass@example.com")
