import pytest

from src.scanner import HTTPSScanner


def test_url_normalization():
    scanner = HTTPSScanner()

    assert (
        scanner._normalize_url("example.com")
        == "https://example.com"
    )

    assert (
        scanner._normalize_url("https://example.com")
        == "https://example.com"
    )


def test_empty_url_is_rejected():
    scanner = HTTPSScanner()

    with pytest.raises(ValueError):
        scanner._normalize_url("")


def test_http_target_is_rejected():
    scanner = HTTPSScanner()

    with pytest.raises(ValueError):
        scanner.scan("http://example.com")


def test_invalid_url_is_rejected():
    scanner = HTTPSScanner()

    with pytest.raises(ValueError):
        scanner.scan("https://")