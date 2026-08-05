import pytest

from app.ioc_normalization import NormalizedIOC, normalize_iocs


def _one(raw: str) -> NormalizedIOC:
    result = normalize_iocs([raw])
    assert len(result) == 1
    return result[0]


@pytest.mark.parametrize(
    ("raw", "expected_type", "expected_value"),
    [
        ("8.8.8.8", "ip", "8.8.8.8"),
        ("2001:db8::1", "ip", "2001:db8::1"),
        ("example.com", "domain", "example.com"),
        ("Sub.Example.CO.UK", "domain", "sub.example.co.uk"),
        ("example.com.", "domain", "example.com"),
        ("https://Example.com/Path?q=1", "url", "https://example.com/Path?q=1"),
        ("http://1.2.3.4:8080/x", "url", "http://1.2.3.4:8080/x"),
        ("User@Example.com", "email", "user@example.com"),
        ("d41d8cd98f00b204e9800998ecf8427e", "hash", "d41d8cd98f00b204e9800998ecf8427e"),
        ("DA39A3EE5E6B4B0D3255BFEF95601890AFD80709", "hash", "da39a3ee5e6b4b0d3255bfef95601890afd80709"),
        ("a" * 64, "hash", "a" * 64),
    ],
)
def test_valid_iocs(raw: str, expected_type: str, expected_value: str) -> None:
    ioc = _one(raw)
    assert ioc.type == expected_type
    assert ioc.value == expected_value
    assert ioc.valid is True


@pytest.mark.parametrize(
    ("raw", "expected_type"),
    [
        ("192.168.1.256", "ip"),
        ("999.999.999.999", "ip"),
        ("not_a_domain", "unknown"),
        ("-bad.example.com", "domain"),
        ("example", "unknown"),
        ("user@", "email"),
        ("@example.com", "email"),
        ("ftp://example.com", "url"),
        ("http://", "url"),
        ("abc123", "unknown"),
        ("", "unknown"),
        ("   ", "unknown"),
    ],
)
def test_invalid_iocs(raw: str, expected_type: str) -> None:
    ioc = _one(raw)
    assert ioc.type == expected_type
    assert ioc.valid is False


def test_whitespace_is_trimmed() -> None:
    ioc = _one("  8.8.8.8  ")
    assert ioc == NormalizedIOC(type="ip", value="8.8.8.8", valid=True)


def test_defanged_iocs_are_refanged() -> None:
    assert _one("example[.]com") == NormalizedIOC("domain", "example.com", True)
    assert _one("hxxps://evil[.]com/x") == NormalizedIOC("url", "https://evil.com/x", True)
    assert _one("user[at]evil[.]com") == NormalizedIOC("email", "user@evil.com", True)


def test_deduplicates_identical_normalized_values() -> None:
    result = normalize_iocs(["8.8.8.8", "8.8.8.8", "  8.8.8.8 "])
    assert result == [NormalizedIOC("ip", "8.8.8.8", True)]


def test_deduplicates_case_insensitively() -> None:
    result = normalize_iocs(["Example.com", "example.COM", "example.com."])
    assert result == [NormalizedIOC("domain", "example.com", True)]


def test_preserves_first_seen_order() -> None:
    result = normalize_iocs(["b.com", "a.com", "b.com"])
    assert [ioc.value for ioc in result] == ["b.com", "a.com"]


def test_mixed_batch() -> None:
    result = normalize_iocs(
        [
            "8.8.8.8",
            "example.com",
            "https://example.com/",
            "user@example.com",
            "d41d8cd98f00b204e9800998ecf8427e",
            "garbage!!",
        ]
    )
    types = [ioc.type for ioc in result]
    assert types == ["ip", "domain", "url", "email", "hash", "unknown"]
    assert [ioc.valid for ioc in result] == [True, True, True, True, True, False]
