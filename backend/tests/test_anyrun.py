import httpx
import pytest

from app.enrichment import AnyRunClient, EnrichmentError, UnsupportedIOCType
from app.enrichment.anyrun import SOURCE


def _client(handler) -> AnyRunClient:
    transport = httpx.MockTransport(handler)
    http_client = httpx.Client(transport=transport)
    return AnyRunClient(api_key="test-key", base_url="https://ti.test/api/v1", client=http_client)


def _summary(**summary) -> dict:
    return {"data": {"summary": summary}}


def test_malicious_lookup_extracts_sandbox_context() -> None:
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["auth"] = request.headers.get("Authorization")
        return httpx.Response(
            200,
            json=_summary(
                threatLevel="malicious",
                malwareFamilies=["RedLine"],
                tags=["stealer", "RedLine"],
                taskCount=12,
                maliciousCount=8,
            ),
        )

    result = _client(handler).enrich("hash", "d41d8cd98f00b204e9800998ecf8427e")

    assert "https://ti.test/api/v1/lookup?" in captured["url"]
    assert "lookupType=hash" in captured["url"]
    assert "query=d41d8cd98f00b204e9800998ecf8427e" in captured["url"]
    assert captured["auth"] == "API-Key test-key"
    assert result.source == SOURCE
    assert result.found is True
    assert result.verdict == "malicious"
    assert result.stats == {"task_count": 12, "malicious_count": 8}
    assert result.tags == ["stealer", "RedLine"]
    assert result.details["malware_families"] == ["RedLine"]
    assert result.details["threat_level"] == "malicious"
    assert result.permalink.startswith("https://intelligence.any.run/analysis/lookup?query=")


@pytest.mark.parametrize(
    ("threat_level", "expected"),
    [
        ("malicious", "malicious"),
        ("suspicious", "suspicious"),
        ("No threats", "harmless"),
        (2, "malicious"),
        (1, "suspicious"),
        (0, "harmless"),
        ("weird", "unknown"),
    ],
)
def test_verdict_mapping(threat_level, expected) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=_summary(threatLevel=threat_level))

    result = _client(handler).enrich("domain", "example.com")
    assert result.verdict == expected


def test_malicious_count_drives_verdict_without_threat_level() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=_summary(maliciousCount=3))

    result = _client(handler).enrich("ip", "8.8.8.8")
    assert result.verdict == "malicious"


def test_empty_summary_is_not_found() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"data": {"summary": {}}})

    result = _client(handler).enrich("url", "http://example.com/")
    assert result.found is False
    assert result.verdict == "unknown"
    assert result.tags == []


def test_not_found_status_returns_empty() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404)

    result = _client(handler).enrich("domain", "does-not-exist.example")
    assert result.found is False
    assert result.verdict == "unknown"


def test_auth_failure_raises() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401)

    with pytest.raises(EnrichmentError, match="authentication"):
        _client(handler).enrich("ip", "8.8.8.8")


def test_rate_limit_raises() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(429)

    with pytest.raises(EnrichmentError, match="rate limit"):
        _client(handler).enrich("ip", "8.8.8.8")


def test_server_error_raises() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500)

    with pytest.raises(EnrichmentError, match="HTTP 500"):
        _client(handler).enrich("ip", "8.8.8.8")


def test_network_error_is_wrapped() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("boom", request=request)

    with pytest.raises(EnrichmentError, match="request failed"):
        _client(handler).enrich("ip", "8.8.8.8")


def test_invalid_json_raises() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"not json")

    with pytest.raises(EnrichmentError, match="invalid JSON"):
        _client(handler).enrich("ip", "8.8.8.8")


def test_unsupported_type_raises() -> None:
    with pytest.raises(UnsupportedIOCType):
        _client(lambda request: httpx.Response(200)).enrich("email", "user@example.com")


def test_missing_api_key_raises() -> None:
    client = AnyRunClient(api_key="", base_url="https://ti.test/api/v1")
    with pytest.raises(EnrichmentError, match="API key"):
        client.enrich("ip", "8.8.8.8")
