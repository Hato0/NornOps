import httpx
import pytest

from app.enrichment import AbuseIPDBClient, EnrichmentError, UnsupportedIOCType
from app.enrichment.abuseipdb import SOURCE


def _client(handler) -> AbuseIPDBClient:
    transport = httpx.MockTransport(handler)
    http_client = httpx.Client(transport=transport)
    return AbuseIPDBClient(
        api_key="test-key",
        base_url="https://abuse.test/api/v2",
        max_age_days=90,
        client=http_client,
    )


def _payload(**data) -> dict:
    base = {"ipAddress": "1.2.3.4", "abuseConfidenceScore": 0, "totalReports": 0}
    base.update(data)
    return {"data": base}


def test_reported_ip_signals_are_mapped() -> None:
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["key"] = request.headers.get("Key")
        captured["accept"] = request.headers.get("Accept")
        return httpx.Response(200, json=_payload(abuseConfidenceScore=100, totalReports=34))

    result = _client(handler).enrich("ip", "1.2.3.4")

    assert "https://abuse.test/api/v2/check?" in captured["url"]
    assert "ipAddress=1.2.3.4" in captured["url"]
    assert "maxAgeInDays=90" in captured["url"]
    assert captured["key"] == "test-key"
    assert captured["accept"] == "application/json"
    assert result.source == SOURCE
    assert result.type == "ip"
    assert result.found is True
    assert result.stats == {"abuse_confidence_score": 100, "total_reports": 34}
    assert result.verdict == "malicious"
    assert result.permalink == "https://www.abuseipdb.com/check/1.2.3.4"


def test_clean_ip_has_zero_signals() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=_payload())

    result = _client(handler).enrich("ip", "8.8.8.8")
    assert result.found is True
    assert result.stats == {"abuse_confidence_score": 0, "total_reports": 0}
    assert result.verdict == "harmless"


def test_moderate_confidence_is_suspicious() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=_payload(abuseConfidenceScore=25, totalReports=3))

    result = _client(handler).enrich("ip", "1.2.3.4")
    assert result.verdict == "suspicious"


def test_missing_fields_default_to_zero() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"data": {"ipAddress": "1.2.3.4"}})

    result = _client(handler).enrich("ip", "1.2.3.4")
    assert result.stats == {"abuse_confidence_score": 0, "total_reports": 0}


def test_auth_failure_raises() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401)

    with pytest.raises(EnrichmentError, match="authentication"):
        _client(handler).enrich("ip", "1.2.3.4")


def test_rate_limit_raises() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(429)

    with pytest.raises(EnrichmentError, match="rate limit"):
        _client(handler).enrich("ip", "1.2.3.4")


def test_invalid_request_raises() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(422)

    with pytest.raises(EnrichmentError, match="HTTP 422"):
        _client(handler).enrich("ip", "not-an-ip")


def test_server_error_raises() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500)

    with pytest.raises(EnrichmentError, match="HTTP 500"):
        _client(handler).enrich("ip", "1.2.3.4")


def test_network_error_is_wrapped() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("boom", request=request)

    with pytest.raises(EnrichmentError, match="request failed"):
        _client(handler).enrich("ip", "1.2.3.4")


def test_invalid_json_raises() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"not json")

    with pytest.raises(EnrichmentError, match="invalid JSON"):
        _client(handler).enrich("ip", "1.2.3.4")


def test_non_ip_type_raises() -> None:
    with pytest.raises(UnsupportedIOCType):
        _client(lambda request: httpx.Response(200)).enrich("domain", "example.com")


def test_missing_api_key_raises() -> None:
    client = AbuseIPDBClient(api_key="", base_url="https://abuse.test/api/v2")
    with pytest.raises(EnrichmentError, match="API key"):
        client.enrich("ip", "1.2.3.4")
