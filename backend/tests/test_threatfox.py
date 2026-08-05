import httpx
import pytest

from app.enrichment import EnrichmentError, ThreatFoxClient, UnsupportedIOCType
from app.enrichment.threatfox import SOURCE


def _client(handler) -> ThreatFoxClient:
    transport = httpx.MockTransport(handler)
    return ThreatFoxClient(
        api_key="tf-key",
        base_url="https://threatfox.test/api/v1/",
        client=httpx.Client(transport=transport),
    )


def test_threatfox_hit_is_malicious() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("Auth-Key") == "tf-key"
        assert str(request.url).endswith("/api/v1/")
        body = request.read()
        assert b"search_ioc" in body
        return httpx.Response(
            200,
            json={
                "query_status": "ok",
                "data": [
                    {
                        "malware_printable": "Emotet",
                        "threat_type": "botnet_cc",
                        "confidence_level": 90,
                        "tags": ["emotet"],
                    }
                ],
            },
        )

    result = _client(handler).enrich("ip", "203.0.113.10")
    assert result.source == SOURCE
    assert result.found is True
    assert result.verdict == "malicious"
    assert result.stats["hit_count"] == 1
    assert result.details["malware_families"] == ["Emotet"]
    assert "emotet" in result.tags


def test_threatfox_keeps_trailing_slash() -> None:
    client = ThreatFoxClient(
        api_key="tf-key",
        base_url="https://threatfox.test/api/v1",
        client=httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"query_status": "no_result"}))),
    )
    assert client._base_url.endswith("/api/v1/")


def test_threatfox_html_301_reports_snippet() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(301, text="<html><title>301 Moved Permanently</title></html>")

    with pytest.raises(EnrichmentError, match="redirected"):
        _client(handler).enrich("ip", "1.2.3.4")


def test_threatfox_no_result() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"query_status": "no_result", "data": []})

    result = _client(handler).enrich("domain", "safe.example")
    assert result.found is False
    assert result.verdict == "unknown"


def test_threatfox_unsupported() -> None:
    with pytest.raises(UnsupportedIOCType):
        _client(lambda r: httpx.Response(200, json={})).enrich("email", "a@b.c")


def test_threatfox_auth_error() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, text="unauthorized")

    with pytest.raises(EnrichmentError, match="authentication"):
        _client(handler).enrich("url", "http://evil.test/a")
