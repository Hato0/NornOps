import base64

import httpx
import pytest

from app.enrichment import EnrichmentError, UnsupportedIOCType, VirusTotalClient
from app.enrichment.virustotal import SOURCE


def _client(handler) -> VirusTotalClient:
    transport = httpx.MockTransport(handler)
    http_client = httpx.Client(transport=transport)
    return VirusTotalClient(api_key="test-key", base_url="https://vt.test/api/v3", client=http_client)


def _stats_payload(**stats) -> dict:
    base = {"harmless": 0, "malicious": 0, "suspicious": 0, "undetected": 0, "timeout": 0}
    base.update(stats)
    return {"data": {"attributes": {"last_analysis_stats": base, "reputation": -5}}}


def test_hash_malicious_is_mapped() -> None:
    captured = {"urls": []}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["urls"].append(str(request.url))
        captured["apikey"] = request.headers.get("x-apikey")
        if str(request.url).endswith("/comments?limit=12") or "/comments?" in str(request.url):
            return httpx.Response(
                200,
                json={
                    "data": [
                        {
                            "attributes": {
                                "text": "Seen in phishing kit",
                                "date": 1,
                                "votes": {"positive": 3, "negative": 0},
                            }
                        }
                    ]
                },
            )
        return httpx.Response(200, json=_stats_payload(malicious=12, harmless=40))

    result = _client(handler).enrich("hash", "d41d8cd98f00b204e9800998ecf8427e")

    assert any("/files/d41d8cd98f00b204e9800998ecf8427e" in url for url in captured["urls"])
    assert captured["apikey"] == "test-key"
    assert result.source == SOURCE
    assert result.found is True
    assert result.verdict == "malicious"
    assert result.stats["malicious"] == 12
    assert result.reputation == -5
    assert result.permalink.endswith("/gui/file/d41d8cd98f00b204e9800998ecf8427e")
    assert result.details["comments"][0]["text"] == "Seen in phishing kit"


def test_domain_harmless_verdict() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "/comments" in url:
            return httpx.Response(200, json={"data": []})
        assert url == "https://vt.test/api/v3/domains/example.com"
        return httpx.Response(200, json=_stats_payload(harmless=70))

    result = _client(handler).enrich("domain", "example.com")
    assert result.verdict == "harmless"
    assert result.found is True


def test_ip_suspicious_verdict() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if "/comments" in str(request.url):
            return httpx.Response(200, json={"data": []})
        assert str(request.url) == "https://vt.test/api/v3/ip_addresses/8.8.8.8"
        return httpx.Response(200, json=_stats_payload(suspicious=3))

    result = _client(handler).enrich("ip", "8.8.8.8")
    assert result.verdict == "suspicious"


def test_url_uses_base64_identifier() -> None:
    value = "http://evil.com/x"
    expected_id = base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")

    def handler(request: httpx.Request) -> httpx.Response:
        if "/comments" in str(request.url):
            return httpx.Response(200, json={"data": []})
        assert str(request.url) == f"https://vt.test/api/v3/urls/{expected_id}"
        return httpx.Response(200, json=_stats_payload(malicious=1))

    result = _client(handler).enrich("url", value)
    assert result.verdict == "malicious"
    assert result.permalink.endswith(f"/gui/url/{expected_id}")


def test_not_found_returns_unknown_without_error() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, json={"error": {"code": "NotFoundError"}})

    result = _client(handler).enrich("domain", "does-not-exist.example")
    assert result.found is False
    assert result.verdict == "unknown"
    assert result.stats == {}


def test_missing_stats_defaults_to_unknown() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"data": {"attributes": {}}})

    result = _client(handler).enrich("domain", "example.com")
    assert result.found is True
    assert result.verdict == "unknown"
    assert result.stats == {"harmless": 0, "malicious": 0, "suspicious": 0, "undetected": 0, "timeout": 0}


def test_auth_failure_raises() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"error": {"code": "WrongCredentialsError"}})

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


def test_unsupported_type_raises() -> None:
    with pytest.raises(UnsupportedIOCType):
        _client(lambda request: httpx.Response(200)).enrich("email", "user@example.com")


def test_missing_api_key_raises() -> None:
    client = VirusTotalClient(api_key="", base_url="https://vt.test/api/v3")
    with pytest.raises(EnrichmentError, match="API key"):
        client.enrich("ip", "8.8.8.8")
