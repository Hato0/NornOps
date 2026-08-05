import httpx
import pytest

from app.enrichment import (
    EnrichmentError,
    EnrichmentTimeout,
    GreyNoiseClient,
    UnsupportedIOCType,
)
from app.enrichment.greynoise import SOURCE


def _client(handler) -> GreyNoiseClient:
    transport = httpx.MockTransport(handler)
    http_client = httpx.Client(transport=transport)
    return GreyNoiseClient(
        api_key="test-key",
        base_url="https://greynoise.test/v3/community",
        client=http_client,
    )


def _payload(**data) -> dict:
    base = {
        "ip": "1.2.3.4",
        "noise": False,
        "riot": False,
        "classification": "unknown",
        "name": "unknown",
        "link": "https://viz.greynoise.io/ip/1.2.3.4",
        "last_seen": "2026-07-01",
        "message": "Success",
    }
    base.update(data)
    return base


def test_malicious_scanner_signals_are_mapped() -> None:
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["key"] = request.headers.get("key")
        return httpx.Response(
            200,
            json=_payload(noise=True, classification="malicious", name="Mirai"),
        )

    result = _client(handler).enrich("ip", "1.2.3.4")

    assert captured["url"] == "https://greynoise.test/v3/community/1.2.3.4"
    assert captured["key"] == "test-key"
    assert result.source == SOURCE
    assert result.type == "ip"
    assert result.found is True
    assert result.verdict == "malicious"
    assert result.stats == {"noise": 1, "riot": 0}
    assert "malicious" in result.tags
    assert "noise" in result.tags
    assert "Mirai" in result.tags
    assert result.details["classification"] == "malicious"
    assert result.details["noise"] is True
    assert result.permalink == "https://viz.greynoise.io/ip/1.2.3.4"


def test_benign_riot_ip_maps_to_harmless() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json=_payload(riot=True, classification="benign", name="Google Public DNS"),
        )

    result = _client(handler).enrich("ip", "8.8.8.8")
    assert result.found is True
    assert result.verdict == "harmless"
    assert result.stats == {"noise": 0, "riot": 1}
    assert "riot" in result.tags
    assert "Google Public DNS" in result.tags


def test_unknown_classification_stays_unknown() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=_payload(classification="unknown"))

    result = _client(handler).enrich("ip", "1.2.3.4")
    assert result.verdict == "unknown"
    assert result.tags == ["unknown"]
    assert result.found is True


def test_noise_with_unknown_classification_is_suspicious() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=_payload(noise=True, classification="unknown"))

    result = _client(handler).enrich("ip", "1.2.3.4")
    assert result.verdict == "suspicious"
    assert result.found is True
    assert "noise" in result.tags


def test_riot_without_benign_class_is_harmless() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=_payload(riot=True, classification="unknown", name="Cloudflare"))

    result = _client(handler).enrich("ip", "1.1.1.1")
    assert result.verdict == "harmless"
    assert result.found is True


def test_not_observed_returns_not_found() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, json={"ip": "1.2.3.4", "message": "IP not observed"})

    result = _client(handler).enrich("ip", "1.2.3.4")
    assert result.found is False
    assert result.verdict == "unknown"
    assert result.stats == {}
    assert result.permalink == "https://viz.greynoise.io/ip/1.2.3.4"


def test_missing_fields_default_cleanly() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"ip": "1.2.3.4"})

    result = _client(handler).enrich("ip", "1.2.3.4")
    assert result.found is False  # no noise/riot/classification signals
    assert result.verdict == "unknown"
    assert result.stats == {"noise": 0, "riot": 0}
    assert result.tags == []
    assert result.permalink == "https://viz.greynoise.io/ip/1.2.3.4"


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


def test_timeout_is_classified() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("slow", request=request)

    with pytest.raises(EnrichmentTimeout):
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
    client = GreyNoiseClient(api_key="", base_url="https://greynoise.test/v3/community")
    with pytest.raises(EnrichmentError, match="API key"):
        client.enrich("ip", "1.2.3.4")
