import httpx
import pytest

from app.enrichment import EnrichmentError, OTXClient, UnsupportedIOCType
from app.enrichment.otx import SOURCE


def _client(handler) -> OTXClient:
    transport = httpx.MockTransport(handler)
    return OTXClient(
        api_key="otx-test",
        base_url="https://otx.test/api/v1",
        client=httpx.Client(transport=transport),
    )


def test_otx_maps_pulses_to_suspicious() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("X-OTX-API-KEY") == "otx-test"
        assert "/indicators/IPv4/1.2.3.4/general" in str(request.url)
        return httpx.Response(
            200,
            json={
                "pulse_info": {
                    "count": 2,
                    "pulses": [
                        {"name": "Emotet C2", "tags": ["emotet", "c2"]},
                        {"name": "Spam botnet", "tags": ["botnet"]},
                    ],
                }
            },
        )

    result = _client(handler).enrich("ip", "1.2.3.4")
    assert result.source == SOURCE
    assert result.found is True
    assert result.verdict == "suspicious"
    assert result.stats["pulse_count"] == 2
    assert "emotet" in result.tags
    assert "Emotet C2" in result.details["pulse_names"]


def test_otx_many_pulses_are_malicious() -> None:
    captured: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        return httpx.Response(
            200,
            json={
                "pulse_info": {
                    "count": 5,
                    "pulses": [{"name": f"p{i}", "tags": []} for i in range(5)],
                }
            },
        )

    result = _client(handler).enrich("domain", "evil.example")
    assert result.verdict == "malicious"
    assert "/indicators/domain/evil.example/general" in captured["url"]


def test_otx_not_found() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, json={"detail": "not found"})

    result = _client(handler).enrich("hash", "a" * 64)
    assert result.found is False
    assert result.verdict == "unknown"


def test_otx_unsupported_type() -> None:
    with pytest.raises(UnsupportedIOCType):
        _client(lambda r: httpx.Response(200, json={})).enrich("email", "a@b.c")


def test_otx_auth_error() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"detail": "unauthorized"})

    with pytest.raises(EnrichmentError, match="authentication"):
        _client(handler).enrich("ip", "1.2.3.4")
