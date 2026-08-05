import httpx
import pytest

from app.enrichment import EnrichmentError, URLhausClient, UnsupportedIOCType
from app.enrichment.urlhaus import SOURCE


def _client(handler, api_key: str | None = "uh-key") -> URLhausClient:
    transport = httpx.MockTransport(handler)
    return URLhausClient(
        api_key=api_key,
        base_url="https://urlhaus.test/v1",
        client=httpx.Client(transport=transport),
    )


def test_urlhaus_online_url_is_malicious() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url).endswith("/url/")
        assert request.headers.get("Auth-Key") == "uh-key"
        return httpx.Response(
            200,
            json={
                "query_status": "ok",
                "url_status": "online",
                "threat": "malware_download",
                "tags": ["emotet"],
                "urlhaus_reference": "https://urlhaus.abuse.ch/url/1/",
                "urls": [],
            },
        )

    result = _client(handler).enrich("url", "http://evil.test/payload")
    assert result.source == SOURCE
    assert result.found is True
    assert result.verdict == "malicious"
    assert "emotet" in result.tags
    assert result.permalink.endswith("/url/1/")


def test_urlhaus_host_lookup() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url).endswith("/host/")
        return httpx.Response(
            200,
            json={
                "query_status": "ok",
                "host": "evil.test",
                "urls": [
                    {"url_status": "online", "threat": "malware_download", "tags": ["mirai"]},
                ],
            },
        )

    result = _client(handler).enrich("domain", "evil.test")
    assert result.found is True
    assert result.verdict == "malicious"
    assert result.stats["online_urls"] == 1
    assert "mirai" in result.tags


def test_urlhaus_no_results() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"query_status": "no_results"})

    result = _client(handler).enrich("ip", "8.8.8.8")
    assert result.found is False


def test_urlhaus_unsupported_hash() -> None:
    with pytest.raises(UnsupportedIOCType):
        _client(lambda r: httpx.Response(200, json={})).enrich("hash", "abc")


def test_urlhaus_auth_error() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, text="unauthorized")

    with pytest.raises(EnrichmentError, match="authentication"):
        _client(handler).enrich("url", "http://x/")
