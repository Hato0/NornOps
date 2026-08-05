"""Tests for lightweight site metadata extraction."""

from __future__ import annotations

import httpx

from app.enrichment.site_meta import _extract_meta, fetch_site_meta


def test_extract_meta_title_and_description() -> None:
    html = """
    <html><head>
      <title>  Example Shop  </title>
      <meta name="description" content="Buy widgets online." />
    </head><body></body></html>
    """
    title, description = _extract_meta(html)
    assert title == "Example Shop"
    assert description == "Buy widgets online."


def test_extract_meta_og_description() -> None:
    html = """
    <html><head>
      <title>Landing</title>
      <meta property="og:description" content="Marketing page" />
    </head></html>
    """
    title, description = _extract_meta(html)
    assert title == "Landing"
    assert description == "Marketing page"


def test_fetch_site_meta_for_domain(monkeypatch) -> None:
    from app.config import settings

    monkeypatch.setattr(settings, "site_meta_enabled", True)
    monkeypatch.setattr(settings, "site_meta_timeout_seconds", 5.0)

    html = b"<html><head><title>Acme</title><meta name='description' content='Corp site'></head></html>"

    def handler(request: httpx.Request) -> httpx.Response:
        assert "example.com" in str(request.url)
        return httpx.Response(200, content=html, headers={"content-type": "text/html"})

    transport = httpx.MockTransport(handler)
    with httpx.Client(transport=transport, follow_redirects=True) as client:
        # Bypass autouse fixture for this offline unit test.
        monkeypatch.setattr("app.enrichment.verdict.settings.site_meta_enabled", True)
        meta = fetch_site_meta("domain", "example.com", client=client)

    assert meta is not None
    assert meta.title == "Acme"
    assert meta.description == "Corp site"


def test_fetch_site_meta_skips_ip() -> None:
    assert fetch_site_meta("ip", "1.2.3.4") is None
