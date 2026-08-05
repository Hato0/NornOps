"""Tests for DuckDuckGo site identity lookup."""

from __future__ import annotations

import httpx

from app.enrichment.site_identity import _brand_candidates, _parse_ddg, lookup_site_identity


def test_brand_candidates_include_host_and_label() -> None:
    candidates = _brand_candidates("www.example.com")
    assert "www.example.com" in candidates
    assert "example.com" in candidates
    assert "example" in candidates


def test_parse_ddg_abstract() -> None:
    identity = _parse_ddg(
        {
            "Heading": "Example Domain",
            "AbstractText": "Example Domain is reserved for documentation.",
            "AbstractURL": "https://en.wikipedia.org/wiki/Example.com",
            "Entity": "website",
        }
    )
    assert identity is not None
    assert identity.name == "Example Domain"
    assert "documentation" in (identity.summary or "")
    assert identity.url and "wikipedia" in identity.url


def test_lookup_site_identity_mocked(monkeypatch) -> None:
    from app.config import settings

    monkeypatch.setattr(settings, "site_identity_enabled", True)
    monkeypatch.setattr(settings, "site_identity_timeout_seconds", 5.0)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "Heading": "GitHub",
                "AbstractText": "GitHub is a developer platform.",
                "AbstractURL": "https://en.wikipedia.org/wiki/GitHub",
                "Entity": "company",
            },
        )

    transport = httpx.MockTransport(handler)
    with httpx.Client(transport=transport) as client:
        identity = lookup_site_identity("domain", "github.com", client=client)

    assert identity is not None
    assert identity.name == "GitHub"
    assert identity.entity == "company"
