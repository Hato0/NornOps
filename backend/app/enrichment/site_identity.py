"""Public web identity lookup for domains/URLs (DuckDuckGo Instant Answer).

No API key. Fail-open. Used to answer "what is this website?" alongside HTML
meta and VirusTotal categories.
"""

from __future__ import annotations

import logging
import re
from urllib.parse import urlparse

import httpx
from pydantic import BaseModel

from app.config import settings

LOGGER = logging.getLogger("nornops.site_identity")

_TLD_RE = re.compile(
    r"\.(com|net|org|io|co|ai|app|dev|info|biz|edu|gov|uk|de|fr|nl|eu|xyz|online|site)$",
    re.IGNORECASE,
)


class SiteIdentity(BaseModel):
    name: str | None = None
    summary: str | None = None
    url: str | None = None
    source: str = "duckduckgo"
    entity: str | None = None


def _host_from_ioc(ioc_type: str, value: str) -> str | None:
    if ioc_type == "domain":
        host = value.strip().rstrip(".").lower()
        return host or None
    if ioc_type == "url":
        parsed = urlparse(value)
        host = (parsed.hostname or "").strip(".").lower()
        return host or None
    return None


def _brand_candidates(host: str) -> list[str]:
    """Build search queries from a hostname (full host, then registrable-ish label)."""
    candidates = [host]
    # Strip common www.
    bare = host[4:] if host.startswith("www.") else host
    if bare not in candidates:
        candidates.append(bare)
    # First label as brand: google.com → google
    label = bare.split(".")[0]
    if label and label not in candidates and len(label) >= 2 and not label.isdigit():
        candidates.append(label)
        candidates.append(f"{label} company")
        candidates.append(f"{label} website")
    return candidates


def _clean(text: str | None, limit: int = 500) -> str | None:
    if not text:
        return None
    cleaned = " ".join(str(text).split()).strip()
    if not cleaned:
        return None
    return cleaned if len(cleaned) <= limit else cleaned[: limit - 1] + "…"


def _parse_ddg(payload: dict) -> SiteIdentity | None:
    heading = _clean(payload.get("Heading"), 120)
    abstract = _clean(payload.get("AbstractText") or payload.get("Abstract"), 500)
    definition = _clean(payload.get("Definition"), 400)
    entity = _clean(payload.get("Entity"), 60)
    abstract_url = _clean(payload.get("AbstractURL"), 300)
    summary = abstract or definition
    if not summary and not heading:
        # RelatedTopics sometimes still has a useful first blurb.
        related = payload.get("RelatedTopics") or []
        if isinstance(related, list):
            for item in related[:5]:
                if not isinstance(item, dict):
                    continue
                text = _clean(item.get("Text"), 400)
                url = _clean(item.get("FirstURL"), 300)
                if text:
                    return SiteIdentity(
                        name=heading,
                        summary=text,
                        url=url or abstract_url,
                        entity=entity,
                    )
        return None
    return SiteIdentity(
        name=heading,
        summary=summary,
        url=abstract_url,
        entity=entity,
    )


def lookup_site_identity(
    ioc_type: str,
    value: str,
    *,
    client: httpx.Client | None = None,
) -> SiteIdentity | None:
    """Resolve a short public description of a website/domain via DuckDuckGo."""
    if not settings.site_identity_enabled:
        return None
    host = _host_from_ioc(ioc_type, value)
    if not host:
        return None

    timeout = httpx.Timeout(
        connect=min(4.0, settings.site_identity_timeout_seconds),
        read=float(settings.site_identity_timeout_seconds),
        write=4.0,
        pool=4.0,
    )
    headers = {
        "User-Agent": "NornOpsSiteIdentity/1.0 (+https://nornops.hato0.xyz)",
        "Accept": "application/json",
    }

    def _get(url: str, params: dict) -> httpx.Response:
        if client is not None:
            return client.get(url, params=params, headers=headers, timeout=timeout)
        with httpx.Client(timeout=timeout) as http:
            return http.get(url, params=params, headers=headers)

    for query in _brand_candidates(host):
        try:
            response = _get(
                "https://api.duckduckgo.com/",
                {
                    "q": query,
                    "format": "json",
                    "no_html": "1",
                    "skip_disambig": "1",
                },
            )
        except httpx.HTTPError as exc:
            LOGGER.info("site identity lookup failed for %s: %s", query, exc)
            continue
        if response.status_code >= 400:
            continue
        try:
            payload = response.json()
        except ValueError:
            continue
        if not isinstance(payload, dict):
            continue
        identity = _parse_ddg(payload)
        if identity is not None:
            return identity
    return None
