"""Lightweight HTML metadata fetch for domain/url site snapshots.

Fail-open: network/parse errors return None. No JS rendering, no screenshots.
"""

from __future__ import annotations

import logging
import re
from html import unescape
from urllib.parse import urljoin, urlparse

import httpx
from pydantic import BaseModel

from app.config import settings

LOGGER = logging.getLogger("nornops.site_meta")

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_META_DESC_RE = re.compile(
    r'<meta[^>]+(?:name|property)\s*=\s*["\'](?:description|og:description)["\'][^>]*>',
    re.IGNORECASE,
)
_META_CONTENT_RE = re.compile(r'content\s*=\s*["\']([^"\']*)["\']', re.IGNORECASE)
_MAX_BODY_BYTES = 200_000


class SiteMeta(BaseModel):
    title: str | None = None
    description: str | None = None
    final_url: str | None = None


def _clean(text: str | None, limit: int = 300) -> str | None:
    if not text:
        return None
    cleaned = " ".join(unescape(text).split()).strip()
    if not cleaned:
        return None
    return cleaned if len(cleaned) <= limit else cleaned[: limit - 1] + "…"


def _target_url(ioc_type: str, value: str) -> str | None:
    if ioc_type == "url":
        parsed = urlparse(value)
        if parsed.scheme in {"http", "https"} and parsed.netloc:
            return value
        return None
    if ioc_type == "domain":
        host = value.strip().rstrip(".")
        if not host or "/" in host or " " in host:
            return None
        return f"https://{host}/"
    return None


def _extract_meta(html: str) -> tuple[str | None, str | None]:
    title_match = _TITLE_RE.search(html)
    title = _clean(title_match.group(1) if title_match else None, 200)
    description: str | None = None
    for meta_tag in _META_DESC_RE.finditer(html):
        content = _META_CONTENT_RE.search(meta_tag.group(0))
        if content:
            description = _clean(content.group(1), 400)
            if description:
                break
    return title, description


def fetch_site_meta(
    ioc_type: str,
    value: str,
    *,
    client: httpx.Client | None = None,
) -> SiteMeta | None:
    """Fetch title/description for a domain or URL. Returns None on any failure."""
    url = _target_url(ioc_type, value)
    if not url:
        return None

    timeout = httpx.Timeout(
        connect=min(5.0, settings.site_meta_timeout_seconds),
        read=float(settings.site_meta_timeout_seconds),
        write=5.0,
        pool=5.0,
    )
    headers = {
        "User-Agent": "NornOpsSiteMeta/1.0 (+https://nornops.hato0.xyz)",
        "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8",
    }

    try:
        if client is not None:
            response = client.get(
                url,
                headers=headers,
                timeout=timeout,
                follow_redirects=True,
            )
        else:
            with httpx.Client(timeout=timeout, follow_redirects=True, max_redirects=5) as http:
                response = http.get(url, headers=headers)
    except httpx.HTTPError as exc:
        LOGGER.info("site meta fetch failed for %s: %s", url, exc)
        return None

    if response.status_code >= 400:
        LOGGER.info("site meta HTTP %s for %s", response.status_code, url)
        return None

    content_type = (response.headers.get("content-type") or "").lower()
    if "html" not in content_type and "text/" not in content_type and content_type:
        return SiteMeta(title=None, description=None, final_url=str(response.url))

    body = response.content[:_MAX_BODY_BYTES].decode("utf-8", errors="ignore")
    title, description = _extract_meta(body)
    final = str(response.url)
    # Prefer absolute final URL after redirects.
    if final and not urlparse(final).scheme:
        final = urljoin(url, final)
    if not title and not description:
        return SiteMeta(title=None, description=None, final_url=final)
    return SiteMeta(title=title, description=description, final_url=final)
