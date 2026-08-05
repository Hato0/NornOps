"""VirusTotal (API v3) enrichment source.

Supports ip, domain, url, and hash IOCs. Maps the v3 response into the shared
`EnrichmentData` shape. No caching here (no cache layer exists yet); the client
accepts an injected httpx.Client so a cached/session client can be supplied later.
"""

from __future__ import annotations

import base64

import httpx

from app.config import settings
from app.enrichment.base import (
    VERDICT_HARMLESS,
    VERDICT_MALICIOUS,
    VERDICT_SUSPICIOUS,
    VERDICT_UNKNOWN,
    EnrichmentData,
    EnrichmentError,
    EnrichmentTimeout,
    UnsupportedIOCType,
)

SOURCE = "virustotal"
SUPPORTED_TYPES = frozenset({"ip", "domain", "url", "hash"})
_STAT_KEYS = ("harmless", "malicious", "suspicious", "undetected", "timeout")


def _url_id(value: str) -> str:
    # VT v3 identifies a URL by its unpadded base64url encoding.
    return base64.urlsafe_b64encode(value.encode("utf-8")).decode("ascii").rstrip("=")


class VirusTotalClient:
    def __init__(
        self,
        api_key: str | None = None,
        *,
        base_url: str | None = None,
        timeout: float | None = None,
        client: httpx.Client | None = None,
    ) -> None:
        self._api_key = api_key if api_key is not None else settings.virustotal_api_key
        self._base_url = (base_url or settings.virustotal_base_url).rstrip("/")
        self._timeout = timeout if timeout is not None else settings.virustotal_timeout_seconds
        self._client = client

    def enrich(self, ioc_type: str, value: str) -> EnrichmentData:
        if ioc_type not in SUPPORTED_TYPES:
            raise UnsupportedIOCType(f"VirusTotal does not support IOC type '{ioc_type}'")
        if not self._api_key:
            raise EnrichmentError("VirusTotal API key is not configured")

        url = f"{self._base_url}{self._path(ioc_type, value)}"
        try:
            response = self._get(url)
        except httpx.TimeoutException as exc:
            raise EnrichmentTimeout(f"VirusTotal request timed out: {exc}") from exc
        except httpx.HTTPError as exc:
            raise EnrichmentError(f"VirusTotal request failed: {exc}") from exc

        if response.status_code == 404:
            return EnrichmentData(
                source=SOURCE,
                type=ioc_type,
                value=value,
                found=False,
                verdict=VERDICT_UNKNOWN,
                permalink=self._permalink(ioc_type, value),
            )
        if response.status_code == 401:
            raise EnrichmentError("VirusTotal authentication failed (check API key)")
        if response.status_code == 429:
            raise EnrichmentError("VirusTotal rate limit exceeded")
        if response.status_code >= 400:
            raise EnrichmentError(f"VirusTotal returned HTTP {response.status_code}")

        try:
            payload = response.json()
        except ValueError as exc:
            raise EnrichmentError("VirusTotal returned an invalid JSON response") from exc

        return self._map(ioc_type, value, payload)

    def _get(self, url: str) -> httpx.Response:
        headers = {"x-apikey": self._api_key}
        if self._client is not None:
            return self._client.get(url, headers=headers, timeout=self._timeout)
        with httpx.Client(timeout=self._timeout) as client:
            return client.get(url, headers=headers)

    def _path(self, ioc_type: str, value: str) -> str:
        if ioc_type == "ip":
            return f"/ip_addresses/{value}"
        if ioc_type == "domain":
            return f"/domains/{value}"
        if ioc_type == "hash":
            return f"/files/{value}"
        return f"/urls/{_url_id(value)}"

    def _permalink(self, ioc_type: str, value: str) -> str:
        if ioc_type == "ip":
            return f"https://www.virustotal.com/gui/ip-address/{value}"
        if ioc_type == "domain":
            return f"https://www.virustotal.com/gui/domain/{value}"
        if ioc_type == "hash":
            return f"https://www.virustotal.com/gui/file/{value}"
        return f"https://www.virustotal.com/gui/url/{_url_id(value)}"

    def _map(self, ioc_type: str, value: str, payload: dict) -> EnrichmentData:
        attributes = (payload.get("data") or {}).get("attributes") or {}
        raw_stats = attributes.get("last_analysis_stats") or {}
        stats = {key: int(raw_stats.get(key, 0) or 0) for key in _STAT_KEYS}
        reputation = attributes.get("reputation")
        tags = [str(tag) for tag in (attributes.get("tags") or []) if tag][:20]
        comments = self._fetch_comments(ioc_type, value)
        details: dict = {}
        if comments:
            details["comments"] = comments
        if attributes.get("popular_threat_classification"):
            details["popular_threat_classification"] = attributes.get("popular_threat_classification")
        categories = attributes.get("categories")
        if isinstance(categories, dict) and categories:
            # VT returns {engine: category}; keep unique category labels.
            labels = sorted(
                {
                    str(label).strip()
                    for label in categories.values()
                    if label and str(label).strip()
                }
            )
            if labels:
                details["categories"] = labels[:20]
        elif isinstance(categories, list) and categories:
            details["categories"] = [str(c) for c in categories if c][:20]
        if attributes.get("last_analysis_results"):
            # Keep only engine names that flagged malicious/suspicious — not the full dump.
            flagged = [
                name
                for name, result in (attributes.get("last_analysis_results") or {}).items()
                if isinstance(result, dict)
                and str(result.get("category") or "").lower() in {"malicious", "suspicious"}
            ]
            if flagged:
                details["flagged_engines"] = flagged[:25]
        return EnrichmentData(
            source=SOURCE,
            type=ioc_type,
            value=value,
            found=True,
            verdict=self._verdict(stats),
            stats=stats,
            reputation=reputation if isinstance(reputation, int) else None,
            permalink=self._permalink(ioc_type, value),
            tags=tags,
            details=details,
        )

    def _fetch_comments(self, ioc_type: str, value: str, *, limit: int = 12) -> list[dict]:
        """Best-effort community comments; never fail the main enrichment."""
        url = f"{self._base_url}{self._path(ioc_type, value)}/comments?limit={limit}"
        try:
            response = self._get(url)
        except Exception:
            return []
        if response.status_code != 200:
            return []
        try:
            payload = response.json()
        except ValueError:
            return []
        comments: list[dict] = []
        raw_comments = payload.get("data")
        if not isinstance(raw_comments, list):
            return []
        for item in raw_comments:
            if not isinstance(item, dict):
                continue
            attrs = item.get("attributes") or {}
            text = str(attrs.get("text") or "").strip()
            if not text:
                continue
            votes = attrs.get("votes") or {}
            comments.append(
                {
                    "text": text[:1000],
                    "date": attrs.get("date"),
                    "votes_positive": int(votes.get("positive", 0) or 0),
                    "votes_negative": int(votes.get("negative", 0) or 0),
                }
            )
        return comments

    @staticmethod
    def _verdict(stats: dict[str, int]) -> str:
        if stats["malicious"] > 0:
            return VERDICT_MALICIOUS
        if stats["suspicious"] > 0:
            return VERDICT_SUSPICIOUS
        if stats["harmless"] > 0:
            return VERDICT_HARMLESS
        return VERDICT_UNKNOWN
