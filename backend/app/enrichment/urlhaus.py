"""abuse.ch URLhaus enrichment for URLs, domains, and IP hosts."""

from __future__ import annotations

from urllib.parse import urlparse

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

SOURCE = "urlhaus"
SUPPORTED_TYPES = frozenset({"url", "domain", "ip"})


class URLhausClient:
    def __init__(
        self,
        api_key: str | None = None,
        *,
        base_url: str | None = None,
        timeout: float | None = None,
        client: httpx.Client | None = None,
    ) -> None:
        self._api_key = api_key if api_key is not None else settings.urlhaus_api_key
        self._base_url = (base_url or settings.urlhaus_base_url).rstrip("/")
        self._timeout = timeout if timeout is not None else settings.urlhaus_timeout_seconds
        self._client = client

    def enrich(self, ioc_type: str, value: str) -> EnrichmentData:
        if ioc_type not in SUPPORTED_TYPES:
            raise UnsupportedIOCType(f"URLhaus does not support IOC type '{ioc_type}'")

        endpoint, form = self._request_parts(ioc_type, value)
        try:
            response = self._post(endpoint, form)
        except httpx.TimeoutException as exc:
            raise EnrichmentTimeout(f"URLhaus request timed out: {exc}") from exc
        except httpx.HTTPError as exc:
            raise EnrichmentError(f"URLhaus request failed: {exc}") from exc

        if response.status_code == 401:
            raise EnrichmentError("URLhaus authentication failed (check Auth-Key)")
        if response.status_code == 429:
            raise EnrichmentError("URLhaus rate limit exceeded")
        if response.status_code >= 400:
            raise EnrichmentError(f"URLhaus returned HTTP {response.status_code}")

        try:
            payload = response.json()
        except ValueError as exc:
            raise EnrichmentError("URLhaus returned an invalid JSON response") from exc

        return self._map(ioc_type, value, payload)

    def _request_parts(self, ioc_type: str, value: str) -> tuple[str, dict[str, str]]:
        if ioc_type == "url":
            return f"{self._base_url}/url/", {"url": value}
        host = value
        if ioc_type == "url":
            host = urlparse(value).hostname or value
        return f"{self._base_url}/host/", {"host": host}

    def _post(self, url: str, form: dict[str, str]) -> httpx.Response:
        headers = {"Accept": "application/json"}
        if self._api_key:
            headers["Auth-Key"] = self._api_key
        if self._client is not None:
            return self._client.post(url, headers=headers, data=form, timeout=self._timeout)
        with httpx.Client(timeout=self._timeout) as client:
            return client.post(url, headers=headers, data=form)

    def _map(self, ioc_type: str, value: str, payload: dict) -> EnrichmentData:
        query_status = str(payload.get("query_status") or "").lower()
        if query_status in {"no_results", "invalid_url", "invalid_host", "not_found"}:
            return EnrichmentData(
                source=SOURCE,
                type=ioc_type,
                value=value,
                found=False,
                verdict=VERDICT_UNKNOWN,
                permalink="https://urlhaus.abuse.ch/",
            )

        url_status = str(payload.get("url_status") or payload.get("urlhaus_reference") or "").lower()
        urls = payload.get("urls") or []
        threat = payload.get("threat") or payload.get("threat_type")
        tags_raw = payload.get("tags") or []
        if isinstance(tags_raw, str):
            tags_raw = [tags_raw]
        tags = [str(tag).strip().lower() for tag in tags_raw if str(tag).strip()][:12]

        online_count = 0
        malware: list[str] = []
        if isinstance(urls, list):
            for item in urls:
                if not isinstance(item, dict):
                    continue
                if str(item.get("url_status") or "").lower() == "online":
                    online_count += 1
                for tag in item.get("tags") or []:
                    text = str(tag).strip().lower()
                    if text and text not in tags:
                        tags.append(text)
                label = item.get("threat")
                if label and str(label) not in malware:
                    malware.append(str(label))

        found = query_status in {"ok", "success"} or bool(urls) or bool(payload.get("url"))
        if not found:
            return EnrichmentData(
                source=SOURCE,
                type=ioc_type,
                value=value,
                found=False,
                verdict=VERDICT_UNKNOWN,
                permalink=payload.get("urlhaus_reference") or "https://urlhaus.abuse.ch/",
            )

        verdict = VERDICT_SUSPICIOUS
        if url_status == "online" or online_count > 0:
            verdict = VERDICT_MALICIOUS
        elif url_status == "offline":
            verdict = VERDICT_SUSPICIOUS
        elif threat:
            verdict = VERDICT_MALICIOUS
        elif query_status == "ok" and not urls and not payload.get("url"):
            verdict = VERDICT_HARMLESS

        return EnrichmentData(
            source=SOURCE,
            type=ioc_type,
            value=value,
            found=True,
            verdict=verdict,
            stats={"online_urls": online_count, "listed_urls": len(urls) if isinstance(urls, list) else 0},
            permalink=payload.get("urlhaus_reference") or "https://urlhaus.abuse.ch/",
            tags=tags[:12],
            details={
                "url_status": payload.get("url_status"),
                "threat": threat,
                "malware_families": malware[:8],
                "host": payload.get("host"),
                "blacklists": payload.get("blacklists") or {},
            },
        )
