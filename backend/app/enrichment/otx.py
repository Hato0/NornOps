"""AlienVault OTX indicator enrichment (IP, domain, URL, hash)."""

from __future__ import annotations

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

SOURCE = "otx"
SUPPORTED_TYPES = frozenset({"ip", "domain", "url", "hash"})

_TYPE_MAP = {
    "ip": "IPv4",
    "domain": "domain",
    "url": "url",
    "hash": "file",
}


class OTXClient:
    def __init__(
        self,
        api_key: str | None = None,
        *,
        base_url: str | None = None,
        timeout: float | None = None,
        client: httpx.Client | None = None,
    ) -> None:
        self._api_key = api_key if api_key is not None else settings.otx_api_key
        self._base_url = (base_url or settings.otx_base_url).rstrip("/")
        self._timeout = timeout if timeout is not None else settings.otx_timeout_seconds
        self._client = client

    def enrich(self, ioc_type: str, value: str) -> EnrichmentData:
        if ioc_type not in SUPPORTED_TYPES:
            raise UnsupportedIOCType(f"OTX does not support IOC type '{ioc_type}'")
        if not self._api_key:
            raise EnrichmentError("OTX API key is not configured")

        otx_type = _TYPE_MAP[ioc_type]
        try:
            response = self._get(otx_type, value)
        except httpx.TimeoutException as exc:
            raise EnrichmentTimeout(f"OTX request timed out: {exc}") from exc
        except httpx.HTTPError as exc:
            raise EnrichmentError(f"OTX request failed: {exc}") from exc

        if response.status_code == 404:
            return self._not_found(ioc_type, value)
        if response.status_code == 401:
            raise EnrichmentError("OTX authentication failed (check API key)")
        if response.status_code == 429:
            raise EnrichmentError("OTX rate limit exceeded")
        if response.status_code >= 400:
            raise EnrichmentError(f"OTX returned HTTP {response.status_code}")

        try:
            payload = response.json()
        except ValueError as exc:
            raise EnrichmentError("OTX returned an invalid JSON response") from exc

        return self._map(ioc_type, value, payload)

    def _get(self, otx_type: str, value: str) -> httpx.Response:
        headers = {"X-OTX-API-KEY": self._api_key, "Accept": "application/json"}
        # URL indicators need path-safe encoding; httpx encodes path segments.
        url = f"{self._base_url}/indicators/{otx_type}/{value}/general"
        if self._client is not None:
            return self._client.get(url, headers=headers, timeout=self._timeout)
        with httpx.Client(timeout=self._timeout) as client:
            return client.get(url, headers=headers)

    def _not_found(self, ioc_type: str, value: str) -> EnrichmentData:
        return EnrichmentData(
            source=SOURCE,
            type=ioc_type,
            value=value,
            found=False,
            verdict=VERDICT_UNKNOWN,
            permalink=self._permalink(ioc_type, value),
        )

    def _map(self, ioc_type: str, value: str, payload: dict) -> EnrichmentData:
        pulse_info = payload.get("pulse_info") or {}
        pulses = pulse_info.get("pulses") or []
        count = int(pulse_info.get("count") or len(pulses) or 0)
        pulse_names = [
            str(pulse.get("name")).strip()
            for pulse in pulses[:8]
            if isinstance(pulse, dict) and pulse.get("name")
        ]
        tags: list[str] = []
        for pulse in pulses[:12]:
            if not isinstance(pulse, dict):
                continue
            for tag in pulse.get("tags") or []:
                text = str(tag).strip().lower()
                if text and text not in tags:
                    tags.append(text)
            if len(tags) >= 12:
                break

        found = count > 0
        verdict = VERDICT_UNKNOWN
        if count >= 3:
            verdict = VERDICT_MALICIOUS
        elif count >= 1:
            verdict = VERDICT_SUSPICIOUS
        elif payload.get("validation"):
            # Present in OTX but no pulses — treat as observed/harmless-ish context.
            verdict = VERDICT_HARMLESS
            found = True

        return EnrichmentData(
            source=SOURCE,
            type=ioc_type,
            value=value,
            found=found,
            verdict=verdict,
            stats={"pulse_count": count},
            permalink=self._permalink(ioc_type, value),
            tags=tags[:12],
            details={
                "pulse_count": count,
                "pulse_names": pulse_names,
                "sections": payload.get("sections") or [],
                "whois": payload.get("whois") or payload.get("whois_url"),
            },
        )

    @staticmethod
    def _permalink(ioc_type: str, value: str) -> str:
        otx_type = _TYPE_MAP.get(ioc_type, ioc_type)
        return f"https://otx.alienvault.com/indicator/{otx_type}/{value}"
