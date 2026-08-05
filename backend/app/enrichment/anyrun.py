"""ANY.RUN TI Lookup enrichment source (optional).

Adds sandbox context (malware families, tags, detection signals) for ip, domain,
url, and hash IOCs, mapped into the shared `EnrichmentData` shape. Response
parsing is best-effort and defensive. The client accepts an injected httpx.Client
so a cached/session client can be supplied later.
"""

from __future__ import annotations

from urllib.parse import quote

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

SOURCE = "anyrun"
SUPPORTED_TYPES = frozenset({"ip", "domain", "url", "hash"})


def _first(mapping: dict, *keys: str, default=None):
    for key in keys:
        if key in mapping and mapping[key] is not None:
            return mapping[key]
    return default


def _str_list(value) -> list[str]:
    if isinstance(value, list):
        return [str(item) for item in value if item is not None]
    if value is None:
        return []
    return [str(value)]


class AnyRunClient:
    def __init__(
        self,
        api_key: str | None = None,
        *,
        base_url: str | None = None,
        timeout: float | None = None,
        client: httpx.Client | None = None,
    ) -> None:
        self._api_key = api_key if api_key is not None else settings.anyrun_api_key
        self._base_url = (base_url or settings.anyrun_base_url).rstrip("/")
        self._timeout = timeout if timeout is not None else settings.anyrun_timeout_seconds
        self._client = client

    def enrich(self, ioc_type: str, value: str) -> EnrichmentData:
        if ioc_type not in SUPPORTED_TYPES:
            raise UnsupportedIOCType(f"ANY.RUN does not support IOC type '{ioc_type}'")
        if not self._api_key:
            raise EnrichmentError("ANY.RUN API key is not configured")

        try:
            response = self._get(ioc_type, value)
        except httpx.TimeoutException as exc:
            raise EnrichmentTimeout(f"ANY.RUN request timed out: {exc}") from exc
        except httpx.HTTPError as exc:
            raise EnrichmentError(f"ANY.RUN request failed: {exc}") from exc

        if response.status_code == 404:
            return self._empty(ioc_type, value)
        if response.status_code == 401:
            raise EnrichmentError("ANY.RUN authentication failed (check API key)")
        if response.status_code == 429:
            raise EnrichmentError("ANY.RUN rate limit exceeded")
        if response.status_code >= 400:
            raise EnrichmentError(f"ANY.RUN returned HTTP {response.status_code}")

        try:
            payload = response.json()
        except ValueError as exc:
            raise EnrichmentError("ANY.RUN returned an invalid JSON response") from exc

        return self._map(ioc_type, value, payload)

    def _get(self, ioc_type: str, value: str) -> httpx.Response:
        headers = {"Authorization": f"API-Key {self._api_key}", "Accept": "application/json"}
        params = {"lookupType": ioc_type, "query": value}
        url = f"{self._base_url}/lookup"
        if self._client is not None:
            return self._client.get(url, headers=headers, params=params, timeout=self._timeout)
        with httpx.Client(timeout=self._timeout) as client:
            return client.get(url, headers=headers, params=params)

    def _empty(self, ioc_type: str, value: str) -> EnrichmentData:
        return EnrichmentData(
            source=SOURCE,
            type=ioc_type,
            value=value,
            found=False,
            verdict=VERDICT_UNKNOWN,
            permalink=self._permalink(value),
        )

    def _map(self, ioc_type: str, value: str, payload: dict) -> EnrichmentData:
        data = payload.get("data") or {}
        summary = data.get("summary") if "summary" in data else data
        if not summary:
            return self._empty(ioc_type, value)

        families = _str_list(_first(summary, "malwareFamilies", "malware_families"))
        tags = _str_list(_first(summary, "tags", "threatNames", "threat_names"))
        threat_level = _first(summary, "threatLevel", "threat_level")
        task_count = int(_first(summary, "taskCount", "task_count", default=0) or 0)
        malicious_count = int(_first(summary, "maliciousCount", "malicious_count", default=0) or 0)

        return EnrichmentData(
            source=SOURCE,
            type=ioc_type,
            value=value,
            found=True,
            verdict=self._verdict(threat_level, malicious_count),
            stats={"task_count": task_count, "malicious_count": malicious_count},
            tags=tags,
            details={"malware_families": families, "threat_level": threat_level},
            permalink=self._permalink(value),
        )

    @staticmethod
    def _permalink(value: str) -> str:
        return f"https://intelligence.any.run/analysis/lookup?query={quote(value, safe='')}"

    @staticmethod
    def _verdict(threat_level, malicious_count: int) -> str:
        if isinstance(threat_level, bool):
            threat_level = None
        if isinstance(threat_level, (int, float)):
            level = int(threat_level)
            if level >= 2:
                return VERDICT_MALICIOUS
            if level == 1:
                return VERDICT_SUSPICIOUS
            if level == 0:
                return VERDICT_HARMLESS
        if isinstance(threat_level, str):
            text = threat_level.strip().lower()
            if "malicious" in text:
                return VERDICT_MALICIOUS
            if "suspicious" in text:
                return VERDICT_SUSPICIOUS
            if text in {"no threats", "no threat", "info", "clean", "safe", "harmless"}:
                return VERDICT_HARMLESS
        if malicious_count > 0:
            return VERDICT_MALICIOUS
        return VERDICT_UNKNOWN
