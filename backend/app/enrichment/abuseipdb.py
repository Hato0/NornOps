"""AbuseIPDB (API v2) enrichment source.

IP reputation only. Maps abuse confidence into the shared EnrichmentData verdict
so source badges are meaningful without waiting for aggregate scoring.
"""

from __future__ import annotations

import httpx

from app.config import settings
from app.enrichment.base import (
    VERDICT_HARMLESS,
    VERDICT_MALICIOUS,
    VERDICT_SUSPICIOUS,
    EnrichmentData,
    EnrichmentError,
    EnrichmentTimeout,
    UnsupportedIOCType,
)

SOURCE = "abuseipdb"

# Per-source badge thresholds on abuseConfidenceScore (0–100).
# Aligns with common SOC practice: 0 = clean, mid = suspicious, high = malicious.
ABUSE_SUSPICIOUS_MIN = 1
ABUSE_MALICIOUS_MIN = 50


class AbuseIPDBClient:
    def __init__(
        self,
        api_key: str | None = None,
        *,
        base_url: str | None = None,
        timeout: float | None = None,
        max_age_days: int | None = None,
        client: httpx.Client | None = None,
    ) -> None:
        self._api_key = api_key if api_key is not None else settings.abuseipdb_api_key
        self._base_url = (base_url or settings.abuseipdb_base_url).rstrip("/")
        self._timeout = timeout if timeout is not None else settings.abuseipdb_timeout_seconds
        self._max_age_days = (
            max_age_days if max_age_days is not None else settings.abuseipdb_max_age_days
        )
        self._client = client

    def enrich(self, ioc_type: str, value: str) -> EnrichmentData:
        if ioc_type != "ip":
            raise UnsupportedIOCType(f"AbuseIPDB only supports IP IOCs, got '{ioc_type}'")
        if not self._api_key:
            raise EnrichmentError("AbuseIPDB API key is not configured")

        try:
            response = self._get(value)
        except httpx.TimeoutException as exc:
            raise EnrichmentTimeout(f"AbuseIPDB request timed out: {exc}") from exc
        except httpx.HTTPError as exc:
            raise EnrichmentError(f"AbuseIPDB request failed: {exc}") from exc

        if response.status_code == 401:
            raise EnrichmentError("AbuseIPDB authentication failed (check API key)")
        if response.status_code == 429:
            raise EnrichmentError("AbuseIPDB rate limit exceeded")
        if response.status_code >= 400:
            raise EnrichmentError(f"AbuseIPDB returned HTTP {response.status_code}")

        try:
            payload = response.json()
        except ValueError as exc:
            raise EnrichmentError("AbuseIPDB returned an invalid JSON response") from exc

        return self._map(value, payload)

    def _get(self, value: str) -> httpx.Response:
        headers = {"Key": self._api_key, "Accept": "application/json"}
        params = {"ipAddress": value, "maxAgeInDays": self._max_age_days}
        url = f"{self._base_url}/check"
        if self._client is not None:
            return self._client.get(url, headers=headers, params=params, timeout=self._timeout)
        with httpx.Client(timeout=self._timeout) as client:
            return client.get(url, headers=headers, params=params)

    def _map(self, value: str, payload: dict) -> EnrichmentData:
        data = payload.get("data") or {}
        confidence = int(data.get("abuseConfidenceScore", 0) or 0)
        reports = int(data.get("totalReports", 0) or 0)
        stats = {
            "abuse_confidence_score": confidence,
            "total_reports": reports,
        }
        details = {
            "isp": data.get("isp"),
            "domain": data.get("domain"),
            "usage_type": data.get("usageType"),
            "country_code": data.get("countryCode"),
            "is_whitelisted": data.get("isWhitelisted"),
            "hostnames": list(data.get("hostnames") or [])[:10],
        }
        return EnrichmentData(
            source=SOURCE,
            type="ip",
            value=value,
            found=True,
            verdict=self._verdict(confidence),
            stats=stats,
            permalink=f"https://www.abuseipdb.com/check/{value}",
            details={key: value_ for key, value_ in details.items() if value_ not in (None, [], "")},
        )

    @staticmethod
    def _verdict(confidence: int) -> str:
        if confidence >= ABUSE_MALICIOUS_MIN:
            return VERDICT_MALICIOUS
        if confidence >= ABUSE_SUSPICIOUS_MIN:
            return VERDICT_SUSPICIOUS
        return VERDICT_HARMLESS
