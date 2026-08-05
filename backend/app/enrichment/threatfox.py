"""abuse.ch ThreatFox IOC search enrichment."""

from __future__ import annotations

import httpx

from app.config import settings
from app.enrichment.base import (
    VERDICT_MALICIOUS,
    VERDICT_SUSPICIOUS,
    VERDICT_UNKNOWN,
    EnrichmentData,
    EnrichmentError,
    EnrichmentTimeout,
    UnsupportedIOCType,
)

SOURCE = "threatfox"
SUPPORTED_TYPES = frozenset({"ip", "domain", "url", "hash"})


def _threatfox_endpoint(base_url: str) -> str:
    """ThreatFox nginx requires a trailing slash; without it POST returns HTML 301."""
    return base_url.rstrip("/") + "/"


class ThreatFoxClient:
    def __init__(
        self,
        api_key: str | None = None,
        *,
        base_url: str | None = None,
        timeout: float | None = None,
        client: httpx.Client | None = None,
    ) -> None:
        self._api_key = api_key if api_key is not None else settings.threatfox_api_key
        self._base_url = _threatfox_endpoint(base_url or settings.threatfox_base_url)
        self._timeout = timeout if timeout is not None else settings.threatfox_timeout_seconds
        self._client = client

    def enrich(self, ioc_type: str, value: str) -> EnrichmentData:
        if ioc_type not in SUPPORTED_TYPES:
            raise UnsupportedIOCType(f"ThreatFox does not support IOC type '{ioc_type}'")
        if not self._api_key:
            raise EnrichmentError("ThreatFox API key is not configured")

        try:
            response = self._post(value)
        except httpx.TimeoutException as exc:
            raise EnrichmentTimeout(f"ThreatFox request timed out: {exc}") from exc
        except httpx.HTTPError as exc:
            raise EnrichmentError(f"ThreatFox request failed: {exc}") from exc

        if response.status_code in {301, 302, 307, 308}:
            raise EnrichmentError(
                f"ThreatFox redirected (HTTP {response.status_code}); check API URL trailing slash"
            )
        if response.status_code == 401:
            raise EnrichmentError("ThreatFox authentication failed (check Auth-Key)")
        if response.status_code == 429:
            raise EnrichmentError("ThreatFox rate limit exceeded")
        if response.status_code >= 400:
            raise EnrichmentError(f"ThreatFox returned HTTP {response.status_code}")

        try:
            payload = response.json()
        except ValueError as exc:
            snippet = " ".join(response.text.split())[:160]
            raise EnrichmentError(
                f"ThreatFox returned an invalid JSON response "
                f"(HTTP {response.status_code}): {snippet or 'empty body'}"
            ) from exc

        if not isinstance(payload, dict):
            raise EnrichmentError("ThreatFox returned an unexpected JSON payload")

        # Some auth failures arrive as 200 with {"error": "Unauthorized"}.
        err = payload.get("error")
        if err:
            raise EnrichmentError(f"ThreatFox error: {err}")

        return self._map(ioc_type, value, payload)

    def _post(self, value: str) -> httpx.Response:
        headers = {
            "Auth-Key": self._api_key,
            "Accept": "application/json",
            "Content-Type": "application/json",
        }
        body = {"query": "search_ioc", "search_term": value}
        if self._client is not None:
            return self._client.post(
                self._base_url, headers=headers, json=body, timeout=self._timeout
            )
        with httpx.Client(timeout=self._timeout, follow_redirects=False) as client:
            return client.post(self._base_url, headers=headers, json=body)

    def _map(self, ioc_type: str, value: str, payload: dict) -> EnrichmentData:
        query_status = str(payload.get("query_status") or "").lower()
        data = payload.get("data") or []
        if query_status in {"no_result", "not_found"} or not data:
            return EnrichmentData(
                source=SOURCE,
                type=ioc_type,
                value=value,
                found=False,
                verdict=VERDICT_UNKNOWN,
                permalink="https://threatfox.abuse.ch/",
            )

        if not isinstance(data, list):
            data = [data]

        malware: list[str] = []
        threat_types: list[str] = []
        tags: list[str] = []
        confidence_max = 0
        for item in data[:20]:
            if not isinstance(item, dict):
                continue
            family = item.get("malware_printable") or item.get("malware")
            if family and str(family) not in malware:
                malware.append(str(family))
            threat = item.get("threat_type") or item.get("threat_type_desc")
            if threat and str(threat) not in threat_types:
                threat_types.append(str(threat))
            for tag in item.get("tags") or []:
                text = str(tag).strip().lower()
                if text and text not in tags:
                    tags.append(text)
            conf = item.get("confidence_level")
            if conf is not None:
                try:
                    confidence_max = max(confidence_max, int(conf))
                except (TypeError, ValueError):
                    pass

        verdict = VERDICT_SUSPICIOUS
        if confidence_max >= 75 or malware:
            verdict = VERDICT_MALICIOUS

        return EnrichmentData(
            source=SOURCE,
            type=ioc_type,
            value=value,
            found=True,
            verdict=verdict,
            stats={"hit_count": len(data), "confidence_max": confidence_max},
            permalink="https://threatfox.abuse.ch/browse.php",
            tags=tags[:12],
            details={
                "malware_families": malware[:8],
                "threat_types": threat_types[:8],
                "confidence_max": confidence_max,
                "hit_count": len(data),
            },
        )
