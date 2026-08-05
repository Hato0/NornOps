"""GreyNoise Community API enrichment source (IP only).

Adds internet-noise context: whether an IP is a known internet scanner (``noise``),
part of a benign common-business service (``riot``), and GreyNoise's own
``classification`` (benign / malicious / unknown). Mapped into the shared
`EnrichmentData` shape. No risk scoring here; the client accepts an injected
httpx.Client so a cached/session client can be supplied later.
"""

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

SOURCE = "greynoise"


class GreyNoiseClient:
    def __init__(
        self,
        api_key: str | None = None,
        *,
        base_url: str | None = None,
        timeout: float | None = None,
        client: httpx.Client | None = None,
    ) -> None:
        self._api_key = api_key if api_key is not None else settings.greynoise_api_key
        self._base_url = (base_url or settings.greynoise_base_url).rstrip("/")
        self._timeout = timeout if timeout is not None else settings.greynoise_timeout_seconds
        self._client = client

    def enrich(self, ioc_type: str, value: str) -> EnrichmentData:
        if ioc_type != "ip":
            raise UnsupportedIOCType(f"GreyNoise only supports IP IOCs, got '{ioc_type}'")
        if not self._api_key:
            raise EnrichmentError("GreyNoise API key is not configured")

        try:
            response = self._get(value)
        except httpx.TimeoutException as exc:
            raise EnrichmentTimeout(f"GreyNoise request timed out: {exc}") from exc
        except httpx.HTTPError as exc:
            raise EnrichmentError(f"GreyNoise request failed: {exc}") from exc

        # Community API returns 404 for IPs it has never observed.
        if response.status_code == 404:
            return self._not_found(value)
        if response.status_code == 401:
            raise EnrichmentError("GreyNoise authentication failed (check API key)")
        if response.status_code == 429:
            raise EnrichmentError("GreyNoise rate limit exceeded")
        if response.status_code >= 400:
            raise EnrichmentError(f"GreyNoise returned HTTP {response.status_code}")

        try:
            payload = response.json()
        except ValueError as exc:
            raise EnrichmentError("GreyNoise returned an invalid JSON response") from exc

        return self._map(value, payload)

    def _get(self, value: str) -> httpx.Response:
        headers = {"key": self._api_key, "Accept": "application/json"}
        url = f"{self._base_url}/{value}"
        if self._client is not None:
            return self._client.get(url, headers=headers, timeout=self._timeout)
        with httpx.Client(timeout=self._timeout) as client:
            return client.get(url, headers=headers)

    def _not_found(self, value: str) -> EnrichmentData:
        return EnrichmentData(
            source=SOURCE,
            type="ip",
            value=value,
            found=False,
            verdict=VERDICT_UNKNOWN,
            permalink=self._permalink(value),
        )

    def _map(self, value: str, payload: dict) -> EnrichmentData:
        classification = payload.get("classification")
        noise = bool(payload.get("noise"))
        riot = bool(payload.get("riot"))
        name = payload.get("name")
        last_seen = payload.get("last_seen")

        tags: list[str] = []
        if classification:
            tags.append(str(classification))
        if noise:
            tags.append("noise")
        if riot:
            tags.append("riot")
        if name and str(name).lower() != "unknown":
            tags.append(str(name))

        return EnrichmentData(
            source=SOURCE,
            type="ip",
            value=value,
            # An observed IP is "found" even if its classification is unknown.
            found=noise or riot or bool(classification),
            verdict=self._verdict(classification, noise=noise, riot=riot),
            stats={"noise": int(noise), "riot": int(riot)},
            permalink=payload.get("link") or self._permalink(value),
            tags=tags,
            details={
                "classification": classification,
                "noise": noise,
                "riot": riot,
                "name": name,
                "last_seen": last_seen,
            },
        )

    @staticmethod
    def _permalink(value: str) -> str:
        return f"https://viz.greynoise.io/ip/{value}"

    @staticmethod
    def _verdict(classification, *, noise: bool = False, riot: bool = False) -> str:
        text = str(classification or "").strip().lower()
        if text == "malicious":
            return VERDICT_MALICIOUS
        if text == "benign" or riot:
            return VERDICT_HARMLESS
        # Internet scanners without a clear class are still actionable signal.
        if noise:
            return VERDICT_SUSPICIOUS
        return VERDICT_UNKNOWN
