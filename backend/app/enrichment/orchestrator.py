"""Enrichment orchestration.

Runs the configured enrichment sources for a single normalized IOC in parallel,
bounded by an overall wall-clock deadline, and merges the outcomes into one
`EnrichmentBundle`. Per-source detail is preserved. No scoring/aggregation of
verdicts happens here.
"""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from dataclasses import dataclass
from typing import Iterable, Protocol

from pydantic import BaseModel, Field

from app.config import settings
from app.enrichment.abuseipdb import SOURCE as ABUSEIPDB_SOURCE
from app.enrichment.abuseipdb import AbuseIPDBClient
from app.enrichment.anyrun import SOURCE as ANYRUN_SOURCE
from app.enrichment.anyrun import AnyRunClient
from app.enrichment.base import (
    EnrichmentData,
    EnrichmentError,
    EnrichmentTimeout,
    UnsupportedIOCType,
)
from app.enrichment.cache import EnrichmentCache, build_cache
from app.enrichment.greynoise import SOURCE as GREYNOISE_SOURCE
from app.enrichment.greynoise import GreyNoiseClient
from app.enrichment.otx import SOURCE as OTX_SOURCE
from app.enrichment.otx import OTXClient
from app.enrichment.threatfox import SOURCE as THREATFOX_SOURCE
from app.enrichment.threatfox import ThreatFoxClient
from app.enrichment.urlhaus import SOURCE as URLHAUS_SOURCE
from app.enrichment.urlhaus import URLhausClient
from app.enrichment.virustotal import SOURCE as VIRUSTOTAL_SOURCE
from app.enrichment.virustotal import VirusTotalClient
from app.ioc_normalization import NormalizedIOC

STATUS_OK = "ok"
STATUS_ERROR = "error"
STATUS_TIMEOUT = "timeout"
STATUS_UNSUPPORTED = "unsupported"

# Cap recorded error text so a misbehaving provider can't bloat the response,
# while still keeping enough to be useful for debugging.
_MAX_ERROR_LEN = 300


def _short(message: str) -> str:
    message = message.strip()
    return message if len(message) <= _MAX_ERROR_LEN else message[:_MAX_ERROR_LEN] + "…"


class EnrichmentClient(Protocol):
    def enrich(self, ioc_type: str, value: str) -> EnrichmentData: ...


@dataclass(frozen=True)
class Source:
    name: str
    client: EnrichmentClient


class SourceResult(BaseModel):
    source: str
    status: str
    data: EnrichmentData | None = None
    error: str | None = None


class EnrichmentBundle(BaseModel):
    type: str
    value: str
    results: list[SourceResult] = Field(default_factory=list)


def build_default_sources() -> list[Source]:
    """Sources with an API key configured, in a stable order."""
    sources: list[Source] = []
    if settings.virustotal_api_key:
        sources.append(Source(VIRUSTOTAL_SOURCE, VirusTotalClient()))
    if settings.abuseipdb_api_key:
        sources.append(Source(ABUSEIPDB_SOURCE, AbuseIPDBClient()))
    if settings.anyrun_api_key:
        sources.append(Source(ANYRUN_SOURCE, AnyRunClient()))
    if settings.greynoise_api_key:
        sources.append(Source(GREYNOISE_SOURCE, GreyNoiseClient()))
    if settings.otx_api_key:
        sources.append(Source(OTX_SOURCE, OTXClient()))
    if settings.threatfox_api_key:
        sources.append(Source(THREATFOX_SOURCE, ThreatFoxClient()))
    # URLhaus works with or without a key; enable when key set or URLHAUS_ENABLED.
    if settings.urlhaus_api_key or settings.urlhaus_enabled:
        sources.append(Source(URLHAUS_SOURCE, URLhausClient()))
    return sources


class EnrichmentOrchestrator:
    def __init__(
        self,
        sources: Iterable[Source],
        *,
        timeout: float | None = None,
        cache: EnrichmentCache | None = None,
    ) -> None:
        self._sources = list(sources)
        self._timeout = timeout if timeout is not None else settings.enrichment_timeout_seconds
        self._cache = cache if cache is not None else build_cache()

    def enrich(self, ioc: NormalizedIOC) -> EnrichmentBundle:
        bundle = EnrichmentBundle(type=ioc.type, value=ioc.value)
        if not ioc.valid or not self._sources:
            return bundle

        executor = ThreadPoolExecutor(max_workers=len(self._sources))
        try:
            futures = {
                source: executor.submit(self._enrich_source, source, ioc.type, ioc.value)
                for source in self._sources
            }
            deadline = time.monotonic() + self._timeout
            for source in self._sources:
                remaining = max(0.0, deadline - time.monotonic())
                bundle.results.append(self._collect(source, futures[source], remaining))
        finally:
            # Don't block on sources still running; their own client timeout bounds them.
            executor.shutdown(wait=False, cancel_futures=True)

        return bundle

    def _enrich_source(self, source: Source, ioc_type: str, value: str) -> EnrichmentData:
        cached = self._cache.get(source.name, ioc_type, value)
        if cached is not None:
            return cached
        data = source.client.enrich(ioc_type, value)
        self._cache.set(source.name, ioc_type, value, data)
        return data

    @staticmethod
    def _collect(source: Source, future, timeout: float) -> SourceResult:
        try:
            data = future.result(timeout=timeout)
        except FutureTimeout:
            # Overall wall-clock budget exhausted before this source returned.
            return SourceResult(source=source.name, status=STATUS_TIMEOUT, error="source timed out")
        except EnrichmentTimeout as exc:
            # The source's own client timed out talking to its API.
            return SourceResult(source=source.name, status=STATUS_TIMEOUT, error=_short(str(exc)))
        except UnsupportedIOCType:
            return SourceResult(source=source.name, status=STATUS_UNSUPPORTED)
        except EnrichmentError as exc:
            return SourceResult(source=source.name, status=STATUS_ERROR, error=_short(str(exc)))
        except Exception as exc:  # a misbehaving source must not break the bundle
            return SourceResult(source=source.name, status=STATUS_ERROR, error=_short(str(exc)))
        return SourceResult(source=source.name, status=STATUS_OK, data=data)
