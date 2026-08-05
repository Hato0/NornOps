"""Tests for the enrichment Redis cache and its integration in the orchestrator."""

from __future__ import annotations

import pytest

from app.enrichment.base import EnrichmentData
from app.enrichment.cache import KEY_PREFIX, EnrichmentCache
from app.enrichment.orchestrator import EnrichmentOrchestrator, Source
from app.ioc_normalization import NormalizedIOC


class FakeRedis:
    """Minimal in-memory Redis stand-in supporting get/setex."""

    def __init__(self) -> None:
        self.store: dict[str, str] = {}
        self.ttls: dict[str, int] = {}
        self.get_calls = 0
        self.set_calls = 0

    def get(self, key: str):
        self.get_calls += 1
        return self.store.get(key)

    def setex(self, key: str, time: int, value: str):
        self.set_calls += 1
        self.store[key] = value
        self.ttls[key] = time


class BrokenRedis:
    """A client whose every operation fails, to test graceful degradation."""

    def get(self, key: str):
        raise ConnectionError("redis down")

    def setex(self, key: str, time: int, value: str):
        raise ConnectionError("redis down")


class CountingClient:
    """Enrichment source that records how many times it is called."""

    def __init__(self, source: str) -> None:
        self.source = source
        self.calls = 0

    def enrich(self, ioc_type: str, value: str) -> EnrichmentData:
        self.calls += 1
        return EnrichmentData(
            source=self.source, type=ioc_type, value=value, found=True, verdict="malicious"
        )


def _cache(client, *, ttl: int = 3600, ttl_nf: int = 300) -> EnrichmentCache:
    return EnrichmentCache(client, ttl_seconds=ttl, ttl_not_found_seconds=ttl_nf)


def _ioc() -> NormalizedIOC:
    return NormalizedIOC(type="ip", value="8.8.8.8", valid=True)


def test_key_format_is_predictable() -> None:
    assert EnrichmentCache.key("virustotal", "ip", "8.8.8.8") == f"{KEY_PREFIX}:virustotal:ip:8.8.8.8"


def test_disabled_cache_is_a_noop() -> None:
    cache = _cache(None)
    assert cache.enabled is False
    assert cache.get("virustotal", "ip", "8.8.8.8") is None
    # Should not raise even though there is no client.
    cache.set(
        "virustotal",
        "ip",
        "8.8.8.8",
        EnrichmentData(source="virustotal", type="ip", value="8.8.8.8", found=True, verdict="x"),
    )


def test_set_then_get_round_trip() -> None:
    redis = FakeRedis()
    cache = _cache(redis)
    data = EnrichmentData(
        source="virustotal", type="ip", value="8.8.8.8", found=True, verdict="malicious"
    )
    cache.set("virustotal", "ip", "8.8.8.8", data)

    got = cache.get("virustotal", "ip", "8.8.8.8")
    assert got == data
    assert redis.ttls[EnrichmentCache.key("virustotal", "ip", "8.8.8.8")] == 3600


def test_not_found_uses_shorter_ttl() -> None:
    redis = FakeRedis()
    cache = _cache(redis, ttl=3600, ttl_nf=300)
    data = EnrichmentData(
        source="virustotal", type="ip", value="1.1.1.1", found=False, verdict="unknown"
    )
    cache.set("virustotal", "ip", "1.1.1.1", data)
    assert redis.ttls[EnrichmentCache.key("virustotal", "ip", "1.1.1.1")] == 300


def test_broken_redis_degrades_to_miss_and_noop() -> None:
    cache = _cache(BrokenRedis())
    assert cache.get("virustotal", "ip", "8.8.8.8") is None
    # set must swallow the error rather than propagate it.
    cache.set(
        "virustotal",
        "ip",
        "8.8.8.8",
        EnrichmentData(source="virustotal", type="ip", value="8.8.8.8", found=True, verdict="x"),
    )


def test_orchestrator_cache_miss_calls_source_and_populates_cache() -> None:
    redis = FakeRedis()
    client = CountingClient("virustotal")
    orch = EnrichmentOrchestrator(
        [Source("virustotal", client)], timeout=5.0, cache=_cache(redis)
    )

    bundle = orch.enrich(_ioc())

    assert client.calls == 1  # miss -> external call happened
    assert bundle.results[0].status == "ok"
    assert redis.set_calls == 1  # result written to cache
    key = EnrichmentCache.key("virustotal", "ip", "8.8.8.8")
    assert key in redis.store


def test_orchestrator_cache_hit_skips_source_call() -> None:
    redis = FakeRedis()
    client = CountingClient("virustotal")
    cache = _cache(redis)
    orch = EnrichmentOrchestrator([Source("virustotal", client)], timeout=5.0, cache=cache)

    first = orch.enrich(_ioc())
    second = orch.enrich(_ioc())

    assert client.calls == 1  # second lookup served from cache
    assert first.results[0].data == second.results[0].data
    assert redis.set_calls == 1  # only the miss wrote to cache


def test_orchestrator_is_per_source() -> None:
    redis = FakeRedis()
    vt = CountingClient("virustotal")
    au = CountingClient("abuseipdb")
    orch = EnrichmentOrchestrator(
        [Source("virustotal", vt), Source("abuseipdb", au)], timeout=5.0, cache=_cache(redis)
    )

    orch.enrich(_ioc())

    assert EnrichmentCache.key("virustotal", "ip", "8.8.8.8") in redis.store
    assert EnrichmentCache.key("abuseipdb", "ip", "8.8.8.8") in redis.store
    assert vt.calls == 1 and au.calls == 1
