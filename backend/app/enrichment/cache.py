"""Optional Redis cache for per-source enrichment results.

The cache stores one entry per (source, IOC type, IOC value) so that repeat
lookups for the same indicator skip the external API call.

Cache key format (documented and stable):

    enrich:v2:{source}:{ioc_type}:{value}

- ``enrich``   fixed namespace for enrichment data.
- ``v3``       schema version; bump if the stored ``EnrichmentData`` shape or
               per-source verdict mapping changes.
- ``source``   enrichment source name (e.g. ``virustotal``, ``abuseipdb``, ``anyrun``).
- ``ioc_type`` normalized IOC type (``ip``, ``domain``, ``url``, ``hash``, ...).
- ``value``    the already-normalized IOC value.

Values are stored as ``EnrichmentData`` JSON. Every Redis interaction is wrapped
so that a missing or misbehaving Redis never breaks enrichment: on any error the
cache silently degrades to a miss / no-op.
"""

from __future__ import annotations

import logging
from typing import Protocol

from app.config import settings
from app.enrichment.base import EnrichmentData

logger = logging.getLogger(__name__)

KEY_PREFIX = "enrich:v3"


class RedisLike(Protocol):
    def get(self, key: str): ...
    def setex(self, key: str, time: int, value: str): ...


class EnrichmentCache:
    """Read-through/write-through cache over a Redis-like client.

    A ``None`` client disables the cache entirely (all reads miss, all writes
    are no-ops), which is the safe default when Redis is not configured.
    """

    def __init__(
        self,
        client: RedisLike | None,
        *,
        ttl_seconds: int,
        ttl_not_found_seconds: int,
    ) -> None:
        self._client = client
        self._ttl_seconds = ttl_seconds
        self._ttl_not_found_seconds = ttl_not_found_seconds

    @property
    def enabled(self) -> bool:
        return self._client is not None

    @staticmethod
    def key(source: str, ioc_type: str, value: str) -> str:
        return f"{KEY_PREFIX}:{source}:{ioc_type}:{value}"

    def get(self, source: str, ioc_type: str, value: str) -> EnrichmentData | None:
        if self._client is None:
            return None
        key = self.key(source, ioc_type, value)
        try:
            raw = self._client.get(key)
        except Exception as exc:  # Redis down/unreachable -> treat as a miss.
            logger.warning("enrichment cache get failed for %s: %s", key, exc)
            return None
        if not raw:
            return None
        try:
            return EnrichmentData.model_validate_json(raw)
        except Exception as exc:  # Corrupt/incompatible payload -> miss.
            logger.warning("enrichment cache decode failed for %s: %s", key, exc)
            return None

    def set(self, source: str, ioc_type: str, value: str, data: EnrichmentData) -> None:
        if self._client is None:
            return
        key = self.key(source, ioc_type, value)
        # Re-check "not found" results sooner; they are cheap to re-confirm and
        # more likely to change than an established malicious/harmless verdict.
        ttl = self._ttl_seconds if data.found else self._ttl_not_found_seconds
        try:
            self._client.setex(key, ttl, data.model_dump_json())
        except Exception as exc:  # Never let a cache write break enrichment.
            logger.warning("enrichment cache set failed for %s: %s", key, exc)


def build_cache() -> EnrichmentCache:
    """Build the cache from settings; disabled when Redis isn't configured."""
    if not settings.cache_enabled or not settings.redis_url:
        return EnrichmentCache(
            None,
            ttl_seconds=settings.cache_ttl_seconds,
            ttl_not_found_seconds=settings.cache_ttl_not_found_seconds,
        )
    client: RedisLike | None = None
    try:
        import redis  # imported lazily so the dependency is optional

        client = redis.Redis.from_url(
            settings.redis_url,
            socket_connect_timeout=settings.redis_socket_timeout_seconds,
            socket_timeout=settings.redis_socket_timeout_seconds,
            decode_responses=True,
        )
    except Exception as exc:  # bad URL or redis not installed -> run without cache
        logger.warning("enrichment cache disabled (Redis unavailable): %s", exc)
        client = None
    return EnrichmentCache(
        client,
        ttl_seconds=settings.cache_ttl_seconds,
        ttl_not_found_seconds=settings.cache_ttl_not_found_seconds,
    )
