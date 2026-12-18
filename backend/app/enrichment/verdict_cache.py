"""Fail-open Redis cache for full IOC verdict payloads.

Key format:

    verdict:v2:{ioc_type}:{value}:ai={0|1}

Separate AI on/off entries so toggling enable_ai never serves the wrong blob.
TTL defaults to 1 day (VERDICT_CACHE_TTL_SECONDS).
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Protocol

from pydantic import BaseModel, Field

from app.config import settings
from app.enrichment.verdict import Verdict

logger = logging.getLogger(__name__)

KEY_PREFIX = "verdict:v2"


class RedisLike(Protocol):
    def get(self, key: str): ...
    def setex(self, key: str, time: int, value: str): ...


class CachedVerdict(BaseModel):
    verdict: Verdict
    cached_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class VerdictCache:
    def __init__(self, client: RedisLike | None, *, ttl_seconds: int) -> None:
        self._client = client
        self._ttl_seconds = ttl_seconds

    @property
    def enabled(self) -> bool:
        return self._client is not None

    @staticmethod
    def key(ioc_type: str, value: str, *, enable_ai: bool) -> str:
        return f"{KEY_PREFIX}:{ioc_type}:{value}:ai={1 if enable_ai else 0}"

    def get(self, ioc_type: str, value: str, *, enable_ai: bool) -> CachedVerdict | None:
        if self._client is None:
            return None
        key = self.key(ioc_type, value, enable_ai=enable_ai)
        try:
            raw = self._client.get(key)
        except Exception as exc:
            logger.warning("verdict cache get failed for %s: %s", key, exc)
            return None
        if not raw:
            return None
        try:
            entry = CachedVerdict.model_validate_json(raw)
        except Exception as exc:
            logger.warning("verdict cache decode failed for %s: %s", key, exc)
            return None
        # Older deployments stored provider failures for the full verdict TTL.
        if entry.verdict.ai_context and entry.verdict.ai_context.error:
            return None
        return entry

    def set(
        self,
        ioc_type: str,
        value: str,
        verdict: Verdict,
        *,
        enable_ai: bool,
    ) -> CachedVerdict | None:
        if self._client is None or (verdict.ai_context and verdict.ai_context.error):
            return None
        entry = CachedVerdict(verdict=verdict, cached_at=datetime.now(timezone.utc))
        key = self.key(ioc_type, value, enable_ai=enable_ai)
        try:
            self._client.setex(key, self._ttl_seconds, entry.model_dump_json())
        except Exception as exc:
            logger.warning("verdict cache set failed for %s: %s", key, exc)
            return None
        return entry


def build_verdict_cache() -> VerdictCache:
    if not settings.cache_enabled or not settings.redis_url:
        return VerdictCache(None, ttl_seconds=settings.verdict_cache_ttl_seconds)
    client: RedisLike | None = None
    try:
        import redis

        client = redis.Redis.from_url(
            settings.redis_url,
            socket_connect_timeout=settings.redis_socket_timeout_seconds,
            socket_timeout=settings.redis_socket_timeout_seconds,
            decode_responses=True,
        )
    except Exception as exc:
        logger.warning("verdict cache disabled (Redis unavailable): %s", exc)
        client = None
    return VerdictCache(client, ttl_seconds=settings.verdict_cache_ttl_seconds)
