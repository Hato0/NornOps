"""Fail-open Redis cache for normalized file reputation results."""

from __future__ import annotations

import json
import logging
from typing import Any, Protocol

logger = logging.getLogger(__name__)


class RedisLike(Protocol):
    def get(self, key: str): ...
    def setex(self, key: str, time: int, value: str): ...


class ReputationCache:
    def __init__(self, client: RedisLike | None, ttl_seconds: int = 86400):
        self._client = client
        self._ttl_seconds = ttl_seconds

    @staticmethod
    def key(file_hash: str) -> str:
        return f"reputation:v1:sha:{file_hash.lower()}"

    def get(self, file_hash: str) -> dict[str, Any] | None:
        if self._client is None:
            return None
        key = self.key(file_hash)
        try:
            raw = self._client.get(key)
            if not raw:
                return None
            return json.loads(raw)
        except Exception as exc:
            logger.warning("reputation cache read failed for %s: %s", key, exc)
            return None

    def set(self, file_hash: str, value: dict[str, Any]) -> None:
        if self._client is None:
            return
        key = self.key(file_hash)
        try:
            self._client.setex(key, self._ttl_seconds, json.dumps(value))
        except Exception as exc:
            logger.warning("reputation cache write failed for %s: %s", key, exc)


def build_reputation_cache() -> ReputationCache:
    from app.config import settings

    if not settings.cache_enabled or not settings.redis_url:
        return ReputationCache(None, settings.reputation_cache_ttl_seconds)
    try:
        import redis

        client = redis.Redis.from_url(
            settings.redis_url,
            socket_connect_timeout=settings.redis_socket_timeout_seconds,
            socket_timeout=settings.redis_socket_timeout_seconds,
            decode_responses=True,
        )
        return ReputationCache(client, settings.reputation_cache_ttl_seconds)
    except Exception as exc:
        logger.warning("reputation cache disabled: %s", exc)
        return ReputationCache(None, settings.reputation_cache_ttl_seconds)
