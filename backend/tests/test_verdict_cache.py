"""Tests for Redis verdict-level enrich cache."""

from __future__ import annotations

from datetime import datetime, timezone

from app.enrichment.verdict import Verdict
from app.enrichment.verdict_cache import VerdictCache
from app.routers import ioc as ioc_router


class _FakeRedis:
    def __init__(self) -> None:
        self.store: dict[str, str] = {}

    def get(self, key: str):
        return self.store.get(key)

    def setex(self, key: str, time: int, value: str):
        self.store[key] = value


def _sample_verdict() -> Verdict:
    return Verdict(
        type="ip",
        value="8.8.8.8",
        score=0,
        label="clean",
        explanation="No detections.",
        confidence=100,
        confidence_label="high",
        sources=[],
        ai_context=None,
        site_meta=None,
        timestamp=datetime.now(timezone.utc),
    )


def test_verdict_cache_roundtrip() -> None:
    cache = VerdictCache(_FakeRedis(), ttl_seconds=86400)
    verdict = _sample_verdict()
    stored = cache.set("ip", "8.8.8.8", verdict, enable_ai=True)
    assert stored is not None
    hit = cache.get("ip", "8.8.8.8", enable_ai=True)
    assert hit is not None
    assert hit.verdict.value == "8.8.8.8"
    assert cache.get("ip", "8.8.8.8", enable_ai=False) is None


def test_enrich_uses_verdict_cache(client, monkeypatch) -> None:
    fake = VerdictCache(_FakeRedis(), ttl_seconds=86400)
    monkeypatch.setattr(ioc_router, "_verdict_cache", fake)

    called = {"build": 0}

    def _fake_build(bundle, *, enable_ai=True):
        called["build"] += 1
        return _sample_verdict()

    monkeypatch.setattr(ioc_router, "build_verdict", _fake_build)

    first = client.post("/v1/ioc/enrich", json={"values": ["8.8.8.8"], "enable_ai": False})
    assert first.status_code == 200
    assert first.json()["results"][0]["cached"] is False
    assert called["build"] == 1

    second = client.post("/v1/ioc/enrich", json={"values": ["8.8.8.8"], "enable_ai": False})
    assert second.status_code == 200
    assert second.json()["results"][0]["cached"] is True
    assert second.json()["results"][0]["cached_at"] is not None
    assert called["build"] == 1


def test_enrich_refresh_bypasses_cache(client, monkeypatch) -> None:
    fake = VerdictCache(_FakeRedis(), ttl_seconds=86400)
    monkeypatch.setattr(ioc_router, "_verdict_cache", fake)

    called = {"build": 0}

    def _fake_build(bundle, *, enable_ai=True):
        called["build"] += 1
        return _sample_verdict()

    monkeypatch.setattr(ioc_router, "build_verdict", _fake_build)

    client.post("/v1/ioc/enrich", json={"values": ["8.8.8.8"], "enable_ai": False})
    refreshed = client.post(
        "/v1/ioc/enrich",
        json={"values": ["8.8.8.8"], "enable_ai": False, "refresh": True},
    )
    assert refreshed.status_code == 200
    assert refreshed.json()["results"][0]["cached"] is False
    assert called["build"] == 2
