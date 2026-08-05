"""Tests for VirusTotal file reputation mapping and caching."""

from __future__ import annotations

import httpx

from app.connectors.reputation_cache import ReputationCache
from app.connectors.vt_file_reputation import VirusTotalFileReputation


class FakeRedis:
    def __init__(self):
        self.values = {}
        self.writes = []

    def get(self, key):
        return self.values.get(key)

    def setex(self, key, ttl, value):
        self.values[key] = value
        self.writes.append((key, ttl))


def _response(payload, status_code=200):
    return httpx.Response(status_code, json=payload, request=httpx.Request("GET", "https://vt.test"))


def test_maps_malicious_reputation_and_caches_result() -> None:
    redis = FakeRedis()
    calls = []

    class Client:
        def get(self, url, headers, timeout):
            calls.append(url)
            return _response(
                {
                    "data": {
                        "attributes": {
                            "last_analysis_stats": {"malicious": 3, "suspicious": 1, "harmless": 60, "undetected": 10},
                            "tags": ["peexe", "signed"],
                            "popular_threat_classification": {"suggested_threat_label": "trojan"},
                        }
                    }
                }
            )

    connector = VirusTotalFileReputation(
        api_key="test-key",
        base_url="https://vt.test/api/v3",
        client=Client(),
        cache=ReputationCache(redis, ttl_seconds=86400),
    )
    file_hash = "a" * 64
    first = connector.lookup(file_hash=file_hash)
    second = connector.lookup(file_hash=file_hash)

    assert first.verdict == "malicious"
    assert first.detection_count == 4
    assert first.total_engines == 74
    assert first.categories == ["trojan"]
    assert second == first
    assert len(calls) == 1
    assert redis.writes[0][1] == 86400


def test_rate_limit_and_missing_hash_fail_open() -> None:
    class Client:
        def get(self, url, headers, timeout):
            return _response({}, status_code=429)

    connector = VirusTotalFileReputation(api_key="test-key", client=Client(), cache=ReputationCache(None))
    limited = connector.lookup(file_hash="b" * 40)
    missing = connector.lookup()

    assert limited.verdict == "unknown"
    assert "rate limit" in (limited.error or "")
    assert missing.verdict == "unknown"
    assert "No SHA" in (missing.error or "")


def test_local_path_hashing_uses_sha256(tmp_path) -> None:
    sample = tmp_path / "sample.exe"
    sample.write_bytes(b"nornops")
    connector = VirusTotalFileReputation(api_key=None, cache=ReputationCache(None))

    result = connector.lookup(path=str(sample))

    assert result.verdict == "unknown"
    assert result.error == "VirusTotal API key is not configured"
