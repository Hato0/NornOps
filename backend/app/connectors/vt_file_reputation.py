"""VirusTotal file reputation connector with fail-open caching."""

from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass
from pathlib import Path

import httpx

from app.connectors.reputation_cache import ReputationCache, build_reputation_cache
from app.config import settings

_HASH_RE = re.compile(r"^(?:[a-fA-F0-9]{40}|[a-fA-F0-9]{64})$")


@dataclass(frozen=True)
class FileReputation:
    detection_count: int
    total_engines: int
    tags: list[str]
    categories: list[str]
    verdict: str
    error: str | None = None

    @classmethod
    def unknown(cls, reason: str) -> "FileReputation":
        return cls(0, 0, [], [], "unknown", reason)

    def as_dict(self) -> dict:
        return asdict(self)


class VirusTotalFileReputation:
    def __init__(
        self,
        api_key: str | None = None,
        *,
        base_url: str | None = None,
        timeout: float | None = None,
        client: httpx.Client | None = None,
        cache: ReputationCache | None = None,
    ) -> None:
        self._api_key = api_key if api_key is not None else settings.virustotal_api_key
        self._base_url = (base_url or settings.virustotal_base_url).rstrip("/")
        self._timeout = timeout if timeout is not None else settings.virustotal_timeout_seconds
        self._client = client
        self._cache = cache if cache is not None else build_reputation_cache()

    def lookup(self, file_hash: str | None = None, path: str | None = None) -> FileReputation:
        normalized_hash = self._resolve_hash(file_hash, path)
        if normalized_hash is None:
            return FileReputation.unknown("No SHA-1/SHA-256 hash supplied or readable local file found")
        if not self._api_key:
            return FileReputation.unknown("VirusTotal API key is not configured")

        cached = self._cache.get(normalized_hash)
        if cached is not None:
            try:
                return FileReputation(**cached)
            except (TypeError, ValueError):
                pass

        try:
            response = self._get(f"{self._base_url}/files/{normalized_hash}")
            result = self._map_response(response, normalized_hash)
        except httpx.TimeoutException:
            result = FileReputation.unknown("VirusTotal request timed out")
        except httpx.HTTPError as exc:
            result = FileReputation.unknown(f"VirusTotal request failed: {exc}")
        except (TypeError, ValueError) as exc:
            result = FileReputation.unknown(f"VirusTotal response was invalid: {exc}")
        self._cache.set(normalized_hash, result.as_dict())
        return result

    def _get(self, url: str) -> httpx.Response:
        headers = {"x-apikey": self._api_key or ""}
        if self._client is not None:
            return self._client.get(url, headers=headers, timeout=self._timeout)
        with httpx.Client(timeout=self._timeout) as client:
            return client.get(url, headers=headers)

    @staticmethod
    def _resolve_hash(file_hash: str | None, path: str | None) -> str | None:
        if file_hash:
            normalized = file_hash.strip().lower()
            return normalized if _HASH_RE.fullmatch(normalized) else None
        if path:
            candidate = Path(path)
            try:
                if candidate.is_file():
                    digest = hashlib.sha256()
                    with candidate.open("rb") as file_handle:
                        for chunk in iter(lambda: file_handle.read(1024 * 1024), b""):
                            digest.update(chunk)
                    return digest.hexdigest()
            except OSError:
                return None
        return None

    @staticmethod
    def _map_response(response: httpx.Response, file_hash: str) -> FileReputation:
        if response.status_code == 404:
            return FileReputation.unknown("File hash was not found by VirusTotal")
        if response.status_code == 401:
            return FileReputation.unknown("VirusTotal authentication failed")
        if response.status_code == 429:
            return FileReputation.unknown("VirusTotal rate limit exceeded")
        if response.status_code >= 400:
            return FileReputation.unknown(f"VirusTotal returned HTTP {response.status_code}")

        payload = response.json()
        attributes = (payload.get("data") or {}).get("attributes") or {}
        stats = attributes.get("last_analysis_stats") or {}
        detection_count = int(stats.get("malicious", 0) or 0) + int(stats.get("suspicious", 0) or 0)
        total_engines = sum(int(value or 0) for value in stats.values() if isinstance(value, (int, float)))
        tags = [str(tag) for tag in attributes.get("tags", []) if tag]
        categories = sorted({str(value) for value in (attributes.get("popular_threat_classification", {}).get("suggested_threat_label"),) if value})
        verdict = "malicious" if int(stats.get("malicious", 0) or 0) > 0 else "suspicious" if int(stats.get("suspicious", 0) or 0) > 0 else "clean"
        return FileReputation(detection_count, total_engines, tags, categories, verdict)
