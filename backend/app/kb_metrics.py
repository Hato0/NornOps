"""Lightweight executable-KB usage counters and last-import snapshot.

Process-local counters are intentionally simple: they reset on restart and need
no Redis or orchestration. Import runs write a small JSON manifest so operators
can see the latest upsert counts from the stats endpoint.
"""

from __future__ import annotations

import json
import logging
import threading
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

LOGGER = logging.getLogger("nornops.kb_metrics")

DEFAULT_IMPORT_MANIFEST_PATH = (
    Path(__file__).with_name("data") / "kb_import_last.json"
)

_lock = threading.Lock()
_path_queries = 0
_kb_hits = 0
_kb_misses = 0
_expected_path_hits = 0


@dataclass(frozen=True)
class PathUsageSnapshot:
    total_queries: int
    kb_hits: int
    kb_misses: int
    expected_path_hits: int
    hit_rate: float


@dataclass(frozen=True)
class ImportManifest:
    finished_at: str
    source: str
    dry_run: bool
    source_records: int
    accepted_records: int
    rejected_records: int
    merged_records: int
    inserted: int
    updated: int
    batches_committed: int


def reset_path_usage_counters() -> None:
    """Clear in-process path-analysis counters (tests / process restart)."""
    global _path_queries, _kb_hits, _kb_misses, _expected_path_hits
    with _lock:
        _path_queries = 0
        _kb_hits = 0
        _kb_misses = 0
        _expected_path_hits = 0


def record_path_analysis(*, kb_hit: bool, expected_path_match: bool) -> None:
    """Record one Path Encyclopedia analysis against the executable KB."""
    global _path_queries, _kb_hits, _kb_misses, _expected_path_hits
    with _lock:
        _path_queries += 1
        if kb_hit:
            _kb_hits += 1
        else:
            _kb_misses += 1
        if expected_path_match:
            _expected_path_hits += 1
    LOGGER.info(
        "path_kb_lookup hit=%s expected_path=%s",
        kb_hit,
        expected_path_match,
    )


def path_usage_snapshot() -> PathUsageSnapshot:
    with _lock:
        total = _path_queries
        hits = _kb_hits
        misses = _kb_misses
        expected = _expected_path_hits
    rate = (hits / total) if total else 0.0
    return PathUsageSnapshot(
        total_queries=total,
        kb_hits=hits,
        kb_misses=misses,
        expected_path_hits=expected,
        hit_rate=round(rate, 4),
    )


def write_import_manifest(
    *,
    source: str,
    dry_run: bool,
    source_records: int,
    accepted_records: int,
    rejected_records: int,
    merged_records: int,
    inserted: int,
    updated: int,
    batches_committed: int,
    path: Path = DEFAULT_IMPORT_MANIFEST_PATH,
) -> ImportManifest:
    """Persist the latest import result for the stats endpoint / operators."""
    manifest = ImportManifest(
        finished_at=datetime.now(timezone.utc).isoformat(),
        source=source,
        dry_run=dry_run,
        source_records=source_records,
        accepted_records=accepted_records,
        rejected_records=rejected_records,
        merged_records=merged_records,
        inserted=inserted,
        updated=updated,
        batches_committed=batches_committed,
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(asdict(manifest), indent=2) + "\n", encoding="utf-8")
    LOGGER.info(
        "KB import finished source=%s dry_run=%s inserted=%d updated=%d merged=%d",
        source,
        dry_run,
        inserted,
        updated,
        merged_records,
    )
    return manifest


def read_import_manifest(path: Path = DEFAULT_IMPORT_MANIFEST_PATH) -> ImportManifest | None:
    if not path.is_file():
        return None
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
        return ImportManifest(**payload)
    except (OSError, TypeError, ValueError, json.JSONDecodeError) as exc:
        LOGGER.warning("Ignoring unreadable KB import manifest %s: %s", path, exc)
        return None
