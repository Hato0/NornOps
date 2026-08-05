"""Tests for KB usage metrics, stats endpoint, and update script helpers."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from app.database import get_db
from app.kb_metrics import (
    path_usage_snapshot,
    read_import_manifest,
    record_path_analysis,
    reset_path_usage_counters,
    write_import_manifest,
)
from app.kb_seed import seed_executable_kb
from app.main import app


def _seeded_db():
    generator = app.dependency_overrides[get_db]()
    db = next(generator)
    seed_executable_kb(db)
    return db, generator


def _close(db, generator) -> None:
    db.close()
    try:
        next(generator)
    except StopIteration:
        pass


def test_path_usage_counters_track_hits_and_misses() -> None:
    reset_path_usage_counters()
    record_path_analysis(kb_hit=True, expected_path_match=True)
    record_path_analysis(kb_hit=True, expected_path_match=False)
    record_path_analysis(kb_hit=False, expected_path_match=False)
    snap = path_usage_snapshot()
    assert snap.total_queries == 3
    assert snap.kb_hits == 2
    assert snap.kb_misses == 1
    assert snap.expected_path_hits == 1
    assert snap.hit_rate == 0.6667


def test_import_manifest_round_trip(tmp_path: Path) -> None:
    path = tmp_path / "kb_import_last.json"
    written = write_import_manifest(
        source="https://example.test/x.json",
        dry_run=False,
        source_records=10,
        accepted_records=9,
        rejected_records=1,
        merged_records=8,
        inserted=3,
        updated=5,
        batches_committed=1,
        path=path,
    )
    loaded = read_import_manifest(path)
    assert loaded is not None
    assert loaded.source == written.source
    assert loaded.inserted == 3
    assert loaded.updated == 5
    assert path.read_text(encoding="utf-8").startswith("{")


def test_kb_stats_endpoint_reports_counts_and_hit_rate(client: TestClient) -> None:
    reset_path_usage_counters()
    db, generator = _seeded_db()
    try:
        hit = client.post(
            "/v1/path/encyclopedia",
            json={"path": r"C:\Windows\System32\cmd.exe", "os": "windows"},
        )
        miss = client.post(
            "/v1/path/encyclopedia",
            json={"path": r"C:\Program Files\Contoso\agent.exe", "os": "windows"},
        )
        assert hit.status_code == 200
        assert miss.status_code == 200
        assert hit.json()["signals"]["kb_match"] is True
        assert miss.json()["signals"]["kb_match"] is False

        stats = client.get("/v1/kb/stats")
        assert stats.status_code == 200
        body = stats.json()
        assert body["entry_count"] >= 5
        assert body["path_usage"]["total_queries"] == 2
        assert body["path_usage"]["kb_hits"] == 1
        assert body["path_usage"]["kb_misses"] == 1
        assert body["path_usage"]["hit_rate"] == 0.5
        assert body["path_usage"]["expected_path_hits"] == 1
    finally:
        _close(db, generator)


def test_update_script_is_idempotent_against_local_source(client: TestClient, tmp_path: Path) -> None:
    from app.kb_update import run_kb_update

    source = tmp_path / "snapshot.json"
    source.write_text(
        json.dumps(
            [
                {
                    "filename": "notepad.exe",
                    "path": "C:/Windows/System32/notepad.exe",
                    "product": "Notepad",
                    "vendor": "Microsoft",
                    "tags": ["system_binary"],
                }
            ]
        ),
        encoding="utf-8",
    )
    db, generator = _seeded_db()
    try:
        before = client.get("/v1/kb/stats").json()["entry_count"]
        first = run_kb_update(source=str(source), db=db)
        second = run_kb_update(source=str(source), db=db)
        after = client.get("/v1/kb/stats").json()["entry_count"]

        assert first.inserted == 1
        assert first.updated == 0
        assert second.inserted == 0
        assert second.updated == 1
        assert after == before + 1

        # Seeded cmd.exe still resolves after re-import.
        cmd = client.post(
            "/v1/path/encyclopedia",
            json={"path": r"C:\Windows\System32\cmd.exe", "os": "windows"},
        )
        assert cmd.status_code == 200
        assert cmd.json()["signals"]["kb_match"] is True
        assert cmd.json()["summary"]["verdict"] == "likely_legit"
    finally:
        _close(db, generator)
