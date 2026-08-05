"""Tests for the executable knowledge base seed loader."""

from __future__ import annotations

import json

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.database import get_db
from app.kb_seed import seed_executable_kb
from app.main import app
from app.models import ExecutableKBEntry


def _db_from_client() -> tuple[object, object]:
    generator = app.dependency_overrides[get_db]()
    return next(generator), generator


def test_seed_loads_representative_windows_entries(client: TestClient) -> None:
    db, generator = _db_from_client()
    try:
        processed = seed_executable_kb(db)
        entries = list(
            db.scalars(
                select(ExecutableKBEntry).where(ExecutableKBEntry.os == "windows")
            )
        )

        assert processed >= 4
        assert {entry.filename for entry in entries} >= {
            "cmd.exe",
            "powershell.exe",
            "wscript.exe",
            "explorer.exe",
        }
        powershell = next(entry for entry in entries if entry.filename == "powershell.exe")
        assert "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" in powershell.canonical_paths
        assert "lolbin" in powershell.tags
        assert powershell.vendor == "Microsoft"
    finally:
        db.close()
        try:
            next(generator)
        except StopIteration:
            pass


def test_seed_is_idempotent_and_updates_existing_entry(client: TestClient, tmp_path) -> None:
    seed_path = tmp_path / "executable_kb.json"
    seed_path.write_text(
        json.dumps(
            [
                {
                    "filename": "cmd.exe",
                    "canonical_paths": ["C:\\Custom\\cmd.exe"],
                    "os": "windows",
                    "product_name": "Updated command processor",
                    "vendor": "Microsoft",
                    "description": "Updated description",
                    "expected_signer": "Microsoft",
                    "known_misuse_notes": "Updated notes",
                    "tags": ["system_binary", "updated"],
                }
            ]
        ),
        encoding="utf-8",
    )

    db, generator = _db_from_client()
    try:
        assert seed_executable_kb(db, seed_path) == 1
        assert seed_executable_kb(db, seed_path) == 1
        entries = list(db.scalars(select(ExecutableKBEntry)))
        assert len(entries) == 1
        assert entries[0].canonical_paths == ["C:\\Custom\\cmd.exe"]
        assert entries[0].tags == ["system_binary", "updated"]
        assert entries[0].description == "Updated description"
    finally:
        db.close()
        try:
            next(generator)
        except StopIteration:
            pass
