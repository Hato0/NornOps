"""Seed and maintain the small built-in executable knowledge base."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import SessionLocal
from app.models import ExecutableKBEntry

DEFAULT_SEED_PATH = Path(__file__).with_name("data") / "executable_kb.json"
SOFTWARE_SEED_PATH = Path(__file__).with_name("data") / "software_kb.json"


def load_executable_kb_seed(path: Path = DEFAULT_SEED_PATH) -> list[dict[str, Any]]:
    """Load and validate a static executable KB seed file."""
    with path.open(encoding="utf-8") as seed_file:
        entries = json.load(seed_file)
    if not isinstance(entries, list):
        raise ValueError("Executable KB seed must be a JSON list")
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("Executable KB seed entries must be objects")
        for field in ("filename", "canonical_paths", "os", "tags"):
            if field not in entry:
                raise ValueError(f"Executable KB entry is missing {field!r}")
        if not isinstance(entry["canonical_paths"], list) or not isinstance(entry["tags"], list):
            raise ValueError("Executable KB paths and tags must be lists")
    return entries


def _upsert_entries(db: Session, entries: list[dict[str, Any]]) -> int:
    processed = 0
    for entry in entries:
        values = dict(entry)
        # Windows filenames are matched case-insensitively; store lowercase.
        if values.get("os") == "windows" and isinstance(values.get("filename"), str):
            values["filename"] = values["filename"].lower()
        existing = db.scalar(
            select(ExecutableKBEntry).where(
                ExecutableKBEntry.os == values["os"],
                ExecutableKBEntry.filename == values["filename"],
            )
        )
        if existing is None:
            db.add(ExecutableKBEntry(**values))
        else:
            for field, value in values.items():
                setattr(existing, field, value)
        processed += 1
    return processed


def seed_executable_kb(
    db: Session,
    path: Path = DEFAULT_SEED_PATH,
    *,
    software_path: Path | None = SOFTWARE_SEED_PATH,
) -> int:
    """Insert or update seed + software catalog entries; return processed count."""
    entries = load_executable_kb_seed(path)
    if software_path is not None and software_path.exists():
        entries.extend(load_executable_kb_seed(software_path))
    processed = _upsert_entries(db, entries)
    db.commit()
    return processed


if __name__ == "__main__":
    with SessionLocal() as db:
        print(f"Processed {seed_executable_kb(db)} executable KB entries.")
