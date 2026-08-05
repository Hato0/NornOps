"""Tests for xCyclopedia KB import normalization and upsert behavior."""

from __future__ import annotations

import csv
import io
import json
import zipfile

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.database import get_db
from app.kb_import import import_xcyclopedia, merge_records, normalize_record
from app.main import app
from app.models import ExecutableKBEntry


def _db():
    generator = app.dependency_overrides[get_db]()
    return next(generator), generator


def _close(db, generator):
    db.close()
    try:
        next(generator)
    except StopIteration:
        pass


def test_normalize_and_merge_duplicate_records() -> None:
    first = normalize_record(
        {
            "FileName": "PowerShell.exe",
            "FilePath": "C:/Windows/System32/WindowsPowerShell/v1.0/powershell.exe",
            "ProductName": "Windows PowerShell",
            "CompanyName": "Microsoft",
            "Tags": ["system_binary"],
        }
    )
    second = normalize_record(
        {
            "filename": "powershell.exe",
            "paths": ["C:\\Windows\\SysWOW64\\WindowsPowerShell\\v1.0\\powershell.exe"],
            "description": "Shell",
            "tags": "scripting;lolbin",
        }
    )
    merged = merge_records([first, second])
    assert len(merged) == 1
    assert merged[0].filename == "powershell.exe"
    assert len(merged[0].canonical_paths) == 2
    assert merged[0].vendor == "Microsoft"
    assert merged[0].description == "Shell"
    assert merged[0].tags == ["lolbin", "scripting", "system_binary"]


def test_import_json_is_idempotent_and_skips_malformed_records(client: TestClient, tmp_path) -> None:
    source = tmp_path / "xcyclopedia.json"
    source.write_text(
        json.dumps(
            [
                {
                    "filename": "winword.exe",
                    "path": "C:/Program Files/Microsoft Office/winword.exe",
                    "product": "Microsoft Word",
                    "vendor": "Microsoft",
                    "description": "Word processor",
                    "tags": ["office"],
                },
                {"product": "Missing filename"},
            ]
        ),
        encoding="utf-8",
    )
    db, generator = _db()
    try:
        first = import_xcyclopedia(db, str(source), batch_size=1)
        second = import_xcyclopedia(db, str(source), batch_size=1)
        assert first.source_records == 2
        assert first.rejected_records == 1
        assert first.inserted == 1
        assert second.inserted == 0
        assert second.updated == 1
        rows = list(db.scalars(select(ExecutableKBEntry)))
        assert len(rows) == 1
        assert rows[0].filename == "winword.exe"
        assert rows[0].canonical_paths == [r"C:\Program Files\Microsoft Office\winword.exe"]

        response = client.get(
            "/v1/kb/executables/search", params={"q": "winword.exe"}
        )
        assert response.status_code == 200
        assert response.json()[0]["product"] == "Microsoft Word"
    finally:
        _close(db, generator)


def test_import_csv_zip_supports_local_xcyclopedia_export(client: TestClient, tmp_path) -> None:
    csv_buffer = io.StringIO()
    writer = csv.DictWriter(csv_buffer, fieldnames=["FileName", "FilePath", "CompanyName"])
    writer.writeheader()
    writer.writerow(
        {
            "FileName": "cmd.exe",
            "FilePath": r"C:\Windows\System32\cmd.exe",
            "CompanyName": "Microsoft",
        }
    )
    source = tmp_path / "xcyclopedia.csv.zip"
    with zipfile.ZipFile(source, "w") as archive:
        archive.writestr("catalog.csv", csv_buffer.getvalue())

    db, generator = _db()
    try:
        stats = import_xcyclopedia(db, str(source))
        assert stats.source_records == 1
        assert stats.inserted == 1
        row = db.scalar(select(ExecutableKBEntry).where(ExecutableKBEntry.filename == "cmd.exe"))
        assert row is not None
        assert row.vendor == "Microsoft"
    finally:
        _close(db, generator)
