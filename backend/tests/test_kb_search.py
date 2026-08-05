"""Tests for executable KB search."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.database import get_db
from app.kb_seed import seed_executable_kb
from app.main import app


def test_search_by_seeded_filename_returns_ui_fields(client: TestClient) -> None:
    generator = app.dependency_overrides[get_db]()
    db = next(generator)
    try:
        seed_executable_kb(db)
        response = client.get("/v1/kb/executables/search", params={"q": "powershell.exe"})
        assert response.status_code == 200
        results = response.json()
        assert len(results) == 1
        assert results[0]["filename"] == "powershell.exe"
        assert results[0]["os"] == "windows"
        assert results[0]["product"] == "Windows PowerShell"
        assert results[0]["vendor"] == "Microsoft"
        assert results[0]["canonical_paths"]
        assert "lolbin" in results[0]["tags"]
        assert set(results[0]) == {
            "filename",
            "os",
            "canonical_paths",
            "product",
            "vendor",
            "description",
            "tags",
        }
    finally:
        db.close()
        try:
            next(generator)
        except StopIteration:
            pass


def test_search_matches_metadata_case_insensitively(client: TestClient) -> None:
    generator = app.dependency_overrides[get_db]()
    db = next(generator)
    try:
        seed_executable_kb(db)
        response = client.get("/v1/kb/executables/search", params={"q": "MICROSOFT"})
        assert response.status_code == 200
        assert {entry["filename"] for entry in response.json()} >= {
            "cmd.exe",
            "powershell.exe",
            "wscript.exe",
            "explorer.exe",
        }
    finally:
        db.close()
        try:
            next(generator)
        except StopIteration:
            pass


def test_search_returns_empty_for_unknown_or_blank_term(client: TestClient) -> None:
    generator = app.dependency_overrides[get_db]()
    db = next(generator)
    try:
        seed_executable_kb(db)
        assert client.get(
            "/v1/kb/executables/search", params={"q": "does-not-exist"}
        ).json() == []
        assert client.get("/v1/kb/executables/search", params={"q": "   "}).json() == []
    finally:
        db.close()
        try:
            next(generator)
        except StopIteration:
            pass
