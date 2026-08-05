"""Behavior tests for executable path analysis."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.database import get_db
from app.kb_seed import seed_executable_kb
from app.main import app
from app.path_analyzer import analyze_path


def _seeded_db():
    generator = app.dependency_overrides[get_db]()
    db = next(generator)
    seed_executable_kb(db)
    return db, generator


def _close_db(db, generator) -> None:
    db.close()
    try:
        next(generator)
    except StopIteration:
        pass


def test_known_binary_in_canonical_path_is_likely_legit(client: TestClient) -> None:
    db, generator = _seeded_db()
    try:
        result = analyze_path(db, r"C:\Windows\System32\cmd.exe", os_name="windows")
        assert result.filename == "cmd.exe"
        assert result.normalized_path == r"c:\windows\system32\cmd.exe"
        assert result.path_category == "system_dir"
        assert result.kb_match is True
        assert result.score == 95
        assert result.verdict == "likely_legit"
        assert "canonical path" in result.explanation
        assert "path category system_dir" in result.explanation
        assert result.kb is not None
        assert result.kb.vendor == "Microsoft"
        assert "lolbin" in result.kb.tags
    finally:
        _close_db(db, generator)


def test_known_binary_in_odd_path_is_suspicious(client: TestClient) -> None:
    db, generator = _seeded_db()
    try:
        result = analyze_path(
            db,
            r"C:\Users\analyst\AppData\Local\Temp\powershell.exe",
            os_name="windows",
        )
        assert result.kb_match is False
        assert result.path_category == "temp_dir"
        assert result.verdict == "suspicious"
        assert result.score == 0
        assert "not on a canonical path" in result.explanation
        assert "known-misuse" in result.explanation.lower() or "LOLBin" in result.explanation
        assert result.kb is not None
        assert result.kb.known_misuse_notes
        assert "lolbin" in result.kb.tags
    finally:
        _close_db(db, generator)


def test_unknown_binary_in_appdata_is_high_risk(client: TestClient) -> None:
    db, generator = _seeded_db()
    try:
        result = analyze_path(
            db,
            r"C:\Users\analyst\AppData\Roaming\invoice.exe",
            os_name="windows",
        )
        assert result.filename == "invoice.exe"
        assert result.path_category == "appdata_dir"
        assert result.kb is None
        assert result.score == 20
        assert result.verdict == "high_risk"
    finally:
        _close_db(db, generator)


def test_unknown_binary_in_program_files_is_neutral_unknown(client: TestClient) -> None:
    db, generator = _seeded_db()
    try:
        result = analyze_path(
            db,
            r"C:\Program Files\Contoso\agent.exe",
            os_name="windows",
        )
        assert result.path_category == "program_files"
        assert result.score == 75
        assert result.verdict == "unknown"
        assert result.kb is None
    finally:
        _close_db(db, generator)


def test_path_can_infer_os_and_accept_filename_override(client: TestClient) -> None:
    db, generator = _seeded_db()
    try:
        result = analyze_path(db, "/tmp/powershell.exe", filename="powershell.exe")
        assert result.os == "linux"
        assert result.filename == "powershell.exe"
        assert result.path_category == "temp_dir"
        assert result.verdict == "high_risk"
    finally:
        _close_db(db, generator)


def test_windows_unc_path_is_network_share_and_normalized(client: TestClient) -> None:
    db, generator = _seeded_db()
    try:
        result = analyze_path(db, r"\\server\share\folder\..\app.exe", os_name="windows")
        assert result.os == "windows"
        assert result.normalized_path == r"\\server\share\app.exe"
        assert result.path_category == "network_share"
        assert result.verdict == "high_risk"
    finally:
        _close_db(db, generator)


def test_relative_windows_path_is_unknown_not_crashing(client: TestClient) -> None:
    db, generator = _seeded_db()
    try:
        result = analyze_path(db, r".\app.exe", os_name="windows")
        assert result.normalized_path == "app.exe"
        assert result.path_category == "unknown"
        assert result.verdict == "unknown"
    finally:
        _close_db(db, generator)


def test_mixed_windows_slashes_normalize_to_canonical_path(client: TestClient) -> None:
    db, generator = _seeded_db()
    try:
        result = analyze_path(db, "C:/Windows/System32/../System32/cmd.exe", os_name="windows")
        assert result.normalized_path == r"c:\windows\system32\cmd.exe"
        assert result.verdict == "likely_legit"
        assert result.kb_match is True
    finally:
        _close_db(db, generator)


def test_linux_and_macos_paths_have_predictable_categories(client: TestClient) -> None:
    db, generator = _seeded_db()
    try:
        linux = analyze_path(db, "/usr/bin/python", os_name="linux")
        macos = analyze_path(db, "/Users/Alice/Tools/app", os_name="macos")
        assert linux.path_category == "system_dir"
        assert linux.verdict == "unknown"
        assert macos.path_category == "user_profile_root"
        assert macos.verdict == "unknown"
    finally:
        _close_db(db, generator)


def test_control_character_path_is_rejected(client: TestClient) -> None:
    db, generator = _seeded_db()
    try:
        try:
            analyze_path(db, "C:\\Windows\\bad\x00.exe", os_name="windows")
        except ValueError as exc:
            assert "control character" in str(exc)
        else:
            raise AssertionError("Expected invalid path to be rejected")
    finally:
        _close_db(db, generator)
