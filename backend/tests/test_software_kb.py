"""Tests for env-token / wildcard path matching and software catalog paths."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.database import get_db
from app.kb_seed import seed_executable_kb
from app.kb_sources import load_software_catalog, load_winget_pkgs
from app.main import app
from app.path_analyzer import analyze_path
from app.path_matching import paths_match, tokenize_windows_path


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


def test_tokenize_localappdata() -> None:
    path = r"c:\users\alice\appdata\local\programs\cursor\cursor.exe"
    assert tokenize_windows_path(path) == r"%localappdata%\programs\cursor\cursor.exe"


def test_paths_match_anydesk_program_files() -> None:
    observed = r"C:\Program Files (x86)\AnyDesk\AnyDesk.exe"
    canonical = r"%ProgramFiles(x86)%\AnyDesk\AnyDesk.exe"
    assert paths_match(observed, canonical, "windows")


def test_paths_match_teams_localappdata() -> None:
    observed = r"C:\Users\bob\AppData\Local\Microsoft\Teams\current\Teams.exe"
    canonical = r"%LOCALAPPDATA%\Microsoft\Teams\current\Teams.exe"
    assert paths_match(observed, canonical, "windows")


def test_paths_match_slack_wildcard_version() -> None:
    observed = r"C:\Users\bob\AppData\Local\slack\app-4.39.95\slack.exe"
    canonical = r"%LOCALAPPDATA%\slack\app-*\slack.exe"
    assert paths_match(observed, canonical, "windows")


def test_software_catalog_loads_high_value_apps() -> None:
    records = load_software_catalog()
    names = {record.filename for record in records}
    assert "anydesk.exe" in names
    assert "teams.exe" in names
    assert "excel.exe" in names
    assert "cursor.exe" in names


def test_analyze_cursor_expected_path(client: TestClient) -> None:
    db, generator = _seeded_db()
    try:
        result = analyze_path(
            db,
            r"C:\Users\analyst\AppData\Local\Programs\cursor\Cursor.exe",
            os_name="windows",
        )
        assert result.filename == "cursor.exe"
        assert result.kb_match is True
        assert result.kb is not None
        assert result.kb.product_name == "Cursor"
    finally:
        _close_db(db, generator)


def test_analyze_excel_canonical(client: TestClient) -> None:
    db, generator = _seeded_db()
    try:
        result = analyze_path(
            db,
            r"C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE",
            os_name="windows",
        )
        assert result.filename == "excel.exe"
        assert result.kb_match is True
        assert result.verdict in {"likely_legit", "suspicious", "unknown"}
    finally:
        _close_db(db, generator)


def test_load_winget_installation_metadata(tmp_path) -> None:
    manifest = tmp_path / "Cursor.installer.yaml"
    manifest.write_text(
        """
PackageIdentifier: Anysphere.Cursor
PackageName: Cursor
Publisher: Anysphere
Installers:
  - Architecture: x64
    InstallationMetadata:
      DefaultInstallLocation: "%LocalAppData%\\\\Programs\\\\cursor"
      Files:
        - RelativeFilePath: Cursor.exe
          DisplayName: Cursor
""",
        encoding="utf-8",
    )
    records = load_winget_pkgs(tmp_path, allowlist={"Anysphere.Cursor"})
    assert len(records) == 1
    assert records[0].filename == "cursor.exe"
    assert "winget" in records[0].tags
    assert any("cursor.exe" in path.lower() for path in records[0].canonical_paths)
