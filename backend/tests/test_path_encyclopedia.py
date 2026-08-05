"""API tests for the path encyclopedia endpoint."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.database import get_db
from app.kb_seed import seed_executable_kb
from app.main import app


def _seed() -> tuple[object, object]:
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


def test_encyclopedia_returns_canonical_metadata_and_signals(client: TestClient) -> None:
    db, generator = _seed()
    try:
        response = client.post(
            "/v1/path/encyclopedia",
            json={"path": r"C:\Windows\System32\cmd.exe", "os": "windows"},
        )
        assert response.status_code == 200
        body = response.json()
        assert body["summary"]["score"] == 95
        assert body["summary"]["verdict"] == "likely_legit"
        assert body["summary"]["category"] == "system_dir"
        assert "canonical path" in body["summary"]["explanation"]
        assert "path category system_dir" in body["summary"]["explanation"]
        assert body["executable_metadata"]["filename"] == "cmd.exe"
        assert body["executable_metadata"]["vendor"] == "Microsoft"
        assert body["executable_metadata"]["canonical_paths"]
        assert body["path_details"] == {
            "normalized_path": r"c:\windows\system32\cmd.exe",
            "drive_or_root": "c:",
            "directories": ["windows", "system32"],
            "basename": "cmd.exe",
        }
        assert body["signals"] == {
            "kb_match": True,
            "expected_path_match": True,
            "high_risk_location": False,
        }
        assert body["reputation"]["verdict"] == "unknown"
        assert body["reputation"]["detection_count"] == 0
    finally:
        _close(db, generator)


def test_encyclopedia_returns_mismatch_and_high_risk_signal(client: TestClient) -> None:
    db, generator = _seed()
    try:
        response = client.post(
            "/v1/path/encyclopedia",
            json={
                "path": r"C:\Users\analyst\AppData\Local\Temp\powershell.exe",
                "os": "windows",
            },
        )
        assert response.status_code == 200
        body = response.json()
        assert body["summary"]["verdict"] == "suspicious"
        assert body["summary"]["category"] == "temp_dir"
        assert body["signals"] == {
            "kb_match": True,
            "expected_path_match": False,
            "high_risk_location": True,
        }
        assert body["executable_metadata"]["known_misuse_notes"]
    finally:
        _close(db, generator)


def test_encyclopedia_returns_unknown_metadata_none(client: TestClient) -> None:
    db, generator = _seed()
    try:
        response = client.post(
            "/v1/path/encyclopedia",
            json={"path": r"C:\Users\analyst\AppData\Roaming\invoice.exe"},
        )
        assert response.status_code == 200
        body = response.json()
        assert body["summary"]["verdict"] == "high_risk"
        assert body["executable_metadata"] is None
        assert body["signals"]["kb_match"] is False
        assert body["signals"]["expected_path_match"] is False
        assert body["signals"]["high_risk_location"] is True
    finally:
        _close(db, generator)


def test_encyclopedia_validates_path_and_os(client: TestClient) -> None:
    assert client.post("/v1/path/encyclopedia", json={"path": "   "}).status_code == 422
    assert client.post(
        "/v1/path/encyclopedia", json={"path": "/tmp/a", "os": "android"}
    ).status_code == 422
    invalid = client.post(
        "/v1/path/encyclopedia", json={"path": "C:\\Windows\\bad\u0000.exe"}
    )
    assert invalid.status_code == 422
    assert "control character" in invalid.json()["detail"]
    invalid_hash = client.post(
        "/v1/path/encyclopedia", json={"path": "/tmp/a", "file_hash": "not-a-hash"}
    )
    assert invalid_hash.status_code == 422


def test_encyclopedia_handles_unc_and_linux_paths(client: TestClient) -> None:
    db, generator = _seed()
    try:
        unc = client.post(
            "/v1/path/encyclopedia",
            json={"path": r"\\server\share\folder\..\app.exe", "os": "windows"},
        )
        linux = client.post(
            "/v1/path/encyclopedia",
            json={"path": "/usr/bin/python", "os": "linux"},
        )
        assert unc.status_code == 200
        assert unc.json()["path_details"]["normalized_path"] == r"\\server\share\app.exe"
        assert unc.json()["summary"]["category"] == "network_share"
        assert linux.status_code == 200
        assert linux.json()["summary"]["category"] == "system_dir"
        assert linux.json()["summary"]["verdict"] == "unknown"
        assert linux.json()["reputation"]["verdict"] == "unknown"
    finally:
        _close(db, generator)
