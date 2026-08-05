"""Tests for multi-source KB import parsing and refresh."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient

from app.database import get_db
from app.kb_import import _records_from_bytes, import_xcyclopedia, normalize_record
from app.kb_seed import seed_executable_kb
from app.kb_sources import load_gtfobins, load_lolbas, load_nsrl
from app.kb_update import run_all_kb_updates
from app.main import app
from app.path_scoring.merging import (
    KBMatchInfo,
    PathCategoryInfo,
    ReputationInfo,
    VERDICT_UNKNOWN,
    merge_signals,
)


def _db():
    generator = app.dependency_overrides[get_db]()
    return next(generator), generator


def _close(db, generator) -> None:
    db.close()
    try:
        next(generator)
    except StopIteration:
        pass


def test_xcyclopedia_dict_of_records_is_parsed(tmp_path: Path) -> None:
    payload = {
        "comment": {"author": "xcyclo"},
        "cmd.exe-ABC": {
            "file_name": "cmd.exe",
            "file_path": r"C:\Windows\System32\cmd.exe",
            "meta_product_name": "Windows Command Processor",
            "meta_company_name": "Microsoft Corporation",
            "meta_description": "Command interpreter",
            "signature_subject": "CN=Microsoft Windows",
        },
        "aitstatic.exe-DEF": {
            "file_name": "aitstatic.exe",
            "file_path": r"C:\Program Files (x86)\Windows Kits\10\aitstatic.exe",
            "meta_company_name": "Microsoft Corporation",
        },
    }
    source = tmp_path / "strontic-xcyclopedia.json"
    source.write_text(json.dumps(payload), encoding="utf-8")
    records = list(_records_from_bytes(source.read_bytes(), source.name))
    assert len(records) == 2
    first = normalize_record(records[0])
    assert first.filename == "cmd.exe"
    assert first.product_name == "Windows Command Processor"
    assert first.vendor == "Microsoft Corporation"
    assert first.canonical_paths


def test_import_xcyclopedia_zip_dict_catalog(client: TestClient, tmp_path: Path) -> None:
    payload = {
        "comment": {"author": "xcyclo"},
        "notepad.exe-1": {
            "file_name": "notepad.exe",
            "file_path": r"C:\Windows\System32\notepad.exe",
            "meta_product_name": "Notepad",
            "meta_company_name": "Microsoft Corporation",
        },
    }
    raw = tmp_path / "catalog.json"
    raw.write_text(json.dumps(payload), encoding="utf-8")
    zipped = tmp_path / "catalog.json.zip"
    with zipfile.ZipFile(zipped, "w") as archive:
        archive.write(raw, arcname="strontic-xcyclopedia.json")

    db, generator = _db()
    try:
        seed_executable_kb(db)
        stats = import_xcyclopedia(db, str(zipped))
        assert stats.source_records == 1
        assert stats.inserted == 1
        search = client.get("/v1/kb/executables/search?q=notepad.exe")
        assert search.status_code == 200
        assert search.json()[0]["filename"] == "notepad.exe"
        assert search.json()[0]["vendor"] == "Microsoft Corporation"
    finally:
        _close(db, generator)


def test_lolbas_and_gtfobins_loaders(tmp_path: Path) -> None:
    lolbas = tmp_path / "lolbas.json"
    lolbas.write_text(
        json.dumps(
            [
                {
                    "Name": "CertUtil.exe",
                    "Description": "Certificate utility",
                    "Full_Path": [{"Path": r"C:\Windows\System32\certutil.exe"}],
                    "Commands": [
                        {
                            "Description": "Download a payload",
                            "MitreID": "T1105",
                            "Category": "Download",
                        }
                    ],
                }
            ]
        ),
        encoding="utf-8",
    )
    gtfobins = tmp_path / "gtfo.json"
    gtfobins.write_text(
        json.dumps(
            {
                "functions": {},
                "contexts": {},
                "executables": {
                    "bash": {
                        "description": "GNU Bourne-Again SHell",
                        "functions": {"shell": [], "file-upload": []},
                    }
                },
            }
        ),
        encoding="utf-8",
    )

    lol_records = load_lolbas(str(lolbas))
    assert len(lol_records) == 1
    assert lol_records[0].filename == "certutil.exe"
    assert "lolbin" in lol_records[0].tags
    assert lol_records[0].canonical_paths

    gtfo_records = load_gtfobins(str(gtfobins))
    assert len(gtfo_records) == 1
    assert gtfo_records[0].filename == "bash"
    assert gtfo_records[0].os == "linux"
    assert any(path.endswith("/bash") for path in gtfo_records[0].canonical_paths)


def test_nsrl_csv_pathless_does_not_force_suspicious(tmp_path: Path) -> None:
    nsrl = tmp_path / "NSRLFile.txt"
    nsrl.write_text(
        '"SHA-1","MD5","CRC32","FileName","FileSize","ProductCode","OpSystemCode","SpecialCode"\n'
        '"a","b","c","chrome.exe","1","1","1",""\n',
        encoding="utf-8",
    )
    records = load_nsrl(str(nsrl), limit=10)
    assert records[0].filename == "chrome.exe"
    assert records[0].canonical_paths == []
    assert "nsrl" in records[0].tags

    merged = merge_signals(
        kb=KBMatchInfo.from_tags_and_notes(
            found=True,
            canonical_path_match=False,
            filename="chrome.exe",
            tags=["nsrl"],
            canonical_paths=[],
        ),
        path=PathCategoryInfo(name="program_files", risk="low", default_score=75),
        reputation=ReputationInfo.none(),
    )
    assert merged.verdict == VERDICT_UNKNOWN
    assert merged.score == 75


def test_run_all_kb_updates_with_local_sources(client: TestClient, tmp_path: Path, monkeypatch) -> None:
    xcyclo = tmp_path / "x.json"
    xcyclo.write_text(
        json.dumps(
            {
                "calc.exe-1": {
                    "file_name": "calc.exe",
                    "file_path": r"C:\Windows\System32\calc.exe",
                    "meta_company_name": "Microsoft Corporation",
                }
            }
        ),
        encoding="utf-8",
    )
    lolbas = tmp_path / "lolbas.json"
    lolbas.write_text(
        json.dumps(
            [
                {
                    "Name": "calc.exe",
                    "Description": "Calculator",
                    "Full_Path": [{"Path": r"C:\Windows\System32\calc.exe"}],
                    "Commands": [{"Description": "Rarely abused", "MitreID": "T1218"}],
                }
            ]
        ),
        encoding="utf-8",
    )
    gtfobins = tmp_path / "gtfo.json"
    gtfobins.write_text(
        json.dumps({"executables": {"python": {"functions": {"shell": []}}}}),
        encoding="utf-8",
    )

    monkeypatch.setattr("app.config.settings.xcyclopedia_kb_url", str(xcyclo))
    monkeypatch.setattr("app.config.settings.lolbas_kb_url", str(lolbas))
    monkeypatch.setattr("app.config.settings.gtfobins_kb_url", str(gtfobins))
    monkeypatch.setattr("app.config.settings.nsrl_kb_path", None)

    db, generator = _db()
    try:
        seed_executable_kb(db)
        result = run_all_kb_updates(db=db, include_nsrl=False)
        assert result.inserted >= 2
        assert "xcyclopedia" in result.source
        assert "lolbas" in result.source
        assert "gtfobins" in result.source
        stats = client.get("/v1/kb/stats").json()
        assert stats["entry_count"] >= 7
        search = client.get("/v1/kb/executables/search?q=calc.exe")
        assert search.json()[0]["filename"] == "calc.exe"
    finally:
        _close(db, generator)
