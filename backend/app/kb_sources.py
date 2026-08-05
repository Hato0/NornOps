"""External executable-KB source adapters (LOLBAS, GTFOBins, optional NSRL)."""

from __future__ import annotations

import csv
import io
import json
import logging
import sqlite3
import zipfile
from pathlib import Path
from typing import Iterable
from urllib.request import Request, urlopen

from app.kb_import import NormalizedRecord, _normalize_path, _payload_bytes, _text

LOGGER = logging.getLogger("nornops.kb_sources")

LOLBAS_DEFAULT_URL = "https://lolbas-project.github.io/api/lolbas.json"
GTFOBINS_DEFAULT_URL = "https://gtfobins.github.io/api.json"

_LINUX_PATH_PREFIXES = ("/usr/bin", "/bin", "/usr/sbin", "/sbin")


def _http_json(url: str) -> object:
    request = Request(url, headers={"User-Agent": "NornDesk-KB-Importer/1.0"})
    with urlopen(request, timeout=60) as response:
        return json.loads(response.read().decode("utf-8-sig"))


def load_lolbas(source: str = LOLBAS_DEFAULT_URL) -> list[NormalizedRecord]:
    """Load LOLBAS JSON (URL or local path) into normalized KB records."""
    payload = json.loads(_payload_bytes(source).decode("utf-8-sig")) if not source.startswith(
        ("http://", "https://")
    ) else _http_json(source)
    if not isinstance(payload, list):
        raise ValueError("LOLBAS source must be a JSON list")

    records: list[NormalizedRecord] = []
    for entry in payload:
        if not isinstance(entry, dict):
            continue
        name = _text(entry.get("Name") or entry.get("name"), 255)
        if not name:
            continue
        paths = []
        for item in entry.get("Full_Path") or entry.get("FullPath") or []:
            if isinstance(item, dict):
                path = item.get("Path") or item.get("path")
            else:
                path = item
            if path:
                normalized = _normalize_path(str(path), "windows")
                if normalized not in paths:
                    paths.append(normalized)
        misuse_bits: list[str] = []
        for command in entry.get("Commands") or []:
            if not isinstance(command, dict):
                continue
            bit = command.get("Description") or command.get("Usecase") or command.get("Category")
            mitre = command.get("MitreID")
            if bit:
                misuse_bits.append(f"{bit}" + (f" ({mitre})" if mitre else ""))
            if len(misuse_bits) >= 4:
                break
        records.append(
            NormalizedRecord(
                filename=name.lower(),
                canonical_paths=sorted(paths, key=str.casefold),
                os="windows",
                product_name=None,
                vendor="Microsoft" if "windows" in " ".join(paths).lower() else None,
                description=_text(entry.get("Description")),
                expected_signer=None,
                known_misuse_notes=_text("; ".join(misuse_bits)) if misuse_bits else None,
                tags=["lolbin", "lolbas"],
            )
        )
    LOGGER.info("Loaded %d LOLBAS records from %s", len(records), source)
    return records


def load_gtfobins(source: str = GTFOBINS_DEFAULT_URL) -> list[NormalizedRecord]:
    """Load GTFOBins api.json into linux KB records with common install paths."""
    if source.startswith(("http://", "https://")):
        payload = _http_json(source)
    else:
        payload = json.loads(Path(source).read_text(encoding="utf-8-sig"))
    if not isinstance(payload, dict):
        raise ValueError("GTFOBins source must be a JSON object")
    executables = payload.get("executables")
    if not isinstance(executables, dict):
        # Older flat map shape.
        executables = {
            key: value
            for key, value in payload.items()
            if key not in {"functions", "contexts", "comment"} and isinstance(value, dict)
        }

    records: list[NormalizedRecord] = []
    for name, meta in executables.items():
        if not isinstance(meta, dict):
            continue
        filename = _text(name, 255)
        if not filename:
            continue
        functions = meta.get("functions") or {}
        function_names = sorted(functions.keys()) if isinstance(functions, dict) else []
        misuse = None
        if function_names:
            misuse = "GTFOBins functions: " + ", ".join(function_names[:12])
        paths = [f"{prefix}/{filename}" for prefix in _LINUX_PATH_PREFIXES]
        records.append(
            NormalizedRecord(
                filename=filename,
                canonical_paths=paths,
                os="linux",
                product_name=None,
                vendor=None,
                description=_text(meta.get("description") or meta.get("comment")),
                expected_signer=None,
                known_misuse_notes=_text(misuse),
                tags=["gtfobins", "lolbin"],
            )
        )
    LOGGER.info("Loaded %d GTFOBins records from %s", len(records), source)
    return records


def load_nsrl(source: str, *, limit: int | None = 50000) -> list[NormalizedRecord]:
    """Load a local NSRL export (legacy NSRLFile.txt CSV or RDSv3 SQLite).

    Full remote NSRL publications are multi-GB hash databases and are not
    auto-downloaded. Point ``NSRL_KB_PATH`` at a local minimal export instead.

    Pathless NSRL rows are tagged ``nsrl`` so path scoring can treat them as
    "known software name" without forcing unexpected-path suspicious.
    """
    path = Path(source)
    if not path.exists():
        raise FileNotFoundError(f"NSRL source not found: {source}")

    if path.suffix.lower() in {".db", ".sqlite", ".sqlite3"}:
        return list(_load_nsrl_sqlite(path, limit=limit))
    if path.suffix.lower() == ".zip":
        with zipfile.ZipFile(path) as archive:
            names = [name for name in archive.namelist() if name.lower().endswith((".db", ".sqlite", ".txt", ".csv"))]
            if not names:
                raise ValueError("NSRL ZIP contains no supported database/CSV member")
            member = sorted(names, key=lambda item: (not item.lower().endswith((".db", ".sqlite")), item))[0]
            extracted = path.with_suffix("") / Path(member).name
            extracted.parent.mkdir(parents=True, exist_ok=True)
            extracted.write_bytes(archive.read(member))
            return load_nsrl(str(extracted), limit=limit)
    return list(_load_nsrl_csv(path, limit=limit))


def _load_nsrl_csv(path: Path, *, limit: int | None) -> Iterable[NormalizedRecord]:
    text = path.read_text(encoding="utf-8-sig", errors="replace")
    reader = csv.DictReader(io.StringIO(text))
    count = 0
    seen: set[tuple[str, str]] = set()
    for row in reader:
        filename = _text(row.get("FileName") or row.get("filename") or row.get("FILE_NAME"), 255)
        if not filename:
            continue
        lower = filename.lower()
        if not lower.endswith((".exe", ".dll", ".sys", ".com", ".bin", ".msi")):
            continue
        os_name = "windows"
        key = (os_name, lower)
        if key in seen:
            continue
        seen.add(key)
        product = _text(row.get("ProductName") or row.get("ProductCode") or row.get("PKG_NAME"))
        vendor = _text(row.get("CompanyName") or row.get("Manufacturer") or row.get("MFG_NAME"))
        yield NormalizedRecord(
            filename=lower,
            canonical_paths=[],
            os=os_name,
            product_name=product,
            vendor=vendor,
            description=None,
            expected_signer=None,
            known_misuse_notes=None,
            tags=["nsrl"],
        )
        count += 1
        if limit is not None and count >= limit:
            break
    LOGGER.info("Loaded %d NSRL CSV records from %s", count, path)


def _load_nsrl_sqlite(path: Path, *, limit: int | None) -> Iterable[NormalizedRecord]:
    connection = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        # RDSv3 minimal schema varies; try common FILE view columns.
        query = """
            SELECT DISTINCT
                COALESCE(file_name, FileName, FILE_NAME) AS filename,
                COALESCE(product_name, ProductName, PKG_NAME, '') AS product,
                COALESCE(manufacturer, Manufacturer, MFG_NAME, '') AS vendor
            FROM FILE
            WHERE COALESCE(file_name, FileName, FILE_NAME) IS NOT NULL
            LIMIT ?
        """
        try:
            rows = connection.execute(query, (limit or 50000,)).fetchall()
        except sqlite3.Error:
            # Fallback: inspect tables and pick the first usable one.
            tables = [
                row[0]
                for row in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
                )
            ]
            raise ValueError(
                f"Unsupported NSRL SQLite schema in {path.name}; tables={tables[:12]}"
            ) from None

        count = 0
        seen: set[tuple[str, str]] = set()
        for filename, product, vendor in rows:
            name = _text(filename, 255)
            if not name:
                continue
            lower = name.lower()
            if not lower.endswith((".exe", ".dll", ".sys", ".com", ".bin", ".msi")):
                continue
            key = ("windows", lower)
            if key in seen:
                continue
            seen.add(key)
            yield NormalizedRecord(
                filename=lower,
                canonical_paths=[],
                os="windows",
                product_name=_text(product),
                vendor=_text(vendor),
                description=None,
                expected_signer=None,
                known_misuse_notes=None,
                tags=["nsrl"],
            )
            count += 1
        LOGGER.info("Loaded %d NSRL SQLite records from %s", count, path)
    finally:
        connection.close()


SOFTWARE_CATALOG_DEFAULT = Path(__file__).with_name("data") / "software_kb.json"


def load_software_catalog(source: str | Path | None = None) -> list[NormalizedRecord]:
    """Load the curated everyday-software path catalog."""
    path = Path(source) if source else SOFTWARE_CATALOG_DEFAULT
    payload = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(payload, list):
        raise ValueError("software catalog must be a JSON list")
    records: list[NormalizedRecord] = []
    for entry in payload:
        if not isinstance(entry, dict):
            continue
        filename = _text(entry.get("filename"), 255)
        os_name = _text(entry.get("os"), 16) or "windows"
        if not filename or os_name not in {"windows", "linux", "macos"}:
            continue
        paths = []
        for item in entry.get("canonical_paths") or []:
            normalized = _normalize_path(str(item), os_name)
            if normalized and normalized not in paths:
                paths.append(normalized)
        tags = entry.get("tags") or []
        if not isinstance(tags, list):
            tags = []
        records.append(
            NormalizedRecord(
                filename=filename.lower() if os_name == "windows" else filename,
                canonical_paths=paths,
                os=os_name,
                product_name=_text(entry.get("product_name")),
                vendor=_text(entry.get("vendor")),
                description=_text(entry.get("description")),
                expected_signer=_text(entry.get("expected_signer")),
                known_misuse_notes=_text(entry.get("known_misuse_notes")),
                tags=[str(tag).strip().lower().replace(" ", "_").replace("-", "_") for tag in tags if str(tag).strip()],
            )
        )
    LOGGER.info("Loaded %d software catalog records from %s", len(records), path)
    return records


def _join_windows_path(base: str, relative: str) -> str:
    base = base.replace("/", "\\").rstrip("\\")
    relative = relative.replace("/", "\\").lstrip("\\")
    return f"{base}\\{relative}"


def load_winget_pkgs(
    root: str | Path,
    *,
    allowlist: set[str] | None = None,
) -> list[NormalizedRecord]:
    """Parse microsoft/winget-pkgs manifests that expose InstallationMetadata files.

    ``root`` should be a local checkout (or subset) of winget-pkgs. Only packages
    in ``allowlist`` (PackageIdentifier) are imported when the set is non-empty.
    """
    try:
        import yaml  # type: ignore
    except ImportError as exc:  # pragma: no cover
        raise RuntimeError("PyYAML is required for winget import (pip install pyyaml)") from exc

    base = Path(root)
    if not base.exists():
        raise FileNotFoundError(f"Winget pkgs path not found: {root}")

    records: list[NormalizedRecord] = []
    seen: set[tuple[str, str]] = set()

    # Manifests live under manifests/<letter>/<Publisher>/<Package>/...
    for path in base.rglob("*.yaml"):
        try:
            text = path.read_text(encoding="utf-8-sig", errors="replace")
            doc = yaml.safe_load(text)
        except Exception:
            continue
        if not isinstance(doc, dict):
            continue
        package_id = str(doc.get("PackageIdentifier") or "").strip()
        if allowlist and package_id and package_id not in allowlist:
            continue
        # Prefer installer manifests (have Installers list).
        installers = doc.get("Installers")
        if not isinstance(installers, list):
            continue
        package_name = _text(doc.get("PackageName") or doc.get("PackageIdentifier"))
        publisher = _text(doc.get("Publisher"))
        for installer in installers:
            if not isinstance(installer, dict):
                continue
            meta = installer.get("InstallationMetadata") or {}
            if not isinstance(meta, dict):
                continue
            default_location = meta.get("DefaultInstallLocation")
            files = meta.get("Files") or []
            if not default_location or not isinstance(files, list):
                continue
            for file_entry in files:
                if not isinstance(file_entry, dict):
                    continue
                relative = file_entry.get("RelativeFilePath")
                if not relative:
                    continue
                relative_text = str(relative).replace("/", "\\")
                basename = Path(relative_text.replace("\\", "/")).name
                if not basename.lower().endswith((".exe", ".com", ".bin")):
                    continue
                full = _join_windows_path(str(default_location), relative_text)
                normalized = _normalize_path(full, "windows")
                key = ("windows", basename.lower())
                if key in seen:
                    # Merge path onto existing record.
                    for record in records:
                        if record.os == "windows" and record.filename == basename.lower():
                            if normalized not in record.canonical_paths:
                                record.canonical_paths.append(normalized)
                                record.canonical_paths.sort(key=str.casefold)
                            break
                    continue
                seen.add(key)
                records.append(
                    NormalizedRecord(
                        filename=basename.lower(),
                        canonical_paths=[normalized],
                        os="windows",
                        product_name=package_name,
                        vendor=publisher,
                        description=_text(file_entry.get("DisplayName")),
                        expected_signer=None,
                        known_misuse_notes=None,
                        tags=["winget", "third_party"],
                    )
                )
    LOGGER.info("Loaded %d winget InstallationMetadata records from %s", len(records), root)
    return records
