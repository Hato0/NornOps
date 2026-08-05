"""Import xCyclopedia JSON/CSV exports into the executable KB.

Supports local files and HTTP(S) URLs. The importer is intentionally tolerant of
common xCyclopedia export key spellings while keeping the stored model small.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import logging
import ntpath
import posixpath
import urllib.request
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Iterator

from sqlalchemy.orm import Session

LOGGER = logging.getLogger("nornops.kb_import")
MAX_TEXT = 4000
SUPPORTED_OS = {"windows", "linux", "macos"}


@dataclass
class ImportStats:
    source_records: int = 0
    accepted_records: int = 0
    rejected_records: int = 0
    merged_records: int = 0
    inserted: int = 0
    updated: int = 0
    batches_committed: int = 0


@dataclass
class NormalizedRecord:
    filename: str
    canonical_paths: list[str]
    os: str
    product_name: str | None
    vendor: str | None
    description: str | None
    expected_signer: str | None
    known_misuse_notes: str | None
    tags: list[str]

    @property
    def key(self) -> tuple[str, str]:
        return self.os, self.filename


def _key(value: str) -> str:
    return "".join(character.lower() for character in value if character.isalnum())


def _value(record: dict[str, Any], *names: str) -> Any:
    normalized = {_key(str(name)): value for name, value in record.items()}
    for name in names:
        value = normalized.get(_key(name))
        if value not in (None, "", []):
            return value
    return None


def _text(value: Any, limit: int = MAX_TEXT) -> str | None:
    if value is None:
        return None
    if isinstance(value, (list, tuple, set)):
        value = "; ".join(str(item) for item in value if item)
    text = " ".join(str(value).split())
    return text[:limit] or None


def _list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        values = value.replace("\r", "\n").replace(";", "\n").split("\n")
    elif isinstance(value, (list, tuple, set)):
        values = list(value)
    else:
        values = [value]
    return [str(item).strip() for item in values if str(item).strip()]


def _normalize_os(value: Any, default_os: str) -> str:
    text = str(value or default_os).strip().lower()
    aliases = {"win": "windows", "win32": "windows", "win64": "windows", "osx": "macos", "mac": "macos"}
    return aliases.get(text, text)


def _normalize_path(value: str, os_name: str) -> str:
    if os_name == "windows":
        return ntpath.normpath(value.replace("/", "\\"))
    return posixpath.normpath(value.replace("\\", "/"))


def _paths(record: dict[str, Any], os_name: str) -> list[str]:
    raw = _value(
        record,
        "canonical_paths",
        "paths",
        "file_paths",
        "file_path",
        "path",
        "filepath",
        "location",
        "Full_Path",
        "FullPath",
    )
    # LOLBAS uses [{"Path": "..."}, ...]
    if isinstance(raw, list) and raw and isinstance(raw[0], dict):
        raw = [item.get("Path") or item.get("path") for item in raw]
    paths = []
    for value in _list(raw):
        normalized = _normalize_path(value, os_name)
        if normalized not in paths and normalized not in (".", ""):
            paths.append(normalized)
    return sorted(paths, key=str.casefold)


def _tags(record: dict[str, Any]) -> list[str]:
    values = _list(_value(record, "tags", "tag", "categories", "category", "type"))
    normalized = {value.strip().lower().replace(" ", "_").replace("-", "_") for value in values}
    return sorted((value for value in normalized if value), key=str.casefold)


def normalize_record(raw: dict[str, Any], default_os: str = "windows") -> NormalizedRecord:
    filename = _text(_value(raw, "filename", "file_name", "image_name", "name", "original_file_name"), 255)
    if not filename:
        raise ValueError("missing filename")
    filename = ntpath.basename(filename.replace("/", "\\"))
    os_name = _normalize_os(_value(raw, "os", "operating_system", "platform"), default_os)
    if os_name not in SUPPORTED_OS:
        raise ValueError(f"unsupported OS: {os_name}")

    misuse = _value(raw, "known_misuse_notes", "known_misuse", "malicious_use", "malicious_examples", "external_references")
    signer = _value(
        raw,
        "expected_signer",
        "signer",
        "signature_subject",
        "digital_signature",
        "signature",
        "meta_legal_copyright",
    )
    return NormalizedRecord(
        filename=filename.lower() if os_name == "windows" else filename,
        canonical_paths=_paths(raw, os_name),
        os=os_name,
        product_name=_text(_value(raw, "product_name", "product", "meta_product_name", "ProductName")),
        vendor=_text(
            _value(
                raw,
                "vendor",
                "publisher",
                "company_name",
                "company",
                "meta_company_name",
                "CompanyName",
                "Manufacturer",
            )
        ),
        description=_text(
            _value(raw, "description", "file_description", "comments", "meta_description", "meta_comments")
        ),
        expected_signer=_text(signer),
        known_misuse_notes=_text(misuse),
        tags=_tags(raw),
    )


def merge_records(records: Iterable[NormalizedRecord]) -> list[NormalizedRecord]:
    grouped: dict[tuple[str, str], NormalizedRecord] = {}
    for record in records:
        current = grouped.get(record.key)
        if current is None:
            grouped[record.key] = record
            continue
        grouped[record.key] = NormalizedRecord(
            filename=current.filename,
            canonical_paths=sorted(set(current.canonical_paths + record.canonical_paths), key=str.casefold),
            os=current.os,
            product_name=current.product_name or record.product_name,
            vendor=current.vendor or record.vendor,
            description=current.description or record.description,
            expected_signer=current.expected_signer or record.expected_signer,
            known_misuse_notes=current.known_misuse_notes or record.known_misuse_notes,
            tags=sorted(set(current.tags + record.tags), key=str.casefold),
        )
    return list(grouped.values())


def _payload_bytes(source: str) -> bytes:
    if source.startswith(("http://", "https://")):
        request = urllib.request.Request(source, headers={"User-Agent": "NornDesk-KB-Importer/1.0"})
        with urllib.request.urlopen(request, timeout=60) as response:
            return response.read()
    return Path(source).read_bytes()


def _records_from_bytes(data: bytes, source_name: str) -> Iterator[dict[str, Any]]:
    if zipfile.is_zipfile(io.BytesIO(data)):
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            candidates = [name for name in archive.namelist() if name.lower().endswith((".json", ".csv"))]
            if not candidates:
                raise ValueError("ZIP contains no JSON or CSV file")
            name = sorted(candidates, key=lambda item: (not item.lower().endswith(".json"), item))[0]
            data = archive.read(name)
            source_name = name

    text = data.decode("utf-8-sig")
    if source_name.lower().endswith(".csv"):
        yield from csv.DictReader(io.StringIO(text))
        return

    parsed = json.loads(text)
    if isinstance(parsed, list):
        yield from (item for item in parsed if isinstance(item, dict))
        return
    if isinstance(parsed, dict):
        for key in ("entries", "records", "data", "results", "items", "executables"):
            nested = parsed.get(key)
            if isinstance(nested, list):
                yield from (item for item in nested if isinstance(item, dict))
                return
            if isinstance(nested, dict):
                # GTFOBins-style map of name -> metadata object.
                for name, value in nested.items():
                    if isinstance(value, dict):
                        record = dict(value)
                        record.setdefault("filename", name)
                        record.setdefault("name", name)
                        yield record
                return
        # xCyclopedia-style map of id -> file metadata object.
        yielded = False
        for key, value in parsed.items():
            if key in {"comment", "meta", "metadata", "functions", "contexts"}:
                continue
            if isinstance(value, dict) and _looks_like_file_record(value):
                yield value
                yielded = True
        if yielded:
            return
        yield parsed
        return
    raise ValueError("JSON source must contain an object or list")


def _looks_like_file_record(value: dict[str, Any]) -> bool:
    return bool(
        _value(
            value,
            "filename",
            "file_name",
            "image_name",
            "name",
            "Name",
            "original_file_name",
            "file_path",
            "path",
            "Full_Path",
            "FullPath",
            "meta_product_name",
        )
    )


def upsert_normalized_records(
    db: Session,
    records: Iterable[NormalizedRecord],
    *,
    batch_size: int = 500,
    dry_run: bool = False,
) -> ImportStats:
    """Merge and upsert already-normalized KB records. Idempotent on (os, filename)."""
    from sqlalchemy import select

    from app.models import ExecutableKBEntry

    stats = ImportStats()
    materialised = list(records)
    stats.source_records = len(materialised)
    stats.accepted_records = len(materialised)
    merged = merge_records(materialised)
    stats.merged_records = len(merged)
    if dry_run:
        return stats

    for offset in range(0, len(merged), batch_size):
        batch = merged[offset : offset + batch_size]
        batch_inserted = 0
        batch_updated = 0
        try:
            for record in batch:
                existing = db.scalar(
                    select(ExecutableKBEntry).where(
                        ExecutableKBEntry.os == record.os,
                        ExecutableKBEntry.filename == record.filename,
                    )
                )
                values = record.__dict__
                if existing is None:
                    db.add(ExecutableKBEntry(**values))
                    batch_inserted += 1
                else:
                    # Union paths/tags across sources; refresh non-empty scalars.
                    existing.canonical_paths = sorted(
                        set(list(existing.canonical_paths or []) + list(record.canonical_paths)),
                        key=str.casefold,
                    )
                    existing.tags = sorted(
                        set(list(existing.tags or []) + list(record.tags)),
                        key=str.casefold,
                    )
                    for field in ("product_name", "vendor", "description", "expected_signer"):
                        incoming = getattr(record, field)
                        if incoming:
                            setattr(existing, field, incoming)
                    if record.known_misuse_notes:
                        current = existing.known_misuse_notes or ""
                        if record.known_misuse_notes not in current:
                            existing.known_misuse_notes = (
                                f"{current}; {record.known_misuse_notes}".strip("; ")[:4000]
                                if current
                                else record.known_misuse_notes
                            )
                    batch_updated += 1
            db.commit()
            stats.inserted += batch_inserted
            stats.updated += batch_updated
            stats.batches_committed += 1
            LOGGER.info("Committed KB batch %d (%d records)", stats.batches_committed, len(batch))
        except Exception:
            db.rollback()
            LOGGER.exception("Failed KB batch starting at record %d; continuing", offset + 1)
    return stats


def import_xcyclopedia(
    db: Session,
    source: str,
    *,
    default_os: str = "windows",
    batch_size: int = 500,
    dry_run: bool = False,
) -> ImportStats:
    stats = ImportStats()
    data = _payload_bytes(source)
    raw_records: list[NormalizedRecord] = []
    for index, raw in enumerate(_records_from_bytes(data, source), start=1):
        stats.source_records += 1
        if not isinstance(raw, dict):
            stats.rejected_records += 1
            LOGGER.warning("Skipping record %d: expected object", index)
            continue
        try:
            raw_records.append(normalize_record(raw, default_os))
        except (TypeError, ValueError) as exc:
            stats.rejected_records += 1
            LOGGER.warning("Skipping record %d: %s", index, exc)
    stats.accepted_records = len(raw_records)
    if dry_run:
        merged = merge_records(raw_records)
        stats.merged_records = len(merged)
        return stats

    upsert_stats = upsert_normalized_records(
        db, raw_records, batch_size=batch_size, dry_run=False
    )
    stats.merged_records = upsert_stats.merged_records
    stats.inserted = upsert_stats.inserted
    stats.updated = upsert_stats.updated
    stats.batches_committed = upsert_stats.batches_committed
    return stats


def main() -> int:
    parser = argparse.ArgumentParser(description="Import xCyclopedia JSON/CSV/ZIP data into NornDesk KB")
    parser.add_argument("--input", required=True, help="Local path or HTTP(S) URL")
    parser.add_argument("--default-os", choices=sorted(SUPPORTED_OS), default="windows")
    parser.add_argument("--batch-size", type=int, default=500)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--log-level", default="INFO")
    args = parser.parse_args()
    if args.batch_size < 1:
        parser.error("--batch-size must be positive")
    logging.basicConfig(level=getattr(logging, args.log_level.upper(), logging.INFO), format="%(levelname)s %(message)s")
    from app.database import SessionLocal

    with SessionLocal() as db:
        stats = import_xcyclopedia(db, args.input, default_os=args.default_os, batch_size=args.batch_size, dry_run=args.dry_run)
    LOGGER.info("Imported source records=%d accepted=%d rejected=%d merged=%d inserted=%d updated=%d", stats.source_records, stats.accepted_records, stats.rejected_records, stats.merged_records, stats.inserted, stats.updated)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
