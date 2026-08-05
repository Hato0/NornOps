"""Idempotent multi-source executable KB refresh."""

from __future__ import annotations

import logging

from sqlalchemy.orm import Session

from app.kb_import import ImportStats, import_xcyclopedia, upsert_normalized_records
from app.kb_metrics import ImportManifest, write_import_manifest
from app.kb_sources import (
    load_gtfobins,
    load_lolbas,
    load_nsrl,
    load_software_catalog,
    load_winget_pkgs,
)

LOGGER = logging.getLogger("nornops.kb_update")


def _combine_stats(*parts: ImportStats) -> ImportStats:
    total = ImportStats()
    for part in parts:
        total.source_records += part.source_records
        total.accepted_records += part.accepted_records
        total.rejected_records += part.rejected_records
        total.merged_records += part.merged_records
        total.inserted += part.inserted
        total.updated += part.updated
        total.batches_committed += part.batches_committed
    return total


def run_kb_update(
    *,
    source: str,
    default_os: str = "windows",
    batch_size: int = 500,
    dry_run: bool = False,
    db: Session | None = None,
) -> ImportManifest:
    """Fetch/parse a single ``source`` URL/path and upsert into the executable KB."""
    LOGGER.info("Starting KB update from %s (dry_run=%s)", source, dry_run)

    def _run(session: Session) -> ImportManifest:
        stats = import_xcyclopedia(
            session,
            source,
            default_os=default_os,
            batch_size=batch_size,
            dry_run=dry_run,
        )
        return write_import_manifest(
            source=source,
            dry_run=dry_run,
            source_records=stats.source_records,
            accepted_records=stats.accepted_records,
            rejected_records=stats.rejected_records,
            merged_records=stats.merged_records,
            inserted=stats.inserted,
            updated=stats.updated,
            batches_committed=stats.batches_committed,
        )

    if db is not None:
        return _run(db)

    from app.database import SessionLocal

    with SessionLocal() as session:
        return _run(session)


def run_all_kb_updates(
    *,
    batch_size: int = 500,
    dry_run: bool = False,
    include_xcyclopedia: bool = True,
    include_lolbas: bool = True,
    include_gtfobins: bool = True,
    include_nsrl: bool = True,
    include_software: bool = True,
    include_winget: bool = True,
    db: Session | None = None,
) -> ImportManifest:
    """Refresh the KB from configured remote sources (+ optional local NSRL/winget)."""
    from app.config import settings

    def _run(session: Session) -> ImportManifest:
        parts: list[ImportStats] = []
        sources: list[str] = []

        if include_xcyclopedia and settings.xcyclopedia_kb_url:
            LOGGER.info("Importing xCyclopedia from %s", settings.xcyclopedia_kb_url)
            parts.append(
                import_xcyclopedia(
                    session,
                    settings.xcyclopedia_kb_url,
                    default_os="windows",
                    batch_size=batch_size,
                    dry_run=dry_run,
                )
            )
            sources.append(f"xcyclopedia:{settings.xcyclopedia_kb_url}")

        if include_lolbas and settings.lolbas_kb_url:
            LOGGER.info("Importing LOLBAS from %s", settings.lolbas_kb_url)
            records = load_lolbas(settings.lolbas_kb_url)
            parts.append(
                upsert_normalized_records(
                    session, records, batch_size=batch_size, dry_run=dry_run
                )
            )
            sources.append(f"lolbas:{settings.lolbas_kb_url}")

        if include_gtfobins and settings.gtfobins_kb_url:
            LOGGER.info("Importing GTFOBins from %s", settings.gtfobins_kb_url)
            records = load_gtfobins(settings.gtfobins_kb_url)
            parts.append(
                upsert_normalized_records(
                    session, records, batch_size=batch_size, dry_run=dry_run
                )
            )
            sources.append(f"gtfobins:{settings.gtfobins_kb_url}")

        if include_software:
            LOGGER.info("Importing curated software catalog")
            records = load_software_catalog()
            parts.append(
                upsert_normalized_records(
                    session, records, batch_size=batch_size, dry_run=dry_run
                )
            )
            sources.append("software:software_kb.json")

        if include_winget and settings.winget_pkgs_path:
            LOGGER.info("Importing winget manifests from %s", settings.winget_pkgs_path)
            records = load_winget_pkgs(
                settings.winget_pkgs_path,
                allowlist=settings.winget_package_allowlist_set or None,
            )
            parts.append(
                upsert_normalized_records(
                    session, records, batch_size=batch_size, dry_run=dry_run
                )
            )
            sources.append(f"winget:{settings.winget_pkgs_path}")

        if include_nsrl and settings.nsrl_kb_path:
            LOGGER.info("Importing NSRL from %s", settings.nsrl_kb_path)
            records = load_nsrl(settings.nsrl_kb_path, limit=settings.nsrl_kb_limit)
            parts.append(
                upsert_normalized_records(
                    session, records, batch_size=batch_size, dry_run=dry_run
                )
            )
            sources.append(f"nsrl:{settings.nsrl_kb_path}")

        if not parts:
            raise RuntimeError("No KB sources enabled or configured")

        stats = _combine_stats(*parts)
        return write_import_manifest(
            source="; ".join(sources),
            dry_run=dry_run,
            source_records=stats.source_records,
            accepted_records=stats.accepted_records,
            rejected_records=stats.rejected_records,
            merged_records=stats.merged_records,
            inserted=stats.inserted,
            updated=stats.updated,
            batches_committed=stats.batches_committed,
        )

    if db is not None:
        return _run(db)

    from app.database import SessionLocal

    with SessionLocal() as session:
        return _run(session)
