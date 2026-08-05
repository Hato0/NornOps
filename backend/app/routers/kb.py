from fastapi import APIRouter, Query
from sqlalchemy import func, or_, select

from app.deps import DbSession
from app.kb_metrics import path_usage_snapshot, read_import_manifest
from app.models import ExecutableKBEntry
from app.schemas import (
    ExecutableKBSearchResult,
    KBImportManifestOut,
    KBStatsOut,
    PathKBUsageStats,
)

router = APIRouter(prefix="/v1/kb", tags=["knowledge base"])
MAX_RESULTS = 50


@router.get("/stats", response_model=KBStatsOut)
def kb_stats(db: DbSession) -> KBStatsOut:
    """KB size plus Path Encyclopedia hit/miss rates since process start."""
    entry_count = db.scalar(select(func.count()).select_from(ExecutableKBEntry)) or 0
    usage = path_usage_snapshot()
    manifest = read_import_manifest()
    return KBStatsOut(
        entry_count=entry_count,
        path_usage=PathKBUsageStats(
            total_queries=usage.total_queries,
            kb_hits=usage.kb_hits,
            kb_misses=usage.kb_misses,
            expected_path_hits=usage.expected_path_hits,
            hit_rate=usage.hit_rate,
        ),
        last_import=KBImportManifestOut(**manifest.__dict__) if manifest else None,
    )


@router.get("/executables/search", response_model=list[ExecutableKBSearchResult])
def search_executables(
    db: DbSession,
    q: str = Query(..., min_length=1, max_length=200),
) -> list[ExecutableKBSearchResult]:
    term = q.strip()
    if not term:
        return []

    pattern = f"%{term}%"
    entries = db.scalars(
        select(ExecutableKBEntry)
        .where(
            or_(
                ExecutableKBEntry.filename.ilike(pattern),
                ExecutableKBEntry.product_name.ilike(pattern),
                ExecutableKBEntry.vendor.ilike(pattern),
                ExecutableKBEntry.description.ilike(pattern),
            )
        )
        .order_by(ExecutableKBEntry.os, ExecutableKBEntry.filename)
        .limit(MAX_RESULTS)
    )
    return [
        ExecutableKBSearchResult(
            filename=entry.filename,
            os=entry.os,
            canonical_paths=list(entry.canonical_paths),
            product=entry.product_name,
            vendor=entry.vendor,
            description=entry.description,
            tags=list(entry.tags),
        )
        for entry in entries
    ]
