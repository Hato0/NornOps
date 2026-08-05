"""Organization workbench overview for the MVP dashboard."""

from __future__ import annotations

from fastapi import APIRouter
from sqlalchemy import func, select

from app.deps import DbSession, OrgMember
from app.kb_metrics import path_usage_snapshot
from app.models import Case, CaseIOC, ExecutableKBEntry, IOC, Membership, Note, Organization
from app.schemas import (
    DashboardCaseStats,
    DashboardCountByLabel,
    DashboardIOCStats,
    DashboardKnowledgeStats,
    DashboardOut,
    DashboardRecentCase,
    DashboardRecentCaseIOC,
    DashboardRecentNote,
    DashboardVerdictStats,
)

router = APIRouter(prefix="/orgs", tags=["dashboard"])


@router.get("/{organization_id}/dashboard", response_model=DashboardOut)
def get_dashboard(organization_id: int, membership: OrgMember, db: DbSession) -> DashboardOut:
    org = db.get(Organization, membership.organization_id)
    assert org is not None

    member_count = (
        db.scalar(
            select(func.count()).select_from(Membership).where(
                Membership.organization_id == organization_id
            )
        )
        or 0
    )

    case_rows = list(
        db.scalars(
            select(Case)
            .where(Case.organization_id == organization_id)
            .order_by(Case.updated_at.desc())
        )
    )
    open_count = sum(1 for case in case_rows if case.status == "open")
    closed_count = sum(1 for case in case_rows if case.status == "closed")

    case_ids = [case.id for case in case_rows]
    ioc_counts: dict[int, int] = {case_id: 0 for case_id in case_ids}
    if case_ids:
        for case_id, count in db.execute(
            select(CaseIOC.case_id, func.count())
            .where(CaseIOC.case_id.in_(case_ids))
            .group_by(CaseIOC.case_id)
        ):
            ioc_counts[int(case_id)] = int(count)

    recent_cases = [
        DashboardRecentCase(
            id=case.id,
            title=case.title,
            status=case.status,
            tags=list(case.tags or []),
            ioc_count=ioc_counts.get(case.id, 0),
            updated_at=case.updated_at,
        )
        for case in case_rows[:8]
    ]

    ioc_total = (
        db.scalar(
            select(func.count()).select_from(IOC).where(IOC.organization_id == organization_id)
        )
        or 0
    )
    linked_to_cases = (
        db.scalar(
            select(func.count(func.distinct(CaseIOC.ioc_id)))
            .select_from(CaseIOC)
            .join(Case, Case.id == CaseIOC.case_id)
            .where(Case.organization_id == organization_id)
        )
        or 0
    )
    by_type_rows = db.execute(
        select(IOC.type, func.count())
        .where(IOC.organization_id == organization_id)
        .group_by(IOC.type)
        .order_by(func.count().desc(), IOC.type.asc())
    ).all()
    by_type = [DashboardCountByLabel(label=str(label), count=int(count)) for label, count in by_type_rows]

    verdict_counts = {"clean": 0, "suspicious": 0, "malicious": 0, "unknown": 0}
    if case_ids:
        for verdict, count in db.execute(
            select(CaseIOC.snapshot_verdict, func.count())
            .where(CaseIOC.case_id.in_(case_ids))
            .group_by(CaseIOC.snapshot_verdict)
        ):
            key = (verdict or "unknown").lower()
            if key not in verdict_counts:
                key = "unknown"
            verdict_counts[key] += int(count)

    recent_case_ioc_rows = db.execute(
        select(CaseIOC, Case, IOC)
        .join(Case, Case.id == CaseIOC.case_id)
        .join(IOC, IOC.id == CaseIOC.ioc_id)
        .where(Case.organization_id == organization_id)
        .order_by(CaseIOC.created_at.desc())
        .limit(8)
    ).all()
    recent_case_iocs = [
        DashboardRecentCaseIOC(
            case_id=case.id,
            case_title=case.title,
            ioc_type=ioc.type,
            ioc_value=ioc.value,
            snapshot_score=link.snapshot_score,
            snapshot_verdict=link.snapshot_verdict,
            added_at=link.created_at,
        )
        for link, case, ioc in recent_case_ioc_rows
    ]

    notes_count = (
        db.scalar(
            select(func.count())
            .select_from(Note)
            .join(Case, Case.id == Note.case_id)
            .where(Case.organization_id == organization_id)
        )
        or 0
    )
    recent_note_rows = db.execute(
        select(Note, Case)
        .join(Case, Case.id == Note.case_id)
        .where(Case.organization_id == organization_id)
        .order_by(Note.created_at.desc())
        .limit(5)
    ).all()
    recent_notes = [
        DashboardRecentNote(
            id=note.id,
            case_id=case.id,
            case_title=case.title,
            content_preview=_preview(note.content),
            created_at=note.created_at,
        )
        for note, case in recent_note_rows
    ]

    kb_entries = db.scalar(select(func.count()).select_from(ExecutableKBEntry)) or 0
    usage = path_usage_snapshot()

    return DashboardOut(
        organization_id=organization_id,
        organization_name=org.name,
        member_count=int(member_count),
        cases=DashboardCaseStats(
            total=len(case_rows),
            open=open_count,
            closed=closed_count,
            recent=recent_cases,
        ),
        iocs=DashboardIOCStats(
            total=int(ioc_total),
            linked_to_cases=int(linked_to_cases),
            by_type=by_type,
        ),
        verdicts=DashboardVerdictStats(**verdict_counts),
        knowledge_base=DashboardKnowledgeStats(
            entry_count=int(kb_entries),
            path_queries=usage.total_queries,
            hit_rate=usage.hit_rate,
        ),
        recent_case_iocs=recent_case_iocs,
        recent_notes=recent_notes,
        notes_count=int(notes_count),
    )


def _preview(content: str, limit: int = 120) -> str:
    text = " ".join(content.split())
    return text if len(text) <= limit else text[: limit - 1] + "…"
