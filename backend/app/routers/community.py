"""Cross-organization community indicator sharing."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query, status
from sqlalchemy import func, or_, select

from app.deps import CurrentUser, DbSession
from app.entitlements import EntitlementError, get_entitlements_provider
from app.entitlements import features as feat
from app.entitlements.http import raise_entitlement_http
from app.ioc_normalization import normalize_iocs
from app.models import CommunityIOC, IOC, Membership, Organization, User
from app.schemas import (
    CommunityIOCImportOut,
    CommunityIOCImportRequest,
    CommunityIOCListOut,
    CommunityIOCOut,
    CommunityIOCPublish,
)

router = APIRouter(prefix="/v1/community", tags=["community"])


def _membership_for(user_id: int, organization_id: int, db: DbSession) -> Membership:
    membership = db.scalar(
        select(Membership).where(
            Membership.user_id == user_id,
            Membership.organization_id == organization_id,
        )
    )
    if membership is None:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Not a member of this organization")
    return membership


def _can_unpublish(item: CommunityIOC, user: User, db: DbSession) -> bool:
    if item.published_by_user_id == user.id:
        return True
    if item.published_by_org_id is None:
        return False
    membership = db.scalar(
        select(Membership).where(
            Membership.user_id == user.id,
            Membership.organization_id == item.published_by_org_id,
            Membership.role == "admin",
        )
    )
    return membership is not None


def _to_out(item: CommunityIOC, user: User, db: DbSession) -> CommunityIOCOut:
    publisher_email = None
    publisher_org_name = None
    if item.published_by_user_id is not None:
        publisher = db.get(User, item.published_by_user_id)
        publisher_email = publisher.email if publisher else None
    if item.published_by_org_id is not None:
        org = db.get(Organization, item.published_by_org_id)
        publisher_org_name = org.name if org else None
    return CommunityIOCOut(
        id=item.id,
        type=item.type,
        value=item.value,
        source=item.source,
        description=item.description,
        tags=list(item.tags or []),
        snapshot_score=item.snapshot_score,
        snapshot_verdict=item.snapshot_verdict,
        published_by_user_id=item.published_by_user_id,
        published_by_org_id=item.published_by_org_id,
        publisher_email=publisher_email,
        publisher_org_name=publisher_org_name,
        created_at=item.created_at,
        updated_at=item.updated_at,
        can_unpublish=_can_unpublish(item, user, db),
    )


@router.get("/iocs", response_model=CommunityIOCListOut)
def list_community_iocs(
    user: CurrentUser,
    db: DbSession,
    q: str | None = Query(default=None, max_length=512),
    type: str | None = Query(default=None, max_length=32),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> CommunityIOCListOut:
    stmt = select(CommunityIOC)
    count_stmt = select(func.count()).select_from(CommunityIOC)
    if type:
        stmt = stmt.where(CommunityIOC.type == type.strip().lower())
        count_stmt = count_stmt.where(CommunityIOC.type == type.strip().lower())
    if q and q.strip():
        needle = f"%{q.strip().lower()}%"
        filt = or_(
            func.lower(CommunityIOC.value).like(needle),
            func.lower(func.coalesce(CommunityIOC.description, "")).like(needle),
        )
        stmt = stmt.where(filt)
        count_stmt = count_stmt.where(filt)

    total = int(db.scalar(count_stmt) or 0)
    rows = list(
        db.scalars(
            stmt.order_by(CommunityIOC.updated_at.desc(), CommunityIOC.id.desc())
            .offset(offset)
            .limit(limit)
        )
    )
    return CommunityIOCListOut(
        items=[_to_out(row, user, db) for row in rows],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.post("/iocs", response_model=CommunityIOCOut, status_code=status.HTTP_201_CREATED)
def publish_community_ioc(
    payload: CommunityIOCPublish,
    user: CurrentUser,
    db: DbSession,
) -> CommunityIOCOut:
    _membership_for(user.id, payload.organization_id, db)
    try:
        get_entitlements_provider().require_feature(user.id, feat.COMMUNITY_PUBLISH)
    except EntitlementError as exc:
        raise_entitlement_http(exc)

    normalized = normalize_iocs([payload.value])[0]
    if not normalized.valid:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Not a valid indicator")

    ioc_type = (payload.type or normalized.type).strip().lower()
    if ioc_type != normalized.type and payload.type:
        # Prefer auto-detected type when client type disagrees with normalization.
        ioc_type = normalized.type

    existing = db.scalar(
        select(CommunityIOC).where(
            CommunityIOC.type == ioc_type,
            CommunityIOC.value == normalized.value,
        )
    )
    if existing is None:
        item = CommunityIOC(
            type=ioc_type,
            value=normalized.value,
            source=(payload.source or "nornops"),
            description=payload.description,
            published_by_user_id=user.id,
            published_by_org_id=payload.organization_id,
            tags=payload.tags,
            snapshot_score=payload.snapshot_score,
            snapshot_verdict=payload.snapshot_verdict,
        )
        db.add(item)
    else:
        existing.source = payload.source or existing.source or "nornops"
        existing.description = payload.description
        existing.tags = payload.tags
        existing.snapshot_score = payload.snapshot_score
        existing.snapshot_verdict = payload.snapshot_verdict
        existing.published_by_user_id = user.id
        existing.published_by_org_id = payload.organization_id
        item = existing

    db.commit()
    db.refresh(item)
    return _to_out(item, user, db)


@router.delete("/iocs/{community_ioc_id}", status_code=status.HTTP_204_NO_CONTENT)
def unpublish_community_ioc(
    community_ioc_id: int,
    user: CurrentUser,
    db: DbSession,
) -> None:
    item = db.get(CommunityIOC, community_ioc_id)
    if item is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Community indicator not found")
    if not _can_unpublish(item, user, db):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Not allowed to unpublish this indicator")
    db.delete(item)
    db.commit()


@router.post("/iocs/{community_ioc_id}/import", response_model=CommunityIOCImportOut)
def import_community_ioc(
    community_ioc_id: int,
    payload: CommunityIOCImportRequest,
    user: CurrentUser,
    db: DbSession,
) -> CommunityIOCImportOut:
    membership = _membership_for(user.id, payload.organization_id, db)
    item = db.get(CommunityIOC, community_ioc_id)
    if item is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Community indicator not found")

    existing = db.scalar(
        select(IOC).where(
            IOC.organization_id == membership.organization_id,
            IOC.type == item.type,
            IOC.value == item.value,
        )
    )
    if existing is not None:
        return CommunityIOCImportOut(
            ioc_id=existing.id,
            organization_id=membership.organization_id,
            type=existing.type,
            value=existing.value,
            created=False,
        )

    ioc = IOC(
        organization_id=membership.organization_id,
        created_by=user.id,
        type=item.type,
        value=item.value,
        description=item.description,
    )
    db.add(ioc)
    db.commit()
    db.refresh(ioc)
    return CommunityIOCImportOut(
        ioc_id=ioc.id,
        organization_id=membership.organization_id,
        type=ioc.type,
        value=ioc.value,
        created=True,
    )
