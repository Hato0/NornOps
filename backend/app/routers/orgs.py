from fastapi import APIRouter, status
from sqlalchemy import select

from app.deps import DbSession, OrgAdmin, OrgMember
from app.entitlements import get_entitlements_provider
from app.models import IOC, Membership, Organization
from app.schemas import (
    EntitlementsOut,
    IOCCreate,
    IOCOut,
    MembershipOut,
    MeterUsageOut,
    OrganizationOut,
)

router = APIRouter(prefix="/orgs", tags=["orgs"])


@router.get("/{organization_id}", response_model=OrganizationOut)
def get_organization(organization_id: int, membership: OrgMember, db: DbSession) -> Organization:
    return db.get(Organization, membership.organization_id)


@router.get("/{organization_id}/entitlements", response_model=EntitlementsOut)
def get_entitlements(organization_id: int, membership: OrgMember) -> EntitlementsOut:
    # Plans are per user; org path only authenticates membership.
    snapshot = get_entitlements_provider().get_snapshot(membership.user_id)
    return EntitlementsOut(
        edition=snapshot.edition,
        plan=snapshot.plan,
        features=snapshot.features,
        meters={
            name: MeterUsageOut(used=usage.used, limit=usage.limit)
            for name, usage in snapshot.meters.items()
        },
        upgrade_available=snapshot.upgrade_available,
    )


@router.get("/{organization_id}/members", response_model=list[MembershipOut])
def list_members(
    organization_id: int, membership: OrgAdmin, db: DbSession
) -> list[Membership]:
    return list(
        db.scalars(
            select(Membership).where(Membership.organization_id == organization_id)
        )
    )


@router.post("/{organization_id}/iocs", response_model=IOCOut, status_code=status.HTTP_201_CREATED)
def create_ioc(
    organization_id: int, payload: IOCCreate, membership: OrgMember, db: DbSession
) -> IOC:
    existing = db.scalar(
        select(IOC).where(
            IOC.organization_id == organization_id,
            IOC.type == payload.type,
            IOC.value == payload.value,
        )
    )
    if existing is not None:
        return existing

    ioc = IOC(
        organization_id=organization_id,
        created_by=membership.user_id,
        type=payload.type,
        value=payload.value,
    )
    db.add(ioc)
    db.commit()
    db.refresh(ioc)
    return ioc
