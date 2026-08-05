from typing import Annotated

from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Membership, User
from app.security import decode_access_token

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="auth/login")
oauth2_scheme_optional = OAuth2PasswordBearer(tokenUrl="auth/login", auto_error=False)


def get_current_user(
    token: Annotated[str, Depends(oauth2_scheme)],
    db: Annotated[Session, Depends(get_db)],
) -> User:
    credentials_error = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    subject = decode_access_token(token)
    if subject is None:
        raise credentials_error
    user = db.get(User, int(subject)) if subject.isdigit() else None
    if user is None:
        raise credentials_error
    return user


def get_optional_user(
    token: Annotated[str | None, Depends(oauth2_scheme_optional)],
    db: Annotated[Session, Depends(get_db)],
) -> User | None:
    if not token:
        return None
    subject = decode_access_token(token)
    if subject is None or not subject.isdigit():
        return None
    return db.get(User, int(subject))


CurrentUser = Annotated[User, Depends(get_current_user)]
OptionalUser = Annotated[User | None, Depends(get_optional_user)]
DbSession = Annotated[Session, Depends(get_db)]


def get_membership(
    organization_id: int,
    user: CurrentUser,
    db: DbSession,
) -> Membership:
    membership = db.scalar(
        select(Membership).where(
            Membership.user_id == user.id,
            Membership.organization_id == organization_id,
        )
    )
    if membership is None:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Not a member of this organization")
    return membership


def require_org_admin(membership: Annotated[Membership, Depends(get_membership)]) -> Membership:
    if membership.role != "admin":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Admin role required")
    return membership


OrgMember = Annotated[Membership, Depends(get_membership)]
OrgAdmin = Annotated[Membership, Depends(require_org_admin)]


def resolve_org_for_entitlements(
    organization_id: int | None,
    user: User | None,
    db: Session,
    *,
    require_org: bool,
) -> int | None:
    """Validate org membership when an org id is present / required."""
    if organization_id is None:
        if require_org:
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST,
                "organization_id is required",
            )
        return None
    if user is None:
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            "Authentication required for organization-scoped usage",
            headers={"WWW-Authenticate": "Bearer"},
        )
    membership = db.scalar(
        select(Membership).where(
            Membership.user_id == user.id,
            Membership.organization_id == organization_id,
        )
    )
    if membership is None:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Not a member of this organization")
    return organization_id


def resolve_user_for_entitlements(
    user: User | None,
    *,
    require_user: bool,
) -> int | None:
    """Cloud metering/plans are per user. Returns user.id or None (self-host / anonymous)."""
    if user is None:
        if require_user:
            raise HTTPException(
                status.HTTP_401_UNAUTHORIZED,
                "Authentication required",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return None
    return user.id
