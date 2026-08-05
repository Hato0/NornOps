"""Map entitlement errors to FastAPI HTTPException."""

from __future__ import annotations

from fastapi import HTTPException, status

from app.entitlements.errors import EntitlementError, FeatureNotEntitled, QuotaExceeded


def raise_entitlement_http(exc: EntitlementError) -> None:
    if isinstance(exc, QuotaExceeded):
        raise HTTPException(
            status_code=status.HTTP_402_PAYMENT_REQUIRED,
            detail={
                "code": exc.code,
                "meter": exc.meter,
                "message": exc.message,
            },
        ) from exc
    if isinstance(exc, FeatureNotEntitled):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "code": exc.code,
                "feature": exc.feature,
                "message": exc.message,
            },
        ) from exc
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail={"code": exc.code, "message": exc.message},
    ) from exc
