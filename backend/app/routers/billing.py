"""Cloud pricing surface — marketing plans + checkout/portal when billing plugin is loaded."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, status

from app.billing.marketing import CLOUD_MARKETING_PLANS
from app.deps import CurrentUser
from app.entitlements import get_billing_service, get_entitlements_provider, is_cloud_edition
from app.schemas import (
    BillingCheckoutOut,
    BillingCheckoutRequest,
    BillingMeterOut,
    BillingPlanOut,
    BillingPlansOut,
    BillingPortalOut,
    BillingPortalRequest,
)

router = APIRouter(prefix="/v1/billing", tags=["billing"])


def _plans_out(*, current_plan: str | None = None) -> BillingPlansOut:
    billing = get_billing_service()
    checkout_enabled = bool(
        is_cloud_edition() and billing is not None and billing.checkout_enabled()
    )
    return BillingPlansOut(
        edition="cloud" if is_cloud_edition() else "self_hosted",
        checkout_enabled=checkout_enabled,
        current_plan=current_plan,
        plans=[
            BillingPlanOut(
                id=plan.id,
                name=plan.name,
                price_label=plan.price_label,
                blurb=plan.blurb,
                highlighted=plan.highlighted,
                features=plan.features,
                meters=[
                    BillingMeterOut(id=m.id, label=m.label, daily_limit=m.daily_limit)
                    for m in plan.meters
                ],
                feature_flags=plan.feature_flags,
            )
            for plan in CLOUD_MARKETING_PLANS
        ],
    )


@router.get("/plans", response_model=BillingPlansOut)
def list_plans(user: CurrentUser) -> BillingPlansOut:
    current_plan = None
    try:
        current_plan = get_entitlements_provider().get_snapshot(user.id).plan
    except Exception:
        current_plan = None
    return _plans_out(current_plan=current_plan)


@router.post("/checkout", response_model=BillingCheckoutOut)
def create_checkout(
    payload: BillingCheckoutRequest,
    user: CurrentUser,
) -> BillingCheckoutOut:
    if not is_cloud_edition():
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "Checkout is only available on NornOps Cloud",
        )
    billing = get_billing_service()
    if billing is None or not billing.checkout_enabled():
        raise HTTPException(
            status.HTTP_501_NOT_IMPLEMENTED,
            "Billing is not configured on this deployment",
        )
    try:
        url = billing.create_checkout_session(
            user_id=user.id,
            plan=payload.plan,
            success_url=payload.success_url,
            cancel_url=payload.cancel_url,
            customer_email=user.email,
        )
    except ValueError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, str(exc)) from exc
    return BillingCheckoutOut(url=url)


@router.post("/portal", response_model=BillingPortalOut)
def create_portal(
    payload: BillingPortalRequest,
    user: CurrentUser,
) -> BillingPortalOut:
    if not is_cloud_edition():
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "Billing portal is only available on NornOps Cloud",
        )
    billing = get_billing_service()
    if billing is None or not billing.checkout_enabled():
        raise HTTPException(
            status.HTTP_501_NOT_IMPLEMENTED,
            "Billing is not configured on this deployment",
        )
    try:
        url = billing.create_portal_session(
            user_id=user.id,
            return_url=payload.return_url,
        )
    except ValueError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, str(exc)) from exc
    return BillingPortalOut(url=url)
