from fastapi import APIRouter

from app.deps import (
    DbSession,
    OptionalUser,
    resolve_org_for_entitlements,
    resolve_user_for_entitlements,
)
from app.entitlements import (
    EntitlementError,
    get_entitlements_provider,
    is_cloud_edition,
)
from app.entitlements import features as feat
from app.entitlements import meters as meter
from app.entitlements.http import raise_entitlement_http
from app.enrichment import EnrichmentOrchestrator, build_default_sources, build_verdict
from app.enrichment.verdict_cache import VerdictCache, build_verdict_cache
from app.ioc_normalization import normalize_iocs
from app.schemas import IOCEnrichItem, IOCEnrichRequest, IOCEnrichResponse

router = APIRouter(prefix="/v1/ioc", tags=["ioc"])

# Sources are resolved once from configured API keys; empty when none are set.
_orchestrator = EnrichmentOrchestrator(build_default_sources())
_verdict_cache: VerdictCache = build_verdict_cache()


@router.post("/enrich", response_model=IOCEnrichResponse)
def enrich(
    payload: IOCEnrichRequest,
    db: DbSession,
    user: OptionalUser,
) -> IOCEnrichResponse:
    # Org id is optional context (shared workspace); plans/meters are per user.
    if payload.organization_id is not None:
        resolve_org_for_entitlements(
            payload.organization_id,
            user,
            db,
            require_org=False,
        )
    user_id = resolve_user_for_entitlements(user, require_user=is_cloud_edition())
    entitlements = get_entitlements_provider() if user_id is not None else None

    enable_ai = payload.enable_ai
    if entitlements is not None and enable_ai:
        try:
            entitlements.require_feature(user_id, feat.AI)
        except EntitlementError:
            enable_ai = False

    items: list[IOCEnrichItem] = []
    for ioc in normalize_iocs(payload.values):
        if not ioc.valid:
            items.append(
                IOCEnrichItem(
                    type=ioc.type,
                    value=ioc.value,
                    valid=False,
                    verdict=None,
                    cached=False,
                    cached_at=None,
                )
            )
            continue

        if entitlements is not None:
            try:
                entitlements.consume(user_id, meter.ENRICH, 1)
            except EntitlementError as exc:
                raise_entitlement_http(exc)

        cached = None
        if not payload.refresh:
            cached = _verdict_cache.get(ioc.type, ioc.value, enable_ai=enable_ai)

        if cached is not None:
            items.append(
                IOCEnrichItem(
                    type=ioc.type,
                    value=ioc.value,
                    valid=True,
                    verdict=cached.verdict,
                    cached=True,
                    cached_at=cached.cached_at,
                )
            )
            continue

        if entitlements is not None and enable_ai:
            try:
                entitlements.consume(user_id, meter.AI, 1)
            except EntitlementError as exc:
                # Fall back to enrich without AI when AI quota is exhausted.
                enable_ai = False

        verdict = build_verdict(
            _orchestrator.enrich(ioc),
            enable_ai=enable_ai,
        )
        stored = _verdict_cache.set(
            ioc.type,
            ioc.value,
            verdict,
            enable_ai=enable_ai,
        )
        items.append(
            IOCEnrichItem(
                type=ioc.type,
                value=ioc.value,
                valid=True,
                verdict=verdict,
                cached=False,
                cached_at=stored.cached_at if stored else None,
            )
        )
    return IOCEnrichResponse(results=items)
