from fastapi import APIRouter, HTTPException, status

from app.deps import (
    DbSession,
    OptionalUser,
    resolve_org_for_entitlements,
    resolve_user_for_entitlements,
)
from app.entitlements import EntitlementError, get_entitlements_provider, is_cloud_edition
from app.entitlements import features as feat
from app.entitlements import meters as meter
from app.entitlements.http import raise_entitlement_http
from app.kb_metrics import record_path_analysis
from app.path_analyzer import analyze_path
from app.schemas import (
    ExecutableMetadata,
    FileReputationOut,
    ParsedPathDetails,
    PathEncyclopediaRequest,
    PathEncyclopediaResponse,
    PathSignals,
    PathSummary,
)

router = APIRouter(prefix="/v1/path", tags=["path"])


@router.post("/encyclopedia", response_model=PathEncyclopediaResponse)
def analyze_encyclopedia(
    payload: PathEncyclopediaRequest,
    db: DbSession,
    user: OptionalUser,
) -> PathEncyclopediaResponse:
    if payload.organization_id is not None:
        resolve_org_for_entitlements(
            payload.organization_id,
            user,
            db,
            require_org=False,
        )
    user_id = resolve_user_for_entitlements(user, require_user=is_cloud_edition())
    if user_id is not None:
        entitlements = get_entitlements_provider()
        try:
            entitlements.require_feature(user_id, feat.PATH_ENCYCLOPEDIA)
            entitlements.consume(user_id, meter.PATH, 1)
        except EntitlementError as exc:
            raise_entitlement_http(exc)

    try:
        analysis = analyze_path(
            db,
            file_path=payload.path,
            filename=payload.filename,
            os_name=payload.os,
            file_hash=payload.file_hash,
        )
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc

    record_path_analysis(
        kb_hit=analysis.kb is not None,
        expected_path_match=analysis.kb_match,
    )

    root = "/" if analysis.os != "windows" else (f"{analysis.drive}\\" if analysis.drive else "\\")
    return PathEncyclopediaResponse(
        summary=PathSummary(
            score=analysis.score,
            verdict=analysis.verdict,
            explanation=analysis.explanation,
            category=analysis.path_category,
        ),
        executable_metadata=(
            ExecutableMetadata(
                filename=analysis.filename,
                product=analysis.kb.product_name,
                vendor=analysis.kb.vendor,
                description=analysis.kb.description,
                canonical_paths=analysis.kb.canonical_paths,
                known_misuse_notes=analysis.kb.known_misuse_notes,
            )
            if analysis.kb
            else None
        ),
        path_details=ParsedPathDetails(
            normalized_path=analysis.normalized_path,
            drive_or_root=analysis.drive or root,
            directories=analysis.directories,
            basename=analysis.filename,
        ),
        signals=PathSignals(
            kb_match=analysis.kb is not None,
            expected_path_match=analysis.kb_match,
            high_risk_location=analysis.path_category
            in {"temp_dir", "appdata_dir", "network_share"},
        ),
        reputation=FileReputationOut(**analysis.reputation.as_dict()),
    )
