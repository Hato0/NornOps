"""Standardized verdict output for IOC enrichment.

Assembles scoring, optional NVIDIA AI context summary, site metadata for
domain/url IOCs, and the orchestrator's per-source breakdown into one stable,
frontend-friendly shape.
"""

from __future__ import annotations

from datetime import datetime, timezone

from pydantic import BaseModel, Field

from app.config import settings
from app.enrichment.ai_context import AIContextSummary, summarize_ioc_context
from app.enrichment.orchestrator import EnrichmentBundle, SourceResult
from app.enrichment.scoring import apply_ai_adjustment, score_bundle
from app.enrichment.site_categories import resolve_site_category
from app.enrichment.site_identity import SiteIdentity, lookup_site_identity
from app.enrichment.site_meta import SiteMeta, fetch_site_meta

CONFIDENCE_HIGH = "high"
CONFIDENCE_MEDIUM = "medium"
CONFIDENCE_LOW = "low"


class SourceVerdict(BaseModel):
    source: str
    status: str  # ok | error | timeout | unsupported
    found: bool = False
    verdict: str | None = None
    stats: dict[str, int] = Field(default_factory=dict)
    tags: list[str] = Field(default_factory=list)
    details: dict = Field(default_factory=dict)
    permalink: str | None = None
    error: str | None = None


class AIContextOut(BaseModel):
    summary: str
    key_points: list[str] = Field(default_factory=list)
    risk_adjustment: int = 0
    suggested_label: str | None = None
    confidence: float = 0.0
    model: str | None = None
    error: str | None = None
    site_category: str | None = None
    site_summary: str | None = None


class SiteMetaOut(BaseModel):
    title: str | None = None
    description: str | None = None
    final_url: str | None = None
    # Public reputation / knowledge-graph style identity (DuckDuckGo, etc.).
    identity_name: str | None = None
    identity_summary: str | None = None
    identity_url: str | None = None
    identity_source: str | None = None
    identity_entity: str | None = None
    categories: list[str] = Field(default_factory=list)
    # Resolved canonical badge (blog, commerce, …) even when AI is off.
    site_category: str | None = None


class Verdict(BaseModel):
    type: str
    value: str
    score: int  # 0-100
    label: str  # clean | suspicious | malicious
    explanation: str
    score_reasons: list[str] = Field(default_factory=list)
    confidence: int | None = None  # 0-100, based on source coverage
    confidence_label: str | None = None  # low | medium | high
    sources: list[SourceVerdict] = Field(default_factory=list)
    ai_context: AIContextOut | None = None
    site_meta: SiteMetaOut | None = None
    timestamp: datetime


def _source_verdict(result: SourceResult) -> SourceVerdict:
    data = result.data
    if data is None:
        return SourceVerdict(source=result.source, status=result.status, error=result.error)
    return SourceVerdict(
        source=result.source,
        status=result.status,
        found=data.found,
        verdict=data.verdict,
        stats=data.stats,
        tags=data.tags,
        details=data.details,
        permalink=data.permalink,
    )


def _confidence(results: list[SourceResult]) -> tuple[int | None, str | None]:
    if not results:
        return None, None
    ok = sum(1 for r in results if r.status == "ok")
    percent = round(ok / len(results) * 100)
    if percent >= 67:
        label = CONFIDENCE_HIGH
    elif percent >= 34:
        label = CONFIDENCE_MEDIUM
    else:
        label = CONFIDENCE_LOW
    return percent, label


def _ai_out(
    summary: AIContextSummary | None,
    *,
    site_meta: SiteMeta | None = None,
    identity: SiteIdentity | None = None,
    categories: list[str] | None = None,
) -> AIContextOut | None:
    if summary is None:
        return None
    site_category = resolve_site_category(
        summary.site_category,
        fallback_texts=[
            summary.site_summary,
            summary.summary,
            identity.summary if identity else None,
            identity.name if identity else None,
            identity.entity if identity else None,
            site_meta.title if site_meta else None,
            site_meta.description if site_meta else None,
            " ".join(categories or []),
        ],
    )
    return AIContextOut(
        summary=summary.summary,
        key_points=summary.key_points,
        risk_adjustment=summary.risk_adjustment,
        suggested_label=summary.suggested_label,
        confidence=summary.confidence,
        model=summary.model,
        error=summary.error,
        site_category=site_category,
        site_summary=summary.site_summary,
    )


def _site_meta_out(
    meta: SiteMeta | None,
    identity: SiteIdentity | None,
    categories: list[str],
    *,
    site_category: str | None = None,
) -> SiteMetaOut | None:
    if meta is None and identity is None and not categories and not site_category:
        return None
    return SiteMetaOut(
        title=meta.title if meta else None,
        description=meta.description if meta else None,
        final_url=meta.final_url if meta else None,
        identity_name=identity.name if identity else None,
        identity_summary=identity.summary if identity else None,
        identity_url=identity.url if identity else None,
        identity_source=identity.source if identity else None,
        identity_entity=identity.entity if identity else None,
        categories=categories[:12],
        site_category=site_category,
    )


def _vt_categories(bundle: EnrichmentBundle) -> list[str]:
    labels: list[str] = []
    seen: set[str] = set()
    for result in bundle.results:
        data = result.data
        if result.status != "ok" or data is None:
            continue
        for label in data.details.get("categories") or []:
            text = str(label).strip()
            key = text.lower()
            if text and key not in seen:
                seen.add(key)
                labels.append(text)
    return labels


def build_verdict(bundle: EnrichmentBundle, *, enable_ai: bool = True) -> Verdict:
    risk = score_bundle(bundle)

    site_meta: SiteMeta | None = None
    identity: SiteIdentity | None = None
    categories: list[str] = []
    if bundle.type in {"domain", "url"}:
        if settings.site_meta_enabled:
            site_meta = fetch_site_meta(bundle.type, bundle.value)
        identity = lookup_site_identity(bundle.type, bundle.value)
        categories = _vt_categories(bundle)

    # Request flag + global env/key gate. Org plan gates force enable_ai off upstream.
    ai = (
        summarize_ioc_context(
            bundle,
            base_score=risk.score,
            base_label=risk.label,
            site_meta=site_meta,
            site_identity=identity,
            site_categories=categories,
        )
        if enable_ai
        else None
    )
    if ai is not None and not ai.error and ai.summary:
        # Only apply score movement when the model is reasonably confident.
        delta = ai.risk_adjustment if ai.confidence >= 0.4 else 0
        risk = apply_ai_adjustment(
            risk,
            delta=delta,
            summary=ai.summary,
            min_delta=settings.nvidia_score_delta_min,
            max_delta=settings.nvidia_score_delta_max,
        )
        # Optional soft label nudge when AI is confident and engines are mid-band.
        if (
            ai.confidence >= 0.6
            and ai.suggested_label
            and risk.label != "malicious"
            and ai.suggested_label == "malicious"
            and risk.score >= 50
        ):
            risk = risk.model_copy(update={"label": "malicious"})
        elif (
            ai.confidence >= 0.6
            and ai.suggested_label == "suspicious"
            and risk.label == "clean"
            and risk.score >= 15
        ):
            risk = risk.model_copy(update={"label": "suspicious"})

    confidence, confidence_label = _confidence(bundle.results)
    ai_out = _ai_out(
        ai,
        site_meta=site_meta,
        identity=identity,
        categories=categories,
    )
    site_category = resolve_site_category(
        ai_out.site_category if ai_out else None,
        fallback_texts=[
            ai.site_summary if ai else None,
            ai.summary if ai else None,
            identity.summary if identity else None,
            identity.name if identity else None,
            identity.entity if identity else None,
            site_meta.title if site_meta else None,
            site_meta.description if site_meta else None,
            " ".join(categories),
        ],
    )
    if ai_out is not None and site_category:
        ai_out = ai_out.model_copy(update={"site_category": site_category})

    return Verdict(
        type=bundle.type,
        value=bundle.value,
        score=risk.score,
        label=risk.label,
        explanation=risk.explanation,
        score_reasons=risk.reasons,
        confidence=confidence,
        confidence_label=confidence_label,
        sources=[_source_verdict(r) for r in bundle.results],
        ai_context=ai_out,
        site_meta=_site_meta_out(
            site_meta,
            identity,
            categories,
            site_category=site_category,
        ),
        timestamp=datetime.now(timezone.utc),
    )
