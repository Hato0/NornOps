"""Published marketing plans for NornOps Cloud (not enforcement — see private catalog)."""

from __future__ import annotations

from pydantic import BaseModel, Field


class MarketingMeter(BaseModel):
    id: str
    label: str
    daily_limit: int | None = None  # None = unlimited / n/a


class MarketingPlan(BaseModel):
    id: str
    name: str
    price_label: str
    blurb: str
    highlighted: bool = False
    features: list[str] = Field(default_factory=list)
    meters: list[MarketingMeter] = Field(default_factory=list)
    feature_flags: dict[str, bool] = Field(default_factory=dict)


# Customer-facing Cloud tiers. Enforcement limits live in nornops-cloud catalog.
# Community publish is on every tier so the hosted feed can grow from day one.
CLOUD_MARKETING_PLANS: list[MarketingPlan] = [
    MarketingPlan(
        id="free",
        name="Free",
        price_label="€0",
        blurb="A small taste of enrichment — and you can already share tips with the Community.",
        features=[
            "IOC enrichment (tiny daily quota)",
            "Cases & org IOC store",
            "Community browse, import & publish",
            "No AI context",
            "No Path Encyclopedia",
        ],
        meters=[
            MarketingMeter(id="enrich", label="Enrich / day", daily_limit=10),
            MarketingMeter(id="ai", label="AI / day", daily_limit=0),
            MarketingMeter(id="path", label="Path / day", daily_limit=0),
        ],
        feature_flags={
            "ai": False,
            "path_encyclopedia": False,
            "community_publish": True,
        },
    ),
    MarketingPlan(
        id="starter",
        name="Starter",
        price_label="Contact us",
        blurb="Day-to-day SOC triage with AI summaries and path analysis under fair quotas.",
        highlighted=True,
        features=[
            "Higher enrich quota",
            "AI context summaries",
            "Path Encyclopedia",
            "Cases & Community (browse, import, publish)",
        ],
        meters=[
            MarketingMeter(id="enrich", label="Enrich / day", daily_limit=200),
            MarketingMeter(id="ai", label="AI / day", daily_limit=50),
            MarketingMeter(id="path", label="Path / day", daily_limit=50),
        ],
        feature_flags={
            "ai": True,
            "path_encyclopedia": True,
            "community_publish": True,
        },
    ),
    MarketingPlan(
        id="pro",
        name="Pro",
        price_label="Contact us",
        blurb="High-volume workbench for teams that live in NornOps every day.",
        features=[
            "High enrich / AI / Path quotas",
            "Community browse, import & publish",
            "Everything in Starter",
            "Org extras (SSO, audit logs) later",
        ],
        meters=[
            MarketingMeter(id="enrich", label="Enrich / day", daily_limit=2000),
            MarketingMeter(id="ai", label="AI / day", daily_limit=500),
            MarketingMeter(id="path", label="Path / day", daily_limit=500),
        ],
        feature_flags={
            "ai": True,
            "path_encyclopedia": True,
            "community_publish": True,
        },
    ),
]
