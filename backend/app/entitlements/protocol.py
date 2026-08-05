"""Entitlements provider protocol — self-host unlimited, cloud plugs in metering."""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from pydantic import BaseModel, Field


class MeterUsage(BaseModel):
    used: int = 0
    limit: int | None = None  # None = unlimited


class EntitlementsSnapshot(BaseModel):
    edition: str  # self_hosted | cloud
    plan: str  # e.g. unlimited | free | starter | pro
    features: dict[str, bool] = Field(default_factory=dict)
    meters: dict[str, MeterUsage] = Field(default_factory=dict)
    upgrade_available: bool = False


@runtime_checkable
class EntitlementsProvider(Protocol):
    """Plans and meters are per user (not per organization)."""

    def get_snapshot(self, user_id: int) -> EntitlementsSnapshot: ...

    def require_feature(self, user_id: int, feature: str) -> None: ...

    def consume(self, user_id: int, meter: str, amount: int = 1) -> None: ...
