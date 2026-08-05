"""Default provider: every feature on, no quotas (self-hosted / air-gapped)."""

from __future__ import annotations

from app.entitlements.protocol import EntitlementsSnapshot, MeterUsage


class SelfHostedEntitlements:
    def get_snapshot(self, user_id: int) -> EntitlementsSnapshot:
        _ = user_id
        return EntitlementsSnapshot(
            edition="self_hosted",
            plan="unlimited",
            features={},
            meters={},
            upgrade_available=False,
        )

    def require_feature(self, user_id: int, feature: str) -> None:
        _ = user_id, feature

    def consume(self, user_id: int, meter: str, amount: int = 1) -> None:
        _ = user_id, meter, amount
