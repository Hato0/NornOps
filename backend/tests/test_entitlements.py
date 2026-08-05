"""Entitlements API and gate coverage with a fake limited provider."""

from __future__ import annotations

import pytest

from app.entitlements import (
    FeatureNotEntitled,
    QuotaExceeded,
    get_entitlements_provider,
    reset_entitlements_provider,
)
from app.entitlements import features as feat
from app.entitlements import meters as meter
from app.entitlements.protocol import EntitlementsSnapshot, MeterUsage
from app.entitlements.self_hosted import SelfHostedEntitlements


class LimitedEntitlements:
    """Cloud-like provider for tests: free plan, tiny enrich quota, no AI/path/publish."""

    def __init__(self, *, enrich_limit: int = 2) -> None:
        self.enrich_limit = enrich_limit
        self._used: dict[str, int] = {meter.ENRICH: 0, meter.AI: 0, meter.PATH: 0}
        self.features = {
            feat.AI: False,
            feat.PATH_ENCYCLOPEDIA: False,
            feat.COMMUNITY_PUBLISH: False,
        }

    def get_snapshot(self, user_id: int) -> EntitlementsSnapshot:
        _ = user_id
        return EntitlementsSnapshot(
            edition="cloud",
            plan="free",
            features=dict(self.features),
            meters={
                name: MeterUsage(used=self._used[name], limit=self.enrich_limit if name == meter.ENRICH else 0)
                for name in (meter.ENRICH, meter.AI, meter.PATH)
            },
            upgrade_available=True,
        )

    def require_feature(self, user_id: int, feature: str) -> None:
        _ = user_id
        if not self.features.get(feature, False):
            raise FeatureNotEntitled(feature)

    def consume(self, user_id: int, meter_name: str, amount: int = 1) -> None:
        _ = user_id
        limit = self.enrich_limit if meter_name == meter.ENRICH else 0
        used = self._used.get(meter_name, 0)
        if used + amount > limit:
            raise QuotaExceeded(meter_name)
        self._used[meter_name] = used + amount


@pytest.fixture()
def limited_provider(monkeypatch: pytest.MonkeyPatch) -> LimitedEntitlements:
    provider = LimitedEntitlements(enrich_limit=2)
    reset_entitlements_provider()
    monkeypatch.setattr(
        "app.entitlements.loader.get_entitlements_provider",
        lambda: provider,
    )
    # Routers import the symbol directly — patch those too.
    monkeypatch.setattr("app.routers.ioc.get_entitlements_provider", lambda: provider)
    monkeypatch.setattr("app.routers.path.get_entitlements_provider", lambda: provider)
    monkeypatch.setattr("app.routers.community.get_entitlements_provider", lambda: provider)
    monkeypatch.setattr("app.routers.orgs.get_entitlements_provider", lambda: provider)
    yield provider


@pytest.fixture()
def cloud_edition(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("app.routers.ioc.is_cloud_edition", lambda: True)
    monkeypatch.setattr("app.routers.path.is_cloud_edition", lambda: True)


def _register(client, email: str = "ent@example.com"):
    res = client.post(
        "/auth/register",
        json={
            "email": email,
            "password": "password123",
            "organization_name": "Ent Org",
        },
    )
    assert res.status_code == 201
    login = client.post(
        "/auth/login",
        data={"username": email, "password": "password123"},
    )
    assert login.status_code == 200
    token = login.json()["access_token"]
    me = client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
    org_id = me.json()["memberships"][0]["organization_id"]
    return token, org_id


def test_self_hosted_snapshot_unlimited(client):
    token, org_id = _register(client)
    res = client.get(
        f"/orgs/{org_id}/entitlements",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["edition"] == "self_hosted"
    assert body["plan"] == "unlimited"
    assert body["features"][feat.AI] is True
    assert body["meters"][meter.ENRICH]["limit"] is None
    assert body["upgrade_available"] is False


def test_limited_provider_snapshot(client, limited_provider):
    token, org_id = _register(client)
    res = client.get(
        f"/orgs/{org_id}/entitlements",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["plan"] == "free"
    assert body["features"][feat.AI] is False
    assert body["upgrade_available"] is True


def test_enrich_quota_exceeded(client, limited_provider, cloud_edition):
    token, org_id = _register(client)
    headers = {"Authorization": f"Bearer {token}"}
    # Two free enrichments
    for value in ("1.1.1.1", "8.8.8.8"):
        res = client.post(
            "/v1/ioc/enrich",
            json={"values": [value], "enable_ai": False, "organization_id": org_id},
            headers=headers,
        )
        assert res.status_code == 200, res.text
    # Third exceeds
    res = client.post(
        "/v1/ioc/enrich",
        json={"values": ["9.9.9.9"], "enable_ai": False, "organization_id": org_id},
        headers=headers,
    )
    assert res.status_code == 402
    assert res.json()["detail"]["code"] == "quota_exceeded"


def test_cloud_enrich_requires_org(client, limited_provider, cloud_edition):
    token, _org_id = _register(client)
    res = client.post(
        "/v1/ioc/enrich",
        json={"values": ["1.1.1.1"], "enable_ai": False},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert res.status_code == 400


def test_path_feature_blocked(client, limited_provider, cloud_edition):
    token, org_id = _register(client)
    res = client.post(
        "/v1/path/encyclopedia",
        json={
            "path": "C:\\Windows\\System32\\cmd.exe",
            "organization_id": org_id,
        },
        headers={"Authorization": f"Bearer {token}"},
    )
    assert res.status_code == 403
    assert res.json()["detail"]["feature"] == feat.PATH_ENCYCLOPEDIA


def test_community_publish_blocked(client, limited_provider):
    token, org_id = _register(client)
    res = client.post(
        "/v1/community/iocs",
        json={
            "organization_id": org_id,
            "value": "evil.example.com",
            "description": "tip",
        },
        headers={"Authorization": f"Bearer {token}"},
    )
    assert res.status_code == 403
    assert res.json()["detail"]["feature"] == feat.COMMUNITY_PUBLISH


def test_self_hosted_provider_unit():
    provider = SelfHostedEntitlements()
    provider.require_feature(1, feat.AI)
    provider.consume(1, meter.ENRICH, 100)
    snap = provider.get_snapshot(1)
    assert snap.plan == "unlimited"
    assert get_entitlements_provider().__class__.__name__ == "SelfHostedEntitlements"
