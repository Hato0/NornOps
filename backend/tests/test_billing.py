"""Billing API coverage for marketing plans and self-host checkout guard."""

from __future__ import annotations


def _register(client, email: str = "bill@example.com"):
    res = client.post(
        "/auth/register",
        json={
            "email": email,
            "password": "password123",
            "organization_name": "Bill Org",
        },
    )
    assert res.status_code == 201
    login = client.post(
        "/auth/login",
        data={"username": email, "password": "password123"},
    )
    token = login.json()["access_token"]
    me = client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
    org_id = me.json()["memberships"][0]["organization_id"]
    return token, org_id


def test_list_billing_plans_self_hosted(client):
    token, _org_id = _register(client)
    res = client.get(
        "/v1/billing/plans",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["edition"] == "self_hosted"
    assert body["checkout_enabled"] is False
    assert body["current_plan"] == "unlimited"
    ids = {p["id"] for p in body["plans"]}
    assert ids == {"free", "starter", "pro"}
    starter = next(p for p in body["plans"] if p["id"] == "starter")
    assert starter["feature_flags"]["ai"] is True
    assert starter["highlighted"] is True


def test_checkout_blocked_on_self_hosted(client):
    token, _org_id = _register(client, email="checkout@example.com")
    res = client.post(
        "/v1/billing/checkout",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "plan": "starter",
            "success_url": "http://localhost:3000/pricing?ok=1",
            "cancel_url": "http://localhost:3000/pricing",
        },
    )
    assert res.status_code == 400
