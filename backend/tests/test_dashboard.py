"""Organization dashboard aggregate endpoint."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.database import get_db
from app.main import app
from app.models import IOC


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _bootstrap(client: TestClient) -> tuple[str, int, int]:
    client.post(
        "/auth/register",
        json={
            "email": "dash@example.com",
            "password": "password123",
            "organization_name": "NornOps Demo",
        },
    )
    token = client.post(
        "/auth/login",
        data={"username": "dash@example.com", "password": "password123"},
    ).json()["access_token"]
    me = client.get("/auth/me", headers=_auth(token)).json()
    return token, me["id"], me["memberships"][0]["organization_id"]


def test_dashboard_aggregates_cases_iocs_and_verdicts(client: TestClient) -> None:
    token, user_id, org_id = _bootstrap(client)
    headers = _auth(token)

    case = client.post(
        f"/orgs/{org_id}/cases",
        headers=headers,
        json={"title": "Beaconing host", "tags": ["c2"]},
    ).json()

    generator = app.dependency_overrides[get_db]()
    db = next(generator)
    try:
        ioc = IOC(
            organization_id=org_id,
            created_by=user_id,
            type="ip",
            value="203.0.113.10",
        )
        db.add(ioc)
        db.commit()
        db.refresh(ioc)
        ioc_id = ioc.id
    finally:
        try:
            next(generator)
        except StopIteration:
            pass

    client.post(
        f"/orgs/{org_id}/cases/{case['id']}/iocs",
        headers=headers,
        json={
            "iocs": [
                {
                    "ioc_id": ioc_id,
                    "snapshot_score": 72,
                    "snapshot_verdict": "malicious",
                    "snapshot_explanation": "Multiple engine hits",
                }
            ]
        },
    )
    client.post(
        f"/orgs/{org_id}/cases/{case['id']}/notes",
        headers=headers,
        json={"content": "Escalated to IR for containment."},
    )

    resp = client.get(f"/orgs/{org_id}/dashboard", headers=headers)
    assert resp.status_code == 200
    body = resp.json()
    assert body["organization_name"] == "NornOps Demo"
    assert body["member_count"] == 1
    assert body["cases"]["total"] == 1
    assert body["cases"]["open"] == 1
    assert body["cases"]["recent"][0]["title"] == "Beaconing host"
    assert body["cases"]["recent"][0]["ioc_count"] == 1
    assert body["iocs"]["total"] == 1
    assert body["iocs"]["linked_to_cases"] == 1
    assert body["iocs"]["by_type"][0]["label"] == "ip"
    assert body["verdicts"]["malicious"] == 1
    assert body["notes_count"] == 1
    assert body["recent_case_iocs"][0]["ioc_value"] == "203.0.113.10"
    assert body["recent_notes"][0]["content_preview"].startswith("Escalated")
    assert "entry_count" in body["knowledge_base"]


def test_dashboard_requires_membership(client: TestClient) -> None:
    token, _, org_id = _bootstrap(client)
    outsider = client.post(
        "/auth/register",
        json={
            "email": "outsider@example.com",
            "password": "password123",
            "organization_name": "Other Org",
        },
    )
    assert outsider.status_code == 201
    other_token = client.post(
        "/auth/login",
        data={"username": "outsider@example.com", "password": "password123"},
    ).json()["access_token"]

    resp = client.get(f"/orgs/{org_id}/dashboard", headers=_auth(other_token))
    assert resp.status_code == 403
