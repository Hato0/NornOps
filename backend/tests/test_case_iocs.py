"""Tests for linking IOCs to cases with enrichment snapshots."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.database import get_db
from app.main import app
from app.models import IOC


def _register(client: TestClient, email: str, org: str) -> None:
    resp = client.post(
        "/auth/register",
        json={"email": email, "password": "password123", "organization_name": org},
    )
    assert resp.status_code == 201


def _login(client: TestClient, email: str) -> str:
    resp = client.post(
        "/auth/login",
        data={"username": email, "password": "password123"},
    )
    assert resp.status_code == 200
    return resp.json()["access_token"]


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _bootstrap(client: TestClient, email: str = "analyst@example.com", org: str = "Acme") -> tuple[str, int, int]:
    """Register + login; return (token, organization_id, user_id)."""
    _register(client, email, org)
    token = _login(client, email)
    me = client.get("/auth/me", headers=_auth(token)).json()
    return token, me["memberships"][0]["organization_id"], me["id"]


def _create_ioc(org_id: int, user_id: int, ioc_type: str, value: str) -> int:
    override = app.dependency_overrides[get_db]
    gen = override()
    db = next(gen)
    try:
        ioc = IOC(
            organization_id=org_id,
            created_by=user_id,
            type=ioc_type,
            value=value,
        )
        db.add(ioc)
        db.commit()
        db.refresh(ioc)
        return ioc.id
    finally:
        try:
            next(gen)
        except StopIteration:
            pass


def _create_case(client: TestClient, token: str, org_id: int, title: str = "Test case") -> int:
    resp = client.post(
        f"/orgs/{org_id}/cases",
        headers=_auth(token),
        json={"title": title},
    )
    assert resp.status_code == 201
    return resp.json()["id"]


def test_add_single_ioc_to_case(client: TestClient) -> None:
    token, org_id, user_id = _bootstrap(client)
    case_id = _create_case(client, token, org_id)
    ioc_id = _create_ioc(org_id, user_id, "ip", "203.0.113.10")

    resp = client.post(
        f"/orgs/{org_id}/cases/{case_id}/iocs",
        headers=_auth(token),
        json={
            "iocs": [
                {
                    "ioc_id": ioc_id,
                    "snapshot_score": 82,
                    "snapshot_verdict": "malicious",
                    "snapshot_explanation": "Multiple vendors flagged this IP.",
                }
            ]
        },
    )

    assert resp.status_code == 201
    body = resp.json()
    assert body["skipped"] == []
    assert len(body["added"]) == 1
    link = body["added"][0]
    assert link["case_id"] == case_id
    assert link["ioc_id"] == ioc_id
    assert link["ioc_type"] == "ip"
    assert link["ioc_value"] == "203.0.113.10"
    assert link["snapshot_score"] == 82
    assert link["snapshot_verdict"] == "malicious"
    assert link["snapshot_explanation"] == "Multiple vendors flagged this IP."
    assert link["added_by"] == user_id
    assert link["added_at"]


def test_add_many_iocs_to_case(client: TestClient) -> None:
    token, org_id, user_id = _bootstrap(client)
    case_id = _create_case(client, token, org_id)
    ioc_a = _create_ioc(org_id, user_id, "domain", "evil.example")
    ioc_b = _create_ioc(org_id, user_id, "hash", "abc123")

    resp = client.post(
        f"/orgs/{org_id}/cases/{case_id}/iocs",
        headers=_auth(token),
        json={
            "iocs": [
                {
                    "ioc_id": ioc_a,
                    "snapshot_score": 55,
                    "snapshot_verdict": "suspicious",
                    "snapshot_explanation": "Newly registered domain.",
                },
                {
                    "ioc_id": ioc_b,
                    "snapshot_score": 90,
                    "snapshot_verdict": "malicious",
                    "snapshot_explanation": "Known malware hash.",
                },
            ]
        },
    )

    assert resp.status_code == 201
    body = resp.json()
    assert body["skipped"] == []
    assert {item["ioc_id"] for item in body["added"]} == {ioc_a, ioc_b}


def test_list_case_iocs(client: TestClient) -> None:
    token, org_id, user_id = _bootstrap(client)
    case_id = _create_case(client, token, org_id)
    ioc_id = _create_ioc(org_id, user_id, "ip", "198.51.100.7")

    client.post(
        f"/orgs/{org_id}/cases/{case_id}/iocs",
        headers=_auth(token),
        json={
            "iocs": [
                {
                    "ioc_id": ioc_id,
                    "snapshot_score": 10,
                    "snapshot_verdict": "clean",
                    "snapshot_explanation": "No hits.",
                }
            ]
        },
    )

    resp = client.get(f"/orgs/{org_id}/cases/{case_id}/iocs", headers=_auth(token))
    assert resp.status_code == 200
    items = resp.json()
    assert len(items) == 1
    assert items[0]["ioc_id"] == ioc_id
    assert items[0]["snapshot_verdict"] == "clean"


def test_remove_ioc_from_case(client: TestClient) -> None:
    token, org_id, user_id = _bootstrap(client)
    case_id = _create_case(client, token, org_id)
    ioc_id = _create_ioc(org_id, user_id, "ip", "192.0.2.1")

    client.post(
        f"/orgs/{org_id}/cases/{case_id}/iocs",
        headers=_auth(token),
        json={"iocs": [{"ioc_id": ioc_id, "snapshot_verdict": "clean"}]},
    )

    resp = client.delete(
        f"/orgs/{org_id}/cases/{case_id}/iocs/{ioc_id}",
        headers=_auth(token),
    )
    assert resp.status_code == 204

    listed = client.get(f"/orgs/{org_id}/cases/{case_id}/iocs", headers=_auth(token))
    assert listed.json() == []


def test_duplicate_ioc_link_returns_conflict(client: TestClient) -> None:
    token, org_id, user_id = _bootstrap(client)
    case_id = _create_case(client, token, org_id)
    ioc_id = _create_ioc(org_id, user_id, "ip", "203.0.113.99")

    payload = {
        "iocs": [
            {
                "ioc_id": ioc_id,
                "snapshot_score": 70,
                "snapshot_verdict": "suspicious",
                "snapshot_explanation": "First attach.",
            }
        ]
    }
    first = client.post(
        f"/orgs/{org_id}/cases/{case_id}/iocs",
        headers=_auth(token),
        json=payload,
    )
    assert first.status_code == 201

    second = client.post(
        f"/orgs/{org_id}/cases/{case_id}/iocs",
        headers=_auth(token),
        json=payload,
    )
    assert second.status_code == 409
    detail = second.json()["detail"]
    assert detail["skipped"][0]["ioc_id"] == ioc_id
    assert detail["skipped"][0]["reason"] == "already_linked"


def test_bulk_add_skips_duplicates_and_adds_new(client: TestClient) -> None:
    token, org_id, user_id = _bootstrap(client)
    case_id = _create_case(client, token, org_id)
    linked = _create_ioc(org_id, user_id, "ip", "203.0.113.1")
    fresh = _create_ioc(org_id, user_id, "ip", "203.0.113.2")

    client.post(
        f"/orgs/{org_id}/cases/{case_id}/iocs",
        headers=_auth(token),
        json={"iocs": [{"ioc_id": linked, "snapshot_verdict": "clean"}]},
    )

    resp = client.post(
        f"/orgs/{org_id}/cases/{case_id}/iocs",
        headers=_auth(token),
        json={
            "iocs": [
                {"ioc_id": linked, "snapshot_verdict": "clean"},
                {"ioc_id": fresh, "snapshot_verdict": "malicious", "snapshot_score": 95},
            ]
        },
    )

    assert resp.status_code == 201
    body = resp.json()
    assert len(body["added"]) == 1
    assert body["added"][0]["ioc_id"] == fresh
    assert len(body["skipped"]) == 1
    assert body["skipped"][0]["reason"] == "already_linked"


def test_cannot_link_ioc_from_other_org(client: TestClient) -> None:
    token_a, org_a, user_a = _bootstrap(client, email="a@example.com", org="Org A")
    token_b, org_b, user_b = _bootstrap(client, email="b@example.com", org="Org B")

    case_id = _create_case(client, token_a, org_a)
    foreign_ioc = _create_ioc(org_b, user_b, "ip", "10.0.0.1")

    resp = client.post(
        f"/orgs/{org_a}/cases/{case_id}/iocs",
        headers=_auth(token_a),
        json={"iocs": [{"ioc_id": foreign_ioc, "snapshot_verdict": "clean"}]},
    )
    assert resp.status_code == 409
    assert resp.json()["detail"]["skipped"][0]["reason"] == "wrong_organization"

    forbidden = client.get(f"/orgs/{org_a}/cases/{case_id}/iocs", headers=_auth(token_b))
    assert forbidden.status_code == 403


def test_remove_missing_link_returns_404(client: TestClient) -> None:
    token, org_id, user_id = _bootstrap(client)
    case_id = _create_case(client, token, org_id)
    ioc_id = _create_ioc(org_id, user_id, "ip", "192.0.2.50")

    resp = client.delete(
        f"/orgs/{org_id}/cases/{case_id}/iocs/{ioc_id}",
        headers=_auth(token),
    )
    assert resp.status_code == 404


def test_create_ioc_for_org_is_idempotent(client: TestClient) -> None:
    token, org_id, user_id = _bootstrap(client)
    payload = {"type": "domain", "value": "selected.example"}

    first = client.post(f"/orgs/{org_id}/iocs", headers=_auth(token), json=payload)
    second = client.post(f"/orgs/{org_id}/iocs", headers=_auth(token), json=payload)

    assert first.status_code == 201
    assert second.status_code == 201
    assert first.json()["id"] == second.json()["id"]
    assert second.json()["organization_id"] == org_id
    assert second.json()["created_by"] == user_id
