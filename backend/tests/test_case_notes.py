"""Tests for case notes."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.database import get_db
from app.main import app
from app.models import CaseIOC, IOC


def _register(client: TestClient, email: str, org: str) -> None:
    response = client.post(
        "/auth/register",
        json={"email": email, "password": "password123", "organization_name": org},
    )
    assert response.status_code == 201


def _login(client: TestClient, email: str) -> str:
    response = client.post("/auth/login", data={"username": email, "password": "password123"})
    assert response.status_code == 200
    return response.json()["access_token"]


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _bootstrap(client: TestClient, email: str = "analyst@example.com") -> tuple[str, int, int]:
    _register(client, email, "Acme")
    token = _login(client, email)
    me = client.get("/auth/me", headers=_auth(token)).json()
    return token, me["memberships"][0]["organization_id"], me["id"]


def _create_case(client: TestClient, token: str, org_id: int) -> int:
    response = client.post(
        f"/orgs/{org_id}/cases", headers=_auth(token), json={"title": "Test case"}
    )
    assert response.status_code == 201
    return response.json()["id"]


def _create_case_ioc(org_id: int, user_id: int, case_id: int) -> int:
    db = next(app.dependency_overrides[get_db]())
    try:
        ioc = IOC(organization_id=org_id, created_by=user_id, type="ip", value="203.0.113.10")
        db.add(ioc)
        db.flush()
        link = CaseIOC(case_id=case_id, ioc_id=ioc.id, added_by=user_id)
        db.add(link)
        db.commit()
        db.refresh(link)
        return link.id
    finally:
        db.close()


def test_create_and_list_case_notes(client: TestClient) -> None:
    token, org_id, user_id = _bootstrap(client)
    case_id = _create_case(client, token, org_id)
    case_ioc_id = _create_case_ioc(org_id, user_id, case_id)

    created = client.post(
        f"/orgs/{org_id}/cases/{case_id}/notes",
        headers=_auth(token),
        json={"content": "Investigate this indicator.", "case_ioc_id": case_ioc_id},
    )
    assert created.status_code == 201
    note = created.json()
    assert note["case_id"] == case_id
    assert note["case_ioc_id"] == case_ioc_id
    assert note["author_id"] == user_id
    assert note["content"] == "Investigate this indicator."
    assert note["created_at"]

    listed = client.get(f"/orgs/{org_id}/cases/{case_id}/notes", headers=_auth(token))
    assert listed.status_code == 200
    assert listed.json() == [note]


def test_delete_case_note(client: TestClient) -> None:
    token, org_id, _ = _bootstrap(client)
    case_id = _create_case(client, token, org_id)
    created = client.post(
        f"/orgs/{org_id}/cases/{case_id}/notes",
        headers=_auth(token),
        json={"content": "No action required."},
    )
    note_id = created.json()["id"]

    deleted = client.delete(
        f"/orgs/{org_id}/cases/{case_id}/notes/{note_id}", headers=_auth(token)
    )
    assert deleted.status_code == 204
    listed = client.get(f"/orgs/{org_id}/cases/{case_id}/notes", headers=_auth(token))
    assert listed.json() == []


def test_case_note_rejects_ioc_from_another_case(client: TestClient) -> None:
    token, org_id, user_id = _bootstrap(client)
    first_case_id = _create_case(client, token, org_id)
    second_case_id = _create_case(client, token, org_id)
    case_ioc_id = _create_case_ioc(org_id, user_id, first_case_id)

    response = client.post(
        f"/orgs/{org_id}/cases/{second_case_id}/notes",
        headers=_auth(token),
        json={"content": "Wrong case.", "case_ioc_id": case_ioc_id},
    )
    assert response.status_code == 404


def test_case_notes_require_organization_membership(client: TestClient) -> None:
    owner_token, owner_org_id, _ = _bootstrap(client, "owner@example.com")
    case_id = _create_case(client, owner_token, owner_org_id)
    other_token, other_org_id, _ = _bootstrap(client, "other@example.com")

    response = client.get(
        f"/orgs/{owner_org_id}/cases/{case_id}/notes", headers=_auth(other_token)
    )
    assert response.status_code == 403

    response = client.post(
        f"/orgs/{owner_org_id}/cases/{case_id}/notes",
        headers=_auth(other_token),
        json={"content": "Should be forbidden."},
    )
    assert response.status_code == 403

    response = client.delete(
        f"/orgs/{owner_org_id}/cases/{case_id}/notes/1", headers=_auth(other_token)
    )
    assert response.status_code == 403
    assert other_org_id != owner_org_id