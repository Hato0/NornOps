"""CRUD and org-scoping tests for case management."""

from __future__ import annotations

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.database import get_db
from app.main import app
from app.models import CaseIOC, IOC, Note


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


def _create_ioc(org_id: int, user_id: int) -> int:
    generator = app.dependency_overrides[get_db]()
    db = next(generator)
    try:
        ioc = IOC(
            organization_id=org_id,
            created_by=user_id,
            type="ip",
            value="198.51.100.44",
        )
        db.add(ioc)
        db.commit()
        db.refresh(ioc)
        return ioc.id
    finally:
        try:
            next(generator)
        except StopIteration:
            pass


def _bootstrap(client: TestClient, email: str = "analyst@example.com", org: str = "Acme") -> tuple[str, int]:
    """Register + login a user and return (token, organization_id)."""
    _register(client, email, org)
    token = _login(client, email)
    me = client.get("/auth/me", headers=_auth(token)).json()
    return token, me["memberships"][0]["organization_id"]


def test_create_case(client: TestClient) -> None:
    token, org_id = _bootstrap(client)

    resp = client.post(
        f"/orgs/{org_id}/cases",
        headers=_auth(token),
        json={
            "title": "Suspicious login",
            "description": "Multiple failed logins",
            "tags": ["phishing", " phishing ", "", "brute-force"],
        },
    )

    assert resp.status_code == 201
    body = resp.json()
    assert body["title"] == "Suspicious login"
    assert body["status"] == "open"
    assert body["organization_id"] == org_id
    assert body["created_by"] is not None
    # Tags are trimmed and de-duplicated.
    assert body["tags"] == ["phishing", "brute-force"]
    assert body["created_at"] and body["updated_at"]


def test_list_cases_scoped_to_org(client: TestClient) -> None:
    token, org_id = _bootstrap(client)
    for title in ("Case A", "Case B"):
        client.post(f"/orgs/{org_id}/cases", headers=_auth(token), json={"title": title})

    resp = client.get(f"/orgs/{org_id}/cases", headers=_auth(token))
    assert resp.status_code == 200
    titles = [c["title"] for c in resp.json()]
    assert titles == ["Case B", "Case A"]  # newest first


def test_retrieve_case(client: TestClient) -> None:
    token, org_id = _bootstrap(client)
    created = client.post(
        f"/orgs/{org_id}/cases", headers=_auth(token), json={"title": "Retrieve me"}
    ).json()

    resp = client.get(f"/orgs/{org_id}/cases/{created['id']}", headers=_auth(token))
    assert resp.status_code == 200
    assert resp.json()["title"] == "Retrieve me"


def test_update_case(client: TestClient) -> None:
    token, org_id = _bootstrap(client)
    created = client.post(
        f"/orgs/{org_id}/cases", headers=_auth(token), json={"title": "Old title"}
    ).json()

    resp = client.patch(
        f"/orgs/{org_id}/cases/{created['id']}",
        headers=_auth(token),
        json={"title": "New title", "status": "closed", "tags": ["resolved"]},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["title"] == "New title"
    assert body["status"] == "closed"
    assert body["tags"] == ["resolved"]
    # Untouched field is preserved.
    assert body["description"] is None


def test_partial_update_only_changes_provided_fields(client: TestClient) -> None:
    token, org_id = _bootstrap(client)
    created = client.post(
        f"/orgs/{org_id}/cases",
        headers=_auth(token),
        json={"title": "Keep", "description": "Original", "tags": ["a"]},
    ).json()

    resp = client.patch(
        f"/orgs/{org_id}/cases/{created['id']}", headers=_auth(token), json={"status": "closed"}
    )
    body = resp.json()
    assert body["status"] == "closed"
    assert body["description"] == "Original"
    assert body["tags"] == ["a"]


def test_delete_case(client: TestClient) -> None:
    token, org_id = _bootstrap(client)
    created = client.post(
        f"/orgs/{org_id}/cases", headers=_auth(token), json={"title": "Delete me"}
    ).json()

    resp = client.delete(f"/orgs/{org_id}/cases/{created['id']}", headers=_auth(token))
    assert resp.status_code == 204

    missing = client.get(f"/orgs/{org_id}/cases/{created['id']}", headers=_auth(token))
    assert missing.status_code == 404


def test_delete_case_removes_links_and_notes_but_preserves_ioc(client: TestClient) -> None:
    token, org_id = _bootstrap(client)
    me = client.get("/auth/me", headers=_auth(token)).json()
    user_id = me["id"]
    case = client.post(
        f"/orgs/{org_id}/cases", headers=_auth(token), json={"title": "Delete with data"}
    ).json()
    ioc_id = _create_ioc(org_id, user_id)
    link = client.post(
        f"/orgs/{org_id}/cases/{case['id']}/iocs",
        headers=_auth(token),
        json={"iocs": [{"ioc_id": ioc_id, "snapshot_verdict": "suspicious"}]},
    ).json()["added"][0]
    note = client.post(
        f"/orgs/{org_id}/cases/{case['id']}/notes",
        headers=_auth(token),
        json={"content": "Linked note", "case_ioc_id": link["id"]},
    )
    assert note.status_code == 201

    deleted = client.delete(
        f"/orgs/{org_id}/cases/{case['id']}", headers=_auth(token)
    )
    assert deleted.status_code == 204

    generator = app.dependency_overrides[get_db]()
    db = next(generator)
    try:
        assert db.get(IOC, ioc_id) is not None
        assert db.scalar(select(CaseIOC).where(CaseIOC.id == link["id"])) is None
        assert db.scalar(select(Note).where(Note.id == note.json()["id"])) is None
    finally:
        try:
            next(generator)
        except StopIteration:
            pass


def test_invalid_status_rejected(client: TestClient) -> None:
    token, org_id = _bootstrap(client)
    resp = client.post(
        f"/orgs/{org_id}/cases",
        headers=_auth(token),
        json={"title": "Bad status", "status": "archived"},
    )
    assert resp.status_code == 422


def test_requires_authentication(client: TestClient) -> None:
    _, org_id = _bootstrap(client)
    resp = client.get(f"/orgs/{org_id}/cases")
    assert resp.status_code == 401


def test_cannot_access_other_orgs_cases(client: TestClient) -> None:
    token_a, org_a = _bootstrap(client, email="a@example.com", org="Org A")
    token_b, org_b = _bootstrap(client, email="b@example.com", org="Org B")

    case_a = client.post(
        f"/orgs/{org_a}/cases", headers=_auth(token_a), json={"title": "A only"}
    ).json()

    # User B is not a member of Org A -> forbidden.
    forbidden = client.get(f"/orgs/{org_a}/cases", headers=_auth(token_b))
    assert forbidden.status_code == 403

    # Fetching Org A's case id under Org B's scope -> not found.
    not_found = client.get(f"/orgs/{org_b}/cases/{case_a['id']}", headers=_auth(token_b))
    assert not_found.status_code == 404


def test_cannot_delete_other_orgs_case(client: TestClient) -> None:
    token_a, org_a = _bootstrap(client, email="delete-a@example.com", org="Delete A")
    token_b, org_b = _bootstrap(client, email="delete-b@example.com", org="Delete B")
    case_a = client.post(
        f"/orgs/{org_a}/cases", headers=_auth(token_a), json={"title": "Protected"}
    ).json()

    forbidden = client.delete(
        f"/orgs/{org_a}/cases/{case_a['id']}", headers=_auth(token_b)
    )
    assert forbidden.status_code == 403

    still_exists = client.get(
        f"/orgs/{org_a}/cases/{case_a['id']}", headers=_auth(token_a)
    )
    assert still_exists.status_code == 200
    assert org_a != org_b
