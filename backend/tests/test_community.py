"""Tests for community indicator sharing."""

from __future__ import annotations

from fastapi.testclient import TestClient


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


def _bootstrap(client: TestClient, email: str, org: str) -> tuple[str, int]:
    _register(client, email, org)
    token = _login(client, email)
    me = client.get("/auth/me", headers=_auth(token)).json()
    return token, me["memberships"][0]["organization_id"]


def test_publish_list_import_and_unpublish(client: TestClient) -> None:
    token_a, org_a = _bootstrap(client, "alice@example.com", "Org A")
    token_b, org_b = _bootstrap(client, "bob@example.com", "Org B")

    publish = client.post(
        "/v1/community/iocs",
        headers=_auth(token_a),
        json={
            "organization_id": org_a,
            "value": "Example.com",
            "description": "Seen in phishing mail",
            "tags": ["phishing", " email "],
            "snapshot_score": 72,
            "snapshot_verdict": "suspicious",
        },
    )
    assert publish.status_code == 201
    body = publish.json()
    assert body["type"] == "domain"
    assert body["value"] == "example.com"
    assert body["tags"] == ["phishing", "email"]
    assert body["snapshot_score"] == 72
    assert body["publisher_org_name"] == "Org A"
    assert body["can_unpublish"] is True
    community_id = body["id"]

    # Republish updates the same unique row.
    again = client.post(
        "/v1/community/iocs",
        headers=_auth(token_a),
        json={
            "organization_id": org_a,
            "value": "example.com",
            "description": "Updated note",
            "tags": ["phishing"],
            "snapshot_score": 80,
            "snapshot_verdict": "malicious",
        },
    )
    assert again.status_code == 201
    assert again.json()["id"] == community_id
    assert again.json()["description"] == "Updated note"
    assert again.json()["snapshot_score"] == 80

    listed = client.get(
        "/v1/community/iocs",
        headers=_auth(token_b),
        params={"q": "example", "type": "domain"},
    )
    assert listed.status_code == 200
    payload = listed.json()
    assert payload["total"] == 1
    assert payload["items"][0]["value"] == "example.com"
    assert payload["items"][0]["can_unpublish"] is False

    imported = client.post(
        f"/v1/community/iocs/{community_id}/import",
        headers=_auth(token_b),
        json={"organization_id": org_b},
    )
    assert imported.status_code == 200
    assert imported.json()["created"] is True
    assert imported.json()["organization_id"] == org_b
    assert imported.json()["value"] == "example.com"

    imported_again = client.post(
        f"/v1/community/iocs/{community_id}/import",
        headers=_auth(token_b),
        json={"organization_id": org_b},
    )
    assert imported_again.status_code == 200
    assert imported_again.json()["created"] is False
    assert imported_again.json()["ioc_id"] == imported.json()["ioc_id"]

    forbidden = client.delete(
        f"/v1/community/iocs/{community_id}",
        headers=_auth(token_b),
    )
    assert forbidden.status_code == 403

    deleted = client.delete(
        f"/v1/community/iocs/{community_id}",
        headers=_auth(token_a),
    )
    assert deleted.status_code == 204

    empty = client.get("/v1/community/iocs", headers=_auth(token_a))
    assert empty.status_code == 200
    assert empty.json()["total"] == 0


def test_publish_rejects_invalid_indicator(client: TestClient) -> None:
    token, org_id = _bootstrap(client, "carol@example.com", "Org C")
    resp = client.post(
        "/v1/community/iocs",
        headers=_auth(token),
        json={"organization_id": org_id, "value": "not an ioc!!!"},
    )
    assert resp.status_code == 400


def test_publish_requires_org_membership(client: TestClient) -> None:
    token, _org = _bootstrap(client, "dave@example.com", "Org D")
    resp = client.post(
        "/v1/community/iocs",
        headers=_auth(token),
        json={"organization_id": 99999, "value": "8.8.8.8"},
    )
    assert resp.status_code == 403
