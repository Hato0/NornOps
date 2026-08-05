"""Tests for case exports."""

from __future__ import annotations

import csv
import io
import json

from fastapi.testclient import TestClient

from app.database import get_db
from app.main import app
from app.models import IOC


def _register(client: TestClient, email: str) -> None:
    response = client.post(
        "/auth/register",
        json={"email": email, "password": "password123", "organization_name": "Acme"},
    )
    assert response.status_code == 201


def _bootstrap(client: TestClient, email: str = "exporter@example.com") -> tuple[str, int, int]:
    _register(client, email)
    login = client.post("/auth/login", data={"username": email, "password": "password123"})
    assert login.status_code == 200
    token = login.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    user = client.get("/auth/me", headers=headers).json()
    return token, user["memberships"][0]["organization_id"], user["id"]


def _create_ioc(org_id: int, user_id: int) -> int:
    generator = app.dependency_overrides[get_db]()
    db = next(generator)
    try:
        ioc = IOC(
            organization_id=org_id,
            created_by=user_id,
            type="domain",
            value="malicious.example",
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


def _seed_case(client: TestClient) -> tuple[dict[str, str], int, int]:
    token, org_id, user_id = _bootstrap(client)
    headers = {"Authorization": f"Bearer {token}"}
    case = client.post(
        f"/orgs/{org_id}/cases",
        headers=headers,
        json={
            "title": "Export test case",
            "description": "Analyst <review> required.",
            "tags": ["incident", "priority"],
        },
    )
    assert case.status_code == 201
    case_id = case.json()["id"]
    ioc_id = _create_ioc(org_id, user_id)
    link = client.post(
        f"/orgs/{org_id}/cases/{case_id}/iocs",
        headers=headers,
        json={
            "iocs": [
                {
                    "ioc_id": ioc_id,
                    "snapshot_score": 91,
                    "snapshot_verdict": "malicious",
                    "snapshot_explanation": "Known bad <source>.",
                }
            ]
        },
    )
    assert link.status_code == 201
    case_ioc_id = link.json()["added"][0]["id"]
    note = client.post(
        f"/orgs/{org_id}/cases/{case_id}/notes",
        headers=headers,
        json={"content": "Check <source>.", "case_ioc_id": case_ioc_id},
    )
    assert note.status_code == 201
    return headers, org_id, case_id


def test_json_case_export_is_structured_and_stable(client: TestClient) -> None:
    headers, org_id, case_id = _seed_case(client)
    path = f"/orgs/{org_id}/cases/{case_id}/export?format=json"

    first = client.get(path, headers=headers)
    second = client.get(path, headers=headers)

    assert first.status_code == 200
    assert first.headers["content-type"].startswith("application/json")
    assert first.headers["content-disposition"] == f'attachment; filename="case-{case_id}.json"'
    assert first.content == second.content
    body = json.loads(first.content)
    assert body["case"]["title"] == "Export test case"
    assert body["case"]["tags"] == ["incident", "priority"]
    assert body["iocs"][0]["snapshot_score"] == 91
    assert body["iocs"][0]["snapshot_verdict"] == "malicious"
    assert body["notes"][0]["case_ioc_id"] == body["iocs"][0]["id"]


def test_csv_case_export_is_flat_and_reviewable(client: TestClient) -> None:
    headers, org_id, case_id = _seed_case(client)
    response = client.get(
        f"/orgs/{org_id}/cases/{case_id}/export?format=csv", headers=headers
    )

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/csv")
    assert response.headers["content-disposition"] == f'attachment; filename="case-{case_id}.csv"'
    rows = list(csv.DictReader(io.StringIO(response.text)))
    assert {row["row_type"] for row in rows} == {"ioc", "note"}
    ioc_row = next(row for row in rows if row["row_type"] == "ioc")
    assert ioc_row["case_title"] == "Export test case"
    assert ioc_row["ioc_value"] == "malicious.example"
    assert ioc_row["snapshot_explanation"] == "Known bad <source>."
    note_row = next(row for row in rows if row["row_type"] == "note")
    assert note_row["note_content"] == "Check <source>."


def test_html_case_export_is_readable_and_escaped(client: TestClient) -> None:
    headers, org_id, case_id = _seed_case(client)
    response = client.get(
        f"/orgs/{org_id}/cases/{case_id}/export?format=html", headers=headers
    )

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert response.headers["content-disposition"] == f'attachment; filename="case-{case_id}.html"'
    assert "Export test case" in response.text
    assert "Linked IOCs" in response.text
    assert "Notes" in response.text
    assert "Known bad &lt;source&gt;." in response.text
    assert "Check &lt;source&gt;." in response.text
    assert "Known bad <source>." not in response.text


def test_case_export_requires_organization_membership(client: TestClient) -> None:
    _, org_id, case_id = _seed_case(client)
    other_token, other_org_id, _ = _bootstrap(client, "other-exporter@example.com")

    response = client.get(
        f"/orgs/{org_id}/cases/{case_id}/export?format=json",
        headers={"Authorization": f"Bearer {other_token}"},
    )
    assert response.status_code == 403
    assert other_org_id != org_id