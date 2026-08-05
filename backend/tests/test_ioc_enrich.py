from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_enrich_returns_normalized_iocs_with_verdicts() -> None:
    response = client.post(
        "/v1/ioc/enrich",
        json={"values": ["8.8.8.8", "Example.com", "user@example.com", "garbage!!"]},
    )
    assert response.status_code == 200
    results = response.json()["results"]

    assert [(r["type"], r["value"], r["valid"]) for r in results] == [
        ("ip", "8.8.8.8", True),
        ("domain", "example.com", True),
        ("email", "user@example.com", True),
        ("unknown", "garbage!!", False),
    ]
    # No API keys configured in tests, so valid IOCs get a clean verdict.
    for item in results[:3]:
        assert item["verdict"]["label"] == "clean"
        assert item["verdict"]["score"] == 0
        assert item["verdict"]["sources"] == []
    # Invalid IOCs are returned without a verdict.
    assert results[3]["verdict"] is None


def test_enrich_deduplicates_repeated_values() -> None:
    response = client.post(
        "/v1/ioc/enrich",
        json={"values": ["8.8.8.8", "8.8.8.8", "  8.8.8.8 ", "Example.com", "example.com."]},
    )
    assert response.status_code == 200
    results = response.json()["results"]
    assert [(r["type"], r["value"]) for r in results] == [
        ("ip", "8.8.8.8"),
        ("domain", "example.com"),
    ]


def test_enrich_missing_values_field_returns_422() -> None:
    response = client.post("/v1/ioc/enrich", json={})
    assert response.status_code == 422


def test_enrich_empty_list_returns_422() -> None:
    response = client.post("/v1/ioc/enrich", json={"values": []})
    assert response.status_code == 422


def test_enrich_non_string_element_returns_422() -> None:
    response = client.post("/v1/ioc/enrich", json={"values": ["8.8.8.8", 123]})
    assert response.status_code == 422


def test_enrich_values_not_a_list_returns_422() -> None:
    response = client.post("/v1/ioc/enrich", json={"values": "8.8.8.8"})
    assert response.status_code == 422


def test_enrich_enable_ai_false_skips_nvidia(monkeypatch) -> None:
    from app.enrichment import verdict as verdict_module

    called = {"value": False}

    def _should_not_run(*args, **kwargs):
        called["value"] = True
        raise AssertionError("AI should not run when enable_ai=false")

    monkeypatch.setattr(verdict_module, "summarize_ioc_context", _should_not_run)
    response = client.post(
        "/v1/ioc/enrich",
        json={"values": ["8.8.8.8"], "enable_ai": False},
    )
    assert response.status_code == 200
    assert called["value"] is False
    assert response.json()["results"][0]["verdict"]["ai_context"] is None
