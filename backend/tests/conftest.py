"""Shared fixtures: an isolated SQLite-backed API client per test."""

from __future__ import annotations

from collections.abc import Generator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import settings
from app.database import Base, get_db
from app.main import app


@pytest.fixture(autouse=True)
def _disable_nvidia_ai_in_tests(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep unit/integration tests offline even if NVIDIA_API_KEY is in .env."""
    monkeypatch.setattr(settings, "nvidia_ai_context_enabled", False)
    monkeypatch.setattr(settings, "nvidia_api_key", None)


@pytest.fixture(autouse=True)
def _disable_site_meta_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep unit/API tests offline — site meta is covered in test_site_meta.py."""
    monkeypatch.setattr(settings, "site_meta_enabled", False)
    monkeypatch.setattr(settings, "site_identity_enabled", False)


@pytest.fixture()
def client() -> Generator[TestClient, None, None]:
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    TestingSessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    Base.metadata.create_all(bind=engine)

    def override_get_db() -> Generator:
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()
    Base.metadata.drop_all(bind=engine)
