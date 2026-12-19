import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import settings
from app.db import Base, get_db
from app.main import app

HEADERS = {"x-api-key": settings.api_key}
DIGEST = "sha256:" + "a" * 64


@pytest.fixture()
def client():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    testing_session = sessionmaker(bind=engine, expire_on_commit=False)

    def override_db():
        db = testing_session()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()


@pytest.fixture()
def service(client):
    response = client.post(
        "/services",
        headers=HEADERS,
        json={
            "name": "checkout-api",
            "description": "demo service",
            "required_checks": ["unit-tests", "coverage"],
            "min_coverage": 80,
            "max_open_critical": 0,
            "max_open_high": 1,
        },
    )
    assert response.status_code == 201, response.text
    return response.json()


def make_build(client, service_id, run="run-1", version="1.0.0"):
    response = client.post(
        f"/services/{service_id}/builds",
        headers=HEADERS,
        json={
            "commit_sha": "b" * 40,
            "branch": "main",
            "version": version,
            "pipeline_run_id": run,
        },
    )
    assert response.status_code in (200, 201), response.text
    return response.json()


def make_green_build(client, service_id, run="run-1", version="1.0.0"):
    """A build that passes the gate: artifact + required checks + coverage."""
    build = make_build(client, service_id, run=run, version=version)
    bid = build["id"]
    r = client.post(
        f"/builds/{bid}/artifacts",
        headers=HEADERS,
        json={
            "name": "checkout-api",
            "kind": "image",
            "digest": DIGEST,
            "size_bytes": 12345,
        },
    )
    assert r.status_code == 201, r.text
    for check in (
        {"name": "unit-tests", "kind": "test", "status": "passed"},
        {
            "name": "coverage",
            "kind": "coverage",
            "status": "passed",
            "coverage_percent": 91.5,
        },
    ):
        r = client.post(f"/builds/{bid}/checks", headers=HEADERS, json=check)
        assert r.status_code == 201, r.text
    return build


def promote(client, service_id, build_id, environment):
    return client.post(
        f"/services/{service_id}/promotions",
        headers=HEADERS,
        json={
            "build_id": build_id,
            "environment": environment,
            "promoted_by": "ci",
        },
    )
