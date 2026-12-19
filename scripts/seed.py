"""Seed a demo service with one green build promoted to prod.

Idempotent: safe to run repeatedly against the same database.
Usage: python -m scripts.seed
"""

from sqlalchemy import select

from app.db import Base, SessionLocal, engine
from app.models import Artifact, Build, CheckResult, Component, Promotion, Service
from app.service import fingerprint

DIGEST = "sha256:" + "a" * 64


def main() -> None:
    Base.metadata.create_all(engine)
    db = SessionLocal()
    try:
        service = db.scalar(select(Service).where(Service.name == "checkout-api"))
        if service is None:
            service = Service(
                name="checkout-api",
                description="demo service",
                required_checks=["unit-tests", "coverage"],
                min_coverage=80,
                max_open_critical=0,
                max_open_high=1,
            )
            db.add(service)
            db.commit()
            db.refresh(service)

        payload = {
            "commit_sha": "b" * 40,
            "branch": "main",
            "version": "1.0.0",
            "pipeline_run_id": "seed-run-1",
        }
        build = db.scalar(
            select(Build).where(
                Build.service_id == service.id,
                Build.pipeline_run_id == "seed-run-1",
            )
        )
        if build is None:
            build = Build(
                service_id=service.id,
                fingerprint=fingerprint(payload),
                **payload,
            )
            db.add(build)
            db.commit()
            db.refresh(build)
            db.add_all(
                [
                    Artifact(
                        build_id=build.id,
                        name="checkout-api",
                        kind="image",
                        digest=DIGEST,
                        size_bytes=12345,
                    ),
                    CheckResult(
                        build_id=build.id,
                        name="unit-tests",
                        kind="test",
                        status="passed",
                    ),
                    CheckResult(
                        build_id=build.id,
                        name="coverage",
                        kind="coverage",
                        status="passed",
                        coverage_percent=91.5,
                    ),
                    Component(
                        build_id=build.id,
                        name="fastapi",
                        version="0.115.12",
                        ecosystem="pypi",
                        license="MIT",
                    ),
                ]
            )
            db.commit()

        for env in ("dev", "staging", "prod"):
            exists = db.scalar(
                select(Promotion).where(
                    Promotion.service_id == service.id,
                    Promotion.environment == env,
                )
            )
            if exists is None:
                db.add(
                    Promotion(
                        service_id=service.id,
                        build_id=build.id,
                        environment=env,
                        action="promote",
                        promoted_by="seed",
                    )
                )
        db.commit()
        print(f"seeded service={service.name} build={build.id} version=1.0.0")
    finally:
        db.close()


if __name__ == "__main__":
    main()
