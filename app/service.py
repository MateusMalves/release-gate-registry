"""Gate evaluation and promotion rules.

The gate is a pure function over already-loaded rows so it can be unit
tested without HTTP or a database. Promotion rules encode the pipeline:
dev is free (fast feedback), staging requires the gate and a dev
deployment of the same build, prod requires the gate and the build to
be the current staging deployment. Rollback deliberately bypasses the
gate: during an incident you must be able to go back to a build that
was already running in that environment, even if policy tightened
since.
"""

import hashlib
import json

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import Build, Promotion, Service

ENV_ORDER = ["dev", "staging", "prod"]


def fingerprint(payload: dict) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


def evaluate_gate(service: Service, build: Build) -> dict:
    reasons: list[str] = []
    checks = {c.name: c for c in build.checks}

    for name in service.required_checks or []:
        if name not in checks:
            reasons.append(f"missing required check: {name}")
        elif checks[name].status != "passed":
            reasons.append(f"required check failed: {name}")

    for check in build.checks:
        if check.status == "failed" and check.name not in (
            service.required_checks or []
        ):
            reasons.append(f"check failed: {check.name}")

    coverage_values = [
        c.coverage_percent for c in build.checks if c.coverage_percent is not None
    ]
    coverage = max(coverage_values) if coverage_values else None
    if service.min_coverage > 0:
        if coverage is None:
            reasons.append(f"coverage not reported (minimum {service.min_coverage:g}%)")
        elif coverage < service.min_coverage:
            reasons.append(
                f"coverage {coverage:g}% below minimum {service.min_coverage:g}%"
            )

    open_vulns = [v for v in build.vulnerabilities if v.status == "open"]
    open_critical = sum(1 for v in open_vulns if v.severity == "critical")
    open_high = sum(1 for v in open_vulns if v.severity == "high")
    if open_critical > service.max_open_critical:
        reasons.append(
            f"{open_critical} open critical vulnerabilities "
            f"(max {service.max_open_critical})"
        )
    if open_high > service.max_open_high:
        reasons.append(
            f"{open_high} open high vulnerabilities (max {service.max_open_high})"
        )

    if not build.artifacts:
        reasons.append("build has no artifacts")

    return {
        "build_id": build.id,
        "passed": not reasons,
        "reasons": reasons,
        "checks_passed": sum(1 for c in build.checks if c.status == "passed"),
        "checks_failed": sum(1 for c in build.checks if c.status == "failed"),
        "coverage_percent": coverage,
        "open_critical": open_critical,
        "open_high": open_high,
        "artifacts": len(build.artifacts),
    }


def current_promotion(
    db: Session, service_id: int, environment: str
) -> Promotion | None:
    return db.scalar(
        select(Promotion)
        .where(
            Promotion.service_id == service_id,
            Promotion.environment == environment,
        )
        .order_by(Promotion.id.desc())
        .limit(1)
    )


def ever_promoted(
    db: Session, service_id: int, build_id: int, environment: str
) -> bool:
    return (
        db.scalar(
            select(func.count(Promotion.id)).where(
                Promotion.service_id == service_id,
                Promotion.build_id == build_id,
                Promotion.environment == environment,
            )
        )
        or 0
    ) > 0


def promotion_blockers(
    db: Session, service: Service, build: Build, environment: str
) -> list[str]:
    """Reasons this build may not be promoted to `environment` right now."""
    blockers: list[str] = []
    current = current_promotion(db, service.id, environment)
    if current is not None and current.build_id == build.id:
        blockers.append(f"build is already the current {environment} deployment")
        return blockers

    if environment == "dev":
        return blockers

    gate = evaluate_gate(service, build)
    if not gate["passed"]:
        blockers.extend(f"gate: {r}" for r in gate["reasons"])

    if environment == "staging" and not ever_promoted(db, service.id, build.id, "dev"):
        blockers.append("build was never deployed to dev")
    if environment == "prod":
        staging = current_promotion(db, service.id, "staging")
        if staging is None or staging.build_id != build.id:
            blockers.append("build is not the current staging deployment")
    return blockers


def rollback_target(db: Session, service_id: int, environment: str) -> Promotion | None:
    """Latest promotion in the env whose build differs from the current
    one — that build is where a rollback lands."""
    current = current_promotion(db, service_id, environment)
    if current is None:
        return None
    return db.scalar(
        select(Promotion)
        .where(
            Promotion.service_id == service_id,
            Promotion.environment == environment,
            Promotion.build_id != current.build_id,
        )
        .order_by(Promotion.id.desc())
        .limit(1)
    )
