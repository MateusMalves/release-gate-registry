from fastapi import APIRouter, Depends, Header, HTTPException, Query, Response
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, selectinload

from app.config import settings
from app.db import get_db
from app.models import (
    Artifact,
    Build,
    CheckResult,
    Component,
    Promotion,
    Service,
    Vulnerability,
)
from app.schemas import (
    ArtifactIn,
    ArtifactOut,
    BuildIn,
    BuildOut,
    CheckIn,
    CheckOut,
    ComponentIn,
    ComponentOut,
    GateOut,
    PromotionIn,
    PromotionOut,
    RollbackIn,
    ServiceIn,
    ServiceOut,
    VulnerabilityIn,
    VulnerabilityOut,
)
from app.service import (
    ENV_ORDER,
    current_promotion,
    evaluate_gate,
    fingerprint,
    promotion_blockers,
    rollback_target,
)

router = APIRouter()


def require_api_key(x_api_key: str | None = Header(default=None)) -> None:
    if x_api_key != settings.api_key:
        raise HTTPException(401, "invalid or missing x-api-key")


def get_service(db: Session, service_id: int) -> Service:
    service = db.get(Service, service_id)
    if service is None:
        raise HTTPException(404, "service not found")
    return service


def get_build(db: Session, build_id: int) -> Build:
    build = db.scalar(
        select(Build)
        .where(Build.id == build_id)
        .options(
            selectinload(Build.artifacts),
            selectinload(Build.checks),
            selectinload(Build.vulnerabilities),
            selectinload(Build.components),
        )
    )
    if build is None:
        raise HTTPException(404, "build not found")
    return build


@router.get("/health")
def health() -> dict:
    return {"status": "ok"}


# --- services ---------------------------------------------------------------


@router.post(
    "/services",
    response_model=ServiceOut,
    status_code=201,
    dependencies=[Depends(require_api_key)],
)
def create_service(payload: ServiceIn, db: Session = Depends(get_db)):
    service = Service(**payload.model_dump())
    db.add(service)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "service name already exists") from None
    db.refresh(service)
    return service


@router.get(
    "/services",
    response_model=list[ServiceOut],
    dependencies=[Depends(require_api_key)],
)
def list_services(db: Session = Depends(get_db)):
    return db.scalars(select(Service).order_by(Service.name)).all()


@router.get(
    "/services/{service_id}",
    response_model=ServiceOut,
    dependencies=[Depends(require_api_key)],
)
def read_service(service_id: int, db: Session = Depends(get_db)):
    return get_service(db, service_id)


# --- builds -----------------------------------------------------------------


@router.post(
    "/services/{service_id}/builds",
    response_model=BuildOut,
    dependencies=[Depends(require_api_key)],
)
def register_build(
    service_id: int,
    payload: BuildIn,
    response: Response,
    db: Session = Depends(get_db),
):
    """Idempotent by (service, pipeline_run_id): a CI retry with the same
    payload returns the existing build (200); reusing the run id with a
    different payload is a conflict (409)."""
    get_service(db, service_id)
    data = payload.model_dump()
    fp = fingerprint(data)
    existing = db.scalar(
        select(Build).where(
            Build.service_id == service_id,
            Build.pipeline_run_id == payload.pipeline_run_id,
        )
    )
    if existing is not None:
        if existing.fingerprint != fp:
            raise HTTPException(
                409, "pipeline_run_id already used with a different payload"
            )
        response.status_code = 200
        return existing
    build = Build(service_id=service_id, fingerprint=fp, **data)
    db.add(build)
    try:
        db.commit()
    except IntegrityError:
        # Lost a race with a concurrent registration of the same run.
        db.rollback()
        existing = db.scalar(
            select(Build).where(
                Build.service_id == service_id,
                Build.pipeline_run_id == payload.pipeline_run_id,
            )
        )
        if existing is not None and existing.fingerprint == fp:
            response.status_code = 200
            return existing
        raise HTTPException(409, "conflicting build registration") from None
    db.refresh(build)
    response.status_code = 201
    return build


@router.get(
    "/services/{service_id}/builds",
    response_model=list[BuildOut],
    dependencies=[Depends(require_api_key)],
)
def list_builds(
    service_id: int,
    db: Session = Depends(get_db),
    limit: int = Query(default=50, ge=1, le=200),
):
    get_service(db, service_id)
    return db.scalars(
        select(Build)
        .where(Build.service_id == service_id)
        .order_by(Build.id.desc())
        .limit(limit)
    ).all()


@router.get(
    "/builds/{build_id}",
    response_model=BuildOut,
    dependencies=[Depends(require_api_key)],
)
def read_build(build_id: int, db: Session = Depends(get_db)):
    return get_build(db, build_id)


# --- build evidence: artifacts, checks, vulnerabilities, SBOM ---------------


@router.post(
    "/builds/{build_id}/artifacts",
    response_model=ArtifactOut,
    status_code=201,
    dependencies=[Depends(require_api_key)],
)
def add_artifact(build_id: int, payload: ArtifactIn, db: Session = Depends(get_db)):
    get_build(db, build_id)
    artifact = Artifact(build_id=build_id, **payload.model_dump())
    db.add(artifact)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "artifact name already exists on this build") from None
    db.refresh(artifact)
    return artifact


@router.post(
    "/builds/{build_id}/checks",
    response_model=CheckOut,
    dependencies=[Depends(require_api_key)],
)
def upsert_check(
    build_id: int,
    payload: CheckIn,
    response: Response,
    db: Session = Depends(get_db),
):
    """Checks are upserted by name: re-running a job in CI replaces its
    previous result instead of stacking contradictory rows."""
    get_build(db, build_id)
    check = db.scalar(
        select(CheckResult).where(
            CheckResult.build_id == build_id,
            CheckResult.name == payload.name,
        )
    )
    if check is None:
        check = CheckResult(build_id=build_id, **payload.model_dump())
        db.add(check)
        response.status_code = 201
    else:
        for field, value in payload.model_dump().items():
            setattr(check, field, value)
        response.status_code = 200
    db.commit()
    db.refresh(check)
    return check


@router.post(
    "/builds/{build_id}/vulnerabilities",
    response_model=VulnerabilityOut,
    dependencies=[Depends(require_api_key)],
)
def upsert_vulnerability(
    build_id: int,
    payload: VulnerabilityIn,
    response: Response,
    db: Session = Depends(get_db),
):
    get_build(db, build_id)
    vuln = db.scalar(
        select(Vulnerability).where(
            Vulnerability.build_id == build_id,
            Vulnerability.cve_id == payload.cve_id,
            Vulnerability.package == payload.package,
        )
    )
    if vuln is None:
        vuln = Vulnerability(build_id=build_id, **payload.model_dump())
        db.add(vuln)
        response.status_code = 201
    else:
        for field, value in payload.model_dump().items():
            setattr(vuln, field, value)
        response.status_code = 200
    db.commit()
    db.refresh(vuln)
    return vuln


@router.post(
    "/builds/{build_id}/components",
    response_model=list[ComponentOut],
    status_code=201,
    dependencies=[Depends(require_api_key)],
)
def add_components(
    build_id: int,
    payload: list[ComponentIn],
    db: Session = Depends(get_db),
):
    """Bulk SBOM ingest. Exact duplicates inside the payload or already
    stored are skipped, so re-uploading an SBOM is safe."""
    get_build(db, build_id)
    seen = {
        (c.name, c.version)
        for c in db.scalars(select(Component).where(Component.build_id == build_id))
    }
    created = []
    for item in payload:
        key = (item.name, item.version)
        if key in seen:
            continue
        seen.add(key)
        component = Component(build_id=build_id, **item.model_dump())
        db.add(component)
        created.append(component)
    db.commit()
    for component in created:
        db.refresh(component)
    return created


@router.get(
    "/builds/{build_id}/gate",
    response_model=GateOut,
    dependencies=[Depends(require_api_key)],
)
def read_gate(build_id: int, db: Session = Depends(get_db)):
    build = get_build(db, build_id)
    return evaluate_gate(build.service, build)


# --- promotions ---------------------------------------------------------------


@router.post(
    "/services/{service_id}/promotions",
    response_model=PromotionOut,
    status_code=201,
    dependencies=[Depends(require_api_key)],
)
def promote(service_id: int, payload: PromotionIn, db: Session = Depends(get_db)):
    service = get_service(db, service_id)
    build = get_build(db, payload.build_id)
    if build.service_id != service_id:
        raise HTTPException(422, "build belongs to a different service")
    blockers = promotion_blockers(db, service, build, payload.environment)
    if blockers:
        raise HTTPException(409, {"blockers": blockers})
    current = current_promotion(db, service_id, payload.environment)
    promotion = Promotion(
        service_id=service_id,
        build_id=build.id,
        previous_build_id=current.build_id if current else None,
        environment=payload.environment,
        action="promote",
        promoted_by=payload.promoted_by,
        reason=payload.reason,
    )
    db.add(promotion)
    db.commit()
    db.refresh(promotion)
    return promotion


@router.post(
    "/services/{service_id}/environments/{environment}/rollback",
    response_model=PromotionOut,
    status_code=201,
    dependencies=[Depends(require_api_key)],
)
def rollback(
    service_id: int,
    environment: str,
    payload: RollbackIn,
    db: Session = Depends(get_db),
):
    if environment not in ENV_ORDER:
        raise HTTPException(422, f"environment must be one of {ENV_ORDER}")
    get_service(db, service_id)
    current = current_promotion(db, service_id, environment)
    if current is None:
        raise HTTPException(409, f"nothing deployed to {environment}")
    target = rollback_target(db, service_id, environment)
    if target is None:
        raise HTTPException(409, f"no previous build to roll back to in {environment}")
    promotion = Promotion(
        service_id=service_id,
        build_id=target.build_id,
        previous_build_id=current.build_id,
        environment=environment,
        action="rollback",
        promoted_by=payload.promoted_by,
        reason=payload.reason,
    )
    db.add(promotion)
    db.commit()
    db.refresh(promotion)
    return promotion


@router.get(
    "/services/{service_id}/environments",
    dependencies=[Depends(require_api_key)],
)
def read_environments(service_id: int, db: Session = Depends(get_db)):
    get_service(db, service_id)
    result = {}
    for env in ENV_ORDER:
        current = current_promotion(db, service_id, env)
        if current is None:
            result[env] = None
        else:
            build = db.get(Build, current.build_id)
            result[env] = {
                "build_id": build.id,
                "version": build.version,
                "commit_sha": build.commit_sha,
                "action": current.action,
                "promoted_by": current.promoted_by,
                "promoted_at": current.created_at.isoformat(),
            }
    return result


@router.get(
    "/services/{service_id}/promotions",
    response_model=list[PromotionOut],
    dependencies=[Depends(require_api_key)],
)
def list_promotions(
    service_id: int,
    db: Session = Depends(get_db),
    environment: str | None = None,
    limit: int = Query(default=50, ge=1, le=200),
):
    get_service(db, service_id)
    query = select(Promotion).where(Promotion.service_id == service_id)
    if environment:
        query = query.where(Promotion.environment == environment)
    return db.scalars(query.order_by(Promotion.id.desc()).limit(limit)).all()


# --- impact query & stats -----------------------------------------------------


@router.get(
    "/components/{name}/builds",
    dependencies=[Depends(require_api_key)],
)
def component_impact(
    name: str,
    db: Session = Depends(get_db),
    version: str | None = None,
):
    """'A CVE just dropped in X — which builds contain it, and is any of
    them running in prod right now?'"""
    query = (
        select(Component, Build, Service)
        .join(Build, Component.build_id == Build.id)
        .join(Service, Build.service_id == Service.id)
        .where(Component.name == name)
    )
    if version:
        query = query.where(Component.version == version)
    rows = db.execute(query.order_by(Build.id.desc())).all()

    prod_build_ids = set()
    for service_id in {service.id for _, _, service in rows}:
        current = current_promotion(db, service_id, "prod")
        if current is not None:
            prod_build_ids.add(current.build_id)

    return [
        {
            "service": service.name,
            "build_id": build.id,
            "build_version": build.version,
            "component_version": component.version,
            "in_prod": build.id in prod_build_ids,
        }
        for component, build, service in rows
    ]


@router.get(
    "/services/{service_id}/stats",
    dependencies=[Depends(require_api_key)],
)
def service_stats(service_id: int, db: Session = Depends(get_db)):
    service = get_service(db, service_id)
    builds = db.scalars(
        select(Build)
        .where(Build.service_id == service_id)
        .options(
            selectinload(Build.artifacts),
            selectinload(Build.checks),
            selectinload(Build.vulnerabilities),
        )
    ).all()
    gate_results = [evaluate_gate(service, b)["passed"] for b in builds]
    promotions = db.scalar(
        select(func.count(Promotion.id)).where(Promotion.service_id == service_id)
    )
    rollbacks = db.scalar(
        select(func.count(Promotion.id)).where(
            Promotion.service_id == service_id,
            Promotion.action == "rollback",
        )
    )
    return {
        "service": service.name,
        "builds": len(builds),
        "gate_passed": sum(gate_results),
        "gate_pass_rate": (
            round(sum(gate_results) / len(gate_results), 3) if gate_results else None
        ),
        "promotions": promotions or 0,
        "rollbacks": rollbacks or 0,
    }
