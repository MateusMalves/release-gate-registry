# Release Gate Registry

Internal platform service that answers three questions for every service
a team ships: **what exactly was built, was it allowed to ship, and what
is running where right now?**

Built with FastAPI, SQLAlchemy and Alembic; SQLite for local
development, PostgreSQL in CI and Docker Compose.

## What it does

- **Build provenance** — CI registers each build with commit SHA,
  branch, version and pipeline run id. Registration is idempotent by
  `(service, pipeline_run_id)`: a retried CI step returns the existing
  build, while reusing the run id with a different payload is a `409`,
  detected via a SHA-256 fingerprint of the registration payload.
- **Evidence attached to the build** — artifacts (name, kind,
  `sha256:` digest, size), check results (tests, coverage, lint,
  security), vulnerability findings (CVE, package, severity, status)
  and SBOM components. Checks and vulnerabilities are upserted by
  their natural key, so re-running a CI job replaces its previous
  result instead of stacking contradictory rows. SBOM upload is bulk
  and deduplicated, so re-uploading is safe.
- **Quality gate per service** — each service declares its own policy:
  required checks, minimum coverage, and separate budgets for open
  critical/high vulnerabilities. `GET /builds/{id}/gate` evaluates the
  policy and returns **every** blocking reason, not just the first, so
  a developer fixes everything in one round trip.
- **Promotions with pipeline rules** — deployment history is
  append-only; the current state of an environment is its latest
  promotion row. `dev` is free for fast feedback, `staging` requires a
  green gate and a previous dev deployment of the same build, and
  `prod` requires a green gate and the build to be the *current*
  staging deployment — what you tested is what you ship.
- **Rollback that bypasses the gate on purpose** — rollback lands on
  the previous build that ran in that environment and deliberately
  ignores today's gate: during an incident you must be able to go back
  even if policy tightened after that build shipped.
- **Component impact query** — `GET /components/{name}/builds?version=`
  answers "a CVE just dropped in X, which builds contain it and is any
  of them in prod right now?", joining SBOM rows against current prod
  promotions.
- **Stats** — builds, gate pass rate, promotions and rollbacks per
  service.

Invariants live in the database, not only in the API: unique
constraints on `(service, pipeline_run_id)`, `(build, artifact name)`,
`(build, check name)`, `(build, cve, package)` and
`(build, component, version)`.

## Run locally

With Docker (API + PostgreSQL):

```bash
docker compose up --build
# API on http://localhost:8013, key: dev-only-change-me
```

Without Docker (SQLite):

```bash
pip install -r requirements-dev.txt
alembic upgrade head
python -m scripts.seed          # idempotent demo data
uvicorn app.main:app --reload   # http://localhost:8000
```

Example flow:

```bash
KEY='x-api-key: dev-only-change-me'
curl -X POST localhost:8000/services -H "$KEY" -H 'content-type: application/json' \
  -d '{"name":"checkout-api","required_checks":["unit-tests","coverage"],
       "min_coverage":80,"max_open_critical":0,"max_open_high":1}'

curl -X POST localhost:8000/services/1/builds -H "$KEY" \
  -H 'content-type: application/json' \
  -d '{"commit_sha":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
       "branch":"main","version":"1.0.0","pipeline_run_id":"run-1"}'

curl localhost:8000/builds/1/gate -H "$KEY"   # every blocking reason
curl localhost:8000/services/1/environments -H "$KEY"
```

Interactive docs at `/docs`. `/health` needs no API key; everything
else requires the `x-api-key` header (`API_KEY` env var).

## Tests

```bash
pytest -q
ruff check app tests scripts migrations
```

Tests run against in-memory SQLite; CI additionally runs the Alembic
migration and the full suite against PostgreSQL 16.

## Limitations

- Authentication is a single shared API key — fine for an internal
  tool behind a gateway, not a per-user identity system. `promoted_by`
  is recorded as given, not verified.
- The registry records promotions; it does not deploy anything. A
  deployer (Argo CD, a pipeline job, …) is expected to call the API
  after acting, or gate on it before acting.
- Gate evaluation reads the latest evidence rows; there is no
  historical "gate as evaluated at promotion time" snapshot.
- Environments are fixed to `dev`/`staging`/`prod`.
