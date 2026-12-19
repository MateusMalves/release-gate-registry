from tests.conftest import DIGEST, HEADERS, make_build, make_green_build, promote


def test_health_needs_no_key(client):
    assert client.get("/health").json() == {"status": "ok"}


def test_api_key_required(client):
    assert client.get("/services").status_code == 401
    assert client.get("/services", headers={"x-api-key": "wrong"}).status_code == 401


def test_service_name_must_be_slug(client):
    r = client.post("/services", headers=HEADERS, json={"name": "Bad Name!"})
    assert r.status_code == 422


def test_duplicate_service_name_conflicts(client, service):
    r = client.post("/services", headers=HEADERS, json={"name": service["name"]})
    assert r.status_code == 409


def test_build_registration_is_idempotent(client, service):
    first = make_build(client, service["id"])
    replay = client.post(
        f"/services/{service['id']}/builds",
        headers=HEADERS,
        json={
            "commit_sha": "b" * 40,
            "branch": "main",
            "version": "1.0.0",
            "pipeline_run_id": "run-1",
        },
    )
    assert replay.status_code == 200
    assert replay.json()["id"] == first["id"]


def test_pipeline_run_reuse_with_other_payload_conflicts(client, service):
    make_build(client, service["id"])
    r = client.post(
        f"/services/{service['id']}/builds",
        headers=HEADERS,
        json={
            "commit_sha": "c" * 40,
            "branch": "main",
            "version": "1.0.1",
            "pipeline_run_id": "run-1",
        },
    )
    assert r.status_code == 409


def test_invalid_commit_sha_rejected(client, service):
    r = client.post(
        f"/services/{service['id']}/builds",
        headers=HEADERS,
        json={
            "commit_sha": "not-a-sha",
            "branch": "main",
            "version": "1.0.0",
            "pipeline_run_id": "run-x",
        },
    )
    assert r.status_code == 422


def test_artifact_digest_validated_and_name_unique(client, service):
    build = make_build(client, service["id"])
    bad = client.post(
        f"/builds/{build['id']}/artifacts",
        headers=HEADERS,
        json={"name": "img", "kind": "image", "digest": "sha256:xyz"},
    )
    assert bad.status_code == 422
    ok = {"name": "img", "kind": "image", "digest": DIGEST}
    assert (
        client.post(
            f"/builds/{build['id']}/artifacts", headers=HEADERS, json=ok
        ).status_code
        == 201
    )
    assert (
        client.post(
            f"/builds/{build['id']}/artifacts", headers=HEADERS, json=ok
        ).status_code
        == 409
    )


def test_check_upsert_replaces_previous_result(client, service):
    build = make_build(client, service["id"])
    payload = {"name": "unit-tests", "kind": "test", "status": "failed"}
    r1 = client.post(f"/builds/{build['id']}/checks", headers=HEADERS, json=payload)
    payload["status"] = "passed"
    r2 = client.post(f"/builds/{build['id']}/checks", headers=HEADERS, json=payload)
    assert (r1.status_code, r2.status_code) == (201, 200)
    assert r1.json()["id"] == r2.json()["id"]
    gate = client.get(f"/builds/{build['id']}/gate", headers=HEADERS).json()
    assert gate["checks_passed"] == 1 and gate["checks_failed"] == 0


def test_gate_reports_every_reason(client, service):
    build = make_build(client, service["id"])
    gate = client.get(f"/builds/{build['id']}/gate", headers=HEADERS).json()
    assert gate["passed"] is False
    assert "missing required check: unit-tests" in gate["reasons"]
    assert "missing required check: coverage" in gate["reasons"]
    assert any("coverage not reported" in r for r in gate["reasons"])
    assert "build has no artifacts" in gate["reasons"]


def test_gate_passes_for_green_build(client, service):
    build = make_green_build(client, service["id"])
    gate = client.get(f"/builds/{build['id']}/gate", headers=HEADERS).json()
    assert gate["passed"] is True
    assert gate["reasons"] == []
    assert gate["coverage_percent"] == 91.5


def test_low_coverage_blocks_gate(client, service):
    build = make_green_build(client, service["id"])
    client.post(
        f"/builds/{build['id']}/checks",
        headers=HEADERS,
        json={
            "name": "coverage",
            "kind": "coverage",
            "status": "passed",
            "coverage_percent": 42,
        },
    )
    gate = client.get(f"/builds/{build['id']}/gate", headers=HEADERS).json()
    assert gate["passed"] is False
    assert any("below minimum" in r for r in gate["reasons"])


def test_open_critical_blocks_but_fixed_does_not(client, service):
    build = make_green_build(client, service["id"])
    vuln = {
        "cve_id": "CVE-2026-0001",
        "package": "openssl",
        "severity": "critical",
        "status": "open",
    }
    client.post(f"/builds/{build['id']}/vulnerabilities", headers=HEADERS, json=vuln)
    gate = client.get(f"/builds/{build['id']}/gate", headers=HEADERS).json()
    assert gate["passed"] is False and gate["open_critical"] == 1

    vuln["status"] = "fixed"
    vuln["fixed_version"] = "3.0.1"
    r = client.post(
        f"/builds/{build['id']}/vulnerabilities", headers=HEADERS, json=vuln
    )
    assert r.status_code == 200  # upsert, not a second row
    gate = client.get(f"/builds/{build['id']}/gate", headers=HEADERS).json()
    assert gate["passed"] is True


def test_high_vulns_have_their_own_budget(client, service):
    build = make_green_build(client, service["id"])
    for i in range(2):  # policy allows at most 1 open high
        client.post(
            f"/builds/{build['id']}/vulnerabilities",
            headers=HEADERS,
            json={
                "cve_id": f"CVE-2026-100{i}",
                "package": f"pkg-{i}",
                "severity": "high",
            },
        )
    gate = client.get(f"/builds/{build['id']}/gate", headers=HEADERS).json()
    assert gate["passed"] is False and gate["open_high"] == 2


def test_dev_promotion_ignores_gate(client, service):
    build = make_build(client, service["id"])  # red gate, no evidence
    assert promote(client, service["id"], build["id"], "dev").status_code == 201


def test_staging_requires_gate_and_dev(client, service):
    build = make_green_build(client, service["id"])
    r = promote(client, service["id"], build["id"], "staging")
    assert r.status_code == 409
    assert "never deployed to dev" in str(r.json())

    promote(client, service["id"], build["id"], "dev")
    assert promote(client, service["id"], build["id"], "staging").status_code == 201


def test_prod_requires_current_staging(client, service):
    first = make_green_build(client, service["id"], run="run-1", version="1.0.0")
    second = make_green_build(client, service["id"], run="run-2", version="1.1.0")
    for build in (first, second):
        promote(client, service["id"], build["id"], "dev")
    promote(client, service["id"], first["id"], "staging")
    # second is green but is not what staging is running
    r = promote(client, service["id"], second["id"], "prod")
    assert r.status_code == 409
    assert "not the current staging" in str(r.json())
    assert promote(client, service["id"], first["id"], "prod").status_code == 201


def test_red_gate_blocks_staging_with_reasons(client, service):
    build = make_build(client, service["id"])
    promote(client, service["id"], build["id"], "dev")
    r = promote(client, service["id"], build["id"], "staging")
    assert r.status_code == 409
    assert "gate:" in str(r.json())


def test_repromoting_current_build_conflicts(client, service):
    build = make_green_build(client, service["id"])
    promote(client, service["id"], build["id"], "dev")
    assert promote(client, service["id"], build["id"], "dev").status_code == 409


def test_promotion_of_other_services_build_rejected(client, service):
    other = client.post("/services", headers=HEADERS, json={"name": "other-api"}).json()
    build = make_green_build(client, other["id"])
    r = promote(client, service["id"], build["id"], "dev")
    assert r.status_code == 422


def test_environments_show_current_versions(client, service):
    build = make_green_build(client, service["id"])
    promote(client, service["id"], build["id"], "dev")
    envs = client.get(f"/services/{service['id']}/environments", headers=HEADERS).json()
    assert envs["dev"]["version"] == "1.0.0"
    assert envs["staging"] is None and envs["prod"] is None


def test_rollback_lands_on_previous_build_and_bypasses_gate(client, service):
    first = make_green_build(client, service["id"], run="run-1", version="1.0.0")
    second = make_green_build(client, service["id"], run="run-2", version="1.1.0")
    for build in (first, second):
        promote(client, service["id"], build["id"], "dev")
        promote(client, service["id"], build["id"], "staging")
        promote(client, service["id"], build["id"], "prod")

    # Policy tightens after the fact: first build would fail today's gate.
    client.post(
        f"/builds/{first['id']}/vulnerabilities",
        headers=HEADERS,
        json={
            "cve_id": "CVE-2026-9999",
            "package": "openssl",
            "severity": "critical",
        },
    )
    r = client.post(
        f"/services/{service['id']}/environments/prod/rollback",
        headers=HEADERS,
        json={"promoted_by": "oncall", "reason": "incident 42"},
    )
    assert r.status_code == 201, r.text
    assert r.json()["build_id"] == first["id"]
    assert r.json()["action"] == "rollback"
    envs = client.get(f"/services/{service['id']}/environments", headers=HEADERS).json()
    assert envs["prod"]["version"] == "1.0.0"


def test_rollback_without_history_conflicts(client, service):
    r = client.post(
        f"/services/{service['id']}/environments/prod/rollback",
        headers=HEADERS,
        json={"promoted_by": "oncall"},
    )
    assert r.status_code == 409

    build = make_green_build(client, service["id"])
    promote(client, service["id"], build["id"], "dev")
    r = client.post(
        f"/services/{service['id']}/environments/dev/rollback",
        headers=HEADERS,
        json={"promoted_by": "oncall"},
    )
    assert r.status_code == 409  # only one build ever in dev


def test_sbom_ingest_dedups_and_impact_query(client, service):
    build = make_green_build(client, service["id"])
    sbom = [
        {"name": "openssl", "version": "3.0.0", "ecosystem": "deb"},
        {"name": "openssl", "version": "3.0.0", "ecosystem": "deb"},
        {"name": "fastapi", "version": "0.115.12"},
    ]
    r = client.post(f"/builds/{build['id']}/components", headers=HEADERS, json=sbom)
    assert r.status_code == 201
    assert len(r.json()) == 2
    # Re-uploading the same SBOM creates nothing new.
    r = client.post(f"/builds/{build['id']}/components", headers=HEADERS, json=sbom)
    assert r.json() == []

    for env in ("dev", "staging", "prod"):
        promote(client, service["id"], build["id"], env)
    impact = client.get(
        "/components/openssl/builds",
        headers=HEADERS,
        params={"version": "3.0.0"},
    ).json()
    assert len(impact) == 1
    assert impact[0]["service"] == "checkout-api"
    assert impact[0]["in_prod"] is True


def test_stats(client, service):
    green = make_green_build(client, service["id"], run="run-1")
    make_build(client, service["id"], run="run-2", version="1.1.0")
    promote(client, service["id"], green["id"], "dev")
    stats = client.get(f"/services/{service['id']}/stats", headers=HEADERS).json()
    assert stats["builds"] == 2
    assert stats["gate_passed"] == 1
    assert stats["gate_pass_rate"] == 0.5
    assert stats["promotions"] == 1
    assert stats["rollbacks"] == 0


def test_unknown_ids_404(client):
    assert client.get("/services/999", headers=HEADERS).status_code == 404
    assert client.get("/builds/999/gate", headers=HEADERS).status_code == 404
