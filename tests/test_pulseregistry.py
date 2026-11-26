"""Comprehensive pytest suite for PulseRegistry."""

from __future__ import annotations

import base64
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from pulseregistry.api import create_app
from pulseregistry.blobs import (
    BlobStore,
    DigestFormatError,
    DigestMismatchError,
    compute_sha256_digest,
)
from pulseregistry.config import Settings
from pulseregistry.db import Database
from pulseregistry.sbom import classify_license, parse_sbom_payload
from pulseregistry.security import hash_registry_token, verify_registry_token


@pytest.fixture()
def test_settings(tmp_path: Path) -> Settings:
    return Settings(
        db_path=tmp_path / "test_pulseregistry.db",
        blob_dir=tmp_path / "blobs",
        api_token="",
        rate_limit=200,
        rate_window_seconds=60,
        seed_demo=False,
        host="127.0.0.1",
        port=8090,
    )


@pytest.fixture()
def client(test_settings: Settings) -> TestClient:
    app = create_app(test_settings)
    return TestClient(app)


def _make_payload(raw_text: str) -> tuple[str, str]:
    raw_bytes = raw_text.encode("utf-8")
    digest = compute_sha256_digest(raw_bytes)
    b64 = base64.b64encode(raw_bytes).decode("ascii")
    return digest, b64


def test_01_sqlite_wal_migrations_and_health(test_settings: Settings, client: TestClient) -> None:
    """Verify SQLite WAL journal mode, foreign keys, and schema migrations."""
    db = Database(test_settings.db_path)
    health = db.health_status()
    assert health["status"] == "healthy"
    assert health["journal_mode"] == "WAL"
    assert health["foreign_keys"] is True
    assert health["schema_version"] >= 2
    assert len(health["migrations"]) >= 2

    resp = client.get("/healthz")
    assert resp.status_code == 200
    body = resp.json()
    assert body["service"] == "pulseregistry"
    assert body["database"]["journal_mode"] == "WAL"


def test_02_content_addressable_blob_store_integrity(tmp_path: Path) -> None:
    """Verify SHA-256 content-addressable storage and corruption/mismatch detection."""
    store = BlobStore(tmp_path / "cas")
    payload = b"container-layer-tarball-v1"
    expected_digest = compute_sha256_digest(payload)

    digest, size = store.put_blob(payload, expected_digest=expected_digest)
    assert digest == expected_digest
    assert size == len(payload)
    assert store.has_blob(digest) is True
    assert store.get_blob(digest) == payload
    assert store.total_storage_bytes() == len(payload)

    wrong_digest = "sha256:" + ("0" * 64)
    with pytest.raises(DigestMismatchError):
        store.put_blob(payload, expected_digest=wrong_digest)

    with pytest.raises(DigestFormatError):
        store.put_blob(payload, expected_digest="md5:12345")


def test_03_reject_artifact_publish_on_sha256_digest_mismatch(client: TestClient) -> None:
    """Verify publishing an artifact with a tampered payload or wrong SHA-256 digest returns 422."""
    _, b64 = _make_payload("legitimate-binary-bytes")
    tampered_digest = "sha256:" + ("f" * 64)

    resp = client.post(
        "/api/v1/artifacts",
        json={
            "repository": "secops/digest-test",
            "name": "digest-app",
            "version": "1.0.0",
            "digest": tampered_digest,
            "content_base64": b64,
            "environment": "staging",
        },
    )
    assert resp.status_code == 422
    assert "Digest mismatch" in resp.json()["detail"]


def test_04_cyclonedx_sbom_parsing_and_blob_download(client: TestClient) -> None:
    """Verify publishing an artifact with a CycloneDX 1.5 SBOM indexes components and CVEs."""
    digest, b64 = _make_payload("cyclonedx-artifact-layer-bytes")
    cyclonedx_doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {
                "name": "fastapi",
                "version": "0.115.0",
                "purl": "pkg:pypi/fastapi@0.115.0",
                "licenses": [{"license": {"id": "MIT"}}],
                "supplier": {"name": "Tiangolo"},
            },
            {
                "name": "cryptography",
                "version": "43.0.1",
                "purl": "pkg:pypi/cryptography@43.0.1",
                "licenses": [{"license": {"id": "Apache-2.0"}}],
            },
        ],
        "vulnerabilities": [
            {
                "id": "CVE-2026-1111",
                "component": "cryptography",
                "ratings": [{"severity": "LOW", "score": 2.8}],
                "recommendation": "43.0.3",
                "description": "Low-severity timing variation in legacy PKCS#12 parsing",
            }
        ],
    }

    resp = client.post(
        "/api/v1/artifacts",
        json={
            "repository": "backend/auth-service",
            "name": "auth-service",
            "version": "1.2.0",
            "digest": digest,
            "content_base64": b64,
            "environment": "staging",
            "sbom": cyclonedx_doc,
            "provenance": {"builder": "github-actions", "slsa_level": 3},
        },
    )
    assert resp.status_code == 201
    art = resp.json()
    assert art["sbom_format"] == "CycloneDX"
    assert art["component_count"] == 2
    assert art["vulnerability_count"] == 1
    assert art["low_count"] == 1

    sbom_resp = client.get(f"/api/v1/artifacts/{art['id']}/sbom")
    assert sbom_resp.status_code == 200
    sbom_data = sbom_resp.json()
    assert sbom_data["license_summary"]["permissive"] == 2
    assert sbom_data["severity_summary"]["LOW"] == 1

    blob_resp = client.get(f"/api/v1/artifacts/{art['id']}/blob")
    assert blob_resp.status_code == 200
    assert blob_resp.content == b"cyclonedx-artifact-layer-bytes"
    assert blob_resp.headers["X-Content-Digest"] == digest


def test_05_spdx_sbom_parsing_and_purl_extraction(client: TestClient) -> None:
    """Verify SPDX 2.3 SBOM ingestion and externalRefs purl extraction."""
    digest, b64 = _make_payload("spdx-wheel-payload")
    spdx_doc = {
        "spdxVersion": "SPDX-2.3",
        "name": "telemetry-wheel",
        "packages": [
            {
                "name": "httpx",
                "versionInfo": "0.27.2",
                "licenseConcluded": "BSD-3-Clause",
                "supplier": "Organization: Encode",
                "externalRefs": [
                    {
                        "referenceType": "purl",
                        "referenceLocator": "pkg:pypi/httpx@0.27.2",
                    }
                ],
            },
            {
                "name": "mpl-helper",
                "versionInfo": "2.0.1",
                "licenseConcluded": "MPL-2.0",
            },
        ],
    }

    parsed = parse_sbom_payload(spdx_doc)
    assert parsed.sbom_format == "SPDX"
    assert len(parsed.components) == 2
    assert parsed.components[0].purl == "pkg:pypi/httpx@0.27.2"
    assert parsed.components[0].license_category == "permissive"
    assert parsed.components[1].license_category == "weak-copyleft"

    resp = client.post(
        "/api/v1/artifacts",
        json={
            "repository": "sdk/spdx-pkg",
            "name": "spdx-pkg",
            "version": "0.1.0",
            "digest": digest,
            "content_base64": b64,
            "environment": "staging",
            "sbom": spdx_doc,
        },
    )
    assert resp.status_code == 201
    assert resp.json()["sbom_format"] == "SPDX"


def test_06_license_compliance_classifier() -> None:
    """Verify SPDX license classification across permissive, weak/strong copyleft, restricted, and unknown tiers."""
    assert classify_license("MIT") == ("MIT", "permissive")
    assert classify_license("Apache-2.0") == ("Apache-2.0", "permissive")
    assert classify_license("MPL-2.0") == ("MPL-2.0", "weak-copyleft")
    assert classify_license("LGPL-2.1-only") == ("LGPL-2.1-only", "weak-copyleft")
    assert classify_license("GPL-3.0-only") == ("GPL-3.0-only", "strong-copyleft")
    assert classify_license("AGPL-3.0-or-later") == ("AGPL-3.0-or-later", "strong-copyleft")
    assert classify_license("SSPL-1.0") == ("SSPL-1.0", "restricted")
    assert classify_license("NOASSERTION") == ("NOASSERTION", "unknown")
    assert classify_license("MIT OR GPL-3.0-only") == ("MIT OR GPL-3.0-only", "permissive")


def test_07_policy_gate_blocks_critical_cve_promotion(client: TestClient) -> None:
    """Verify that an artifact with a CRITICAL CVE is BLOCKED from promoting to production."""
    client.post(
        "/api/v1/policies",
        json={
            "name": "prod-strict-cve-gate",
            "target_env": "production",
            "max_critical": 0,
            "max_high": 0,
            "max_medium": 5,
            "max_cvss": 6.9,
            "forbidden_licenses": ["GPL-3.0-only", "AGPL-3.0-only"],
            "require_sbom": True,
        },
    )

    digest, b64 = _make_payload("vulnerable-openssl-image")
    art_resp = client.post(
        "/api/v1/artifacts",
        json={
            "repository": "edge/gateway",
            "name": "gateway",
            "version": "1.0.0-vuln",
            "digest": digest,
            "content_base64": b64,
            "environment": "staging",
            "sbom": {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "components": [
                    {
                        "name": "openssl",
                        "version": "3.0.0",
                        "purl": "pkg:deb/debian/openssl@3.0.0",
                        "licenses": [{"license": {"id": "Apache-2.0"}}],
                    }
                ],
                "vulnerabilities": [
                    {
                        "id": "CVE-2026-9999",
                        "component": "openssl",
                        "ratings": [{"severity": "CRITICAL", "score": 9.8}],
                    }
                ],
            },
        },
    )
    art_id = art_resp.json()["id"]

    promo_resp = client.post(
        "/api/v1/promote",
        json={
            "artifact_id": art_id,
            "target_env": "production",
            "promoted_by": "ci-bot",
            "dry_run": False,
        },
    )
    assert promo_resp.status_code == 200
    result = promo_resp.json()
    assert result["allowed"] is False
    assert result["decision"] == "BLOCKED"
    assert result["current_environment"] == "staging"
    assert any("CRITICAL vulnerabilities" in r for r in result["reasons"])


def test_08_policy_gate_blocks_forbidden_copyleft_license(client: TestClient) -> None:
    """Verify that an artifact containing a forbidden GPL-3.0-only component is BLOCKED from production."""
    client.post(
        "/api/v1/policies",
        json={
            "name": "prod-license-gate",
            "target_env": "production",
            "max_critical": 0,
            "max_high": 0,
            "max_medium": 5,
            "max_cvss": 8.0,
            "forbidden_licenses": ["GPL-3.0-only", "AGPL-3.0-only", "strong-copyleft"],
            "require_sbom": True,
        },
    )

    digest, b64 = _make_payload("gpl-contaminated-image")
    art_resp = client.post(
        "/api/v1/artifacts",
        json={
            "repository": "saas/billing",
            "name": "billing-engine",
            "version": "2.0.0",
            "digest": digest,
            "content_base64": b64,
            "environment": "staging",
            "sbom": {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "components": [
                    {
                        "name": "libreadline-gpl",
                        "version": "8.2",
                        "purl": "pkg:deb/debian/readline@8.2",
                        "licenses": [{"license": {"id": "GPL-3.0-only"}}],
                    }
                ],
                "vulnerabilities": [],
            },
        },
    )
    art_id = art_resp.json()["id"]

    promo_resp = client.post(
        "/api/v1/promote",
        json={"artifact_id": art_id, "target_env": "production", "promoted_by": "legal-gate"},
    )
    assert promo_resp.status_code == 200
    body = promo_resp.json()
    assert body["allowed"] is False
    assert body["decision"] == "BLOCKED"
    assert any("forbidden license" in r for r in body["reasons"])


def test_09_policy_gate_allows_clean_artifact_and_supports_dry_run(client: TestClient) -> None:
    """Verify dry-run simulation preserves staging state while live promotion transitions to production."""
    client.post(
        "/api/v1/policies",
        json={
            "name": "prod-standard-gate",
            "target_env": "production",
            "max_critical": 0,
            "max_high": 0,
            "max_medium": 2,
            "max_cvss": 6.5,
            "forbidden_licenses": ["AGPL-3.0-only", "SSPL-1.0"],
            "require_sbom": True,
        },
    )

    digest, b64 = _make_payload("clean-microservice-build-v3")
    art_resp = client.post(
        "/api/v1/artifacts",
        json={
            "repository": "core/clean-api",
            "name": "clean-api",
            "version": "3.0.0",
            "digest": digest,
            "content_base64": b64,
            "environment": "staging",
            "sbom": {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "components": [
                    {
                        "name": "starlette",
                        "version": "0.41.0",
                        "purl": "pkg:pypi/starlette@0.41.0",
                        "licenses": [{"license": {"id": "BSD-3-Clause"}}],
                    }
                ],
                "vulnerabilities": [],
            },
        },
    )
    art_id = art_resp.json()["id"]

    # 1. Dry-run promotion
    dry_resp = client.post(
        "/api/v1/promote",
        json={
            "artifact_id": art_id,
            "target_env": "production",
            "promoted_by": "release-mgr",
            "dry_run": True,
        },
    )
    assert dry_resp.status_code == 200
    assert dry_resp.json()["allowed"] is True
    assert dry_resp.json()["current_environment"] == "staging"

    # 2. Live promotion
    live_resp = client.post(
        "/api/v1/promote",
        json={
            "artifact_id": art_id,
            "target_env": "production",
            "promoted_by": "release-mgr",
            "dry_run": False,
        },
    )
    assert live_resp.status_code == 200
    assert live_resp.json()["allowed"] is True
    assert live_resp.json()["decision"] == "ALLOWED"
    assert live_resp.json()["current_environment"] == "production"


def test_10_global_dependency_and_license_search(client: TestClient) -> None:
    """Verify searching across all SBOMs by package name, purl, and license category."""
    digest, b64 = _make_payload("search-test-artifact")
    client.post(
        "/api/v1/artifacts",
        json={
            "repository": "data/pipeline",
            "name": "spark-job",
            "version": "1.4.2",
            "digest": digest,
            "content_base64": b64,
            "environment": "production",
            "sbom": {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "components": [
                    {
                        "name": "polars-engine",
                        "version": "1.12.0",
                        "purl": "pkg:pypi/polars@1.12.0",
                        "licenses": [{"license": {"id": "MIT"}}],
                    },
                    {
                        "name": "duckdb-driver",
                        "version": "1.1.3",
                        "purl": "pkg:pypi/duckdb@1.1.3",
                        "licenses": [{"license": {"id": "MIT"}}],
                    },
                ],
            },
        },
    )

    res = client.get("/api/v1/search?q=polars")
    assert res.status_code == 200
    items = res.json()["items"]
    assert len(items) == 1
    assert items[0]["component_name"] == "polars-engine"
    assert items[0]["environment"] == "production"

    res_cat = client.get("/api/v1/search?license_category=permissive&environment=production")
    assert res_cat.status_code == 200
    assert res_cat.json()["count"] >= 2


def test_11_pbkdf2_token_authentication_and_rate_limiting(tmp_path: Path) -> None:
    """Verify PBKDF2-HMAC-SHA256 token authentication and sliding-window rate limiter."""
    hashed = hash_registry_token("super-secret-token-2026")
    assert verify_registry_token("super-secret-token-2026", hashed) is True
    assert verify_registry_token("wrong-token", hashed) is False

    secure_settings = Settings(
        db_path=tmp_path / "secure.db",
        blob_dir=tmp_path / "secure_blobs",
        api_token="pulse-admin-token",
        rate_limit=4,
        rate_window_seconds=60,
        seed_demo=False,
        host="127.0.0.1",
        port=8090,
    )
    secure_client = TestClient(create_app(secure_settings))

    # Mutating request without token -> 401
    unauth = secure_client.post(
        "/api/v1/repositories",
        json={"name": "sec/private-repo", "artifact_type": "oci-container"},
    )
    assert unauth.status_code == 401

    # Mutating request with valid token -> 201
    auth_ok = secure_client.post(
        "/api/v1/repositories",
        headers={"X-Registry-Token": "pulse-admin-token"},
        json={"name": "sec/private-repo", "artifact_type": "oci-container"},
    )
    assert auth_ok.status_code == 201

    # Exceed rate limit (4 requests per window)
    secure_client.get("/healthz")
    secure_client.get("/healthz")
    rate_limited = secure_client.get("/healthz")
    assert rate_limited.status_code == 429
    assert "Retry-After" in rate_limited.headers


def test_12_atomic_backup_and_restore(client: TestClient) -> None:
    """Verify exporting an atomic JSON snapshot and restoring it after state changes."""
    client.post(
        "/api/v1/repositories",
        json={"name": "backup/test-repo", "artifact_type": "oci-container"},
    )
    backup_resp = client.get("/api/v1/admin/backup")
    assert backup_resp.status_code == 200
    snapshot = backup_resp.json()
    assert snapshot["backup_format"] == "pulseregistry-snapshot-v1"
    assert len(snapshot["tables"]["repositories"]) == 1

    # Create another repository after backup
    client.post(
        "/api/v1/repositories",
        json={"name": "backup/ephemeral-repo", "artifact_type": "pypi-wheel"},
    )
    assert client.get("/api/v1/repositories").json()["count"] == 2

    # Restore snapshot -> back to 1 repository
    restore_resp = client.post("/api/v1/admin/restore", json=snapshot)
    assert restore_resp.status_code == 200
    assert restore_resp.json()["status"] == "restored"
    assert client.get("/api/v1/repositories").json()["count"] == 1


def test_13_web_console_ui_and_prometheus_metrics(tmp_path: Path) -> None:
    """Verify demo seeding, Web Console HTML/CSS/JS serving, and Prometheus metrics format."""
    seeded_settings = Settings(
        db_path=tmp_path / "seeded.db",
        blob_dir=tmp_path / "seeded_blobs",
        api_token="",
        rate_limit=200,
        rate_window_seconds=60,
        seed_demo=True,
        host="127.0.0.1",
        port=8090,
    )
    seeded_client = TestClient(create_app(seeded_settings))

    html_resp = seeded_client.get("/")
    assert html_resp.status_code == 200
    assert "PulseRegistry" in html_resp.text
    assert "Supply-Chain Overview" in html_resp.text

    css_resp = seeded_client.get("/styles.css")
    assert css_resp.status_code == 200
    assert "--accent-emerald" in css_resp.text

    js_resp = seeded_client.get("/app.js")
    assert js_resp.status_code == 200
    assert "inspectArtifactSbom" in js_resp.text

    prom_resp = seeded_client.get("/metrics?format=prometheus")
    assert prom_resp.status_code == 200
    assert "pulseregistry_artifacts_total 3" in prom_resp.text
    assert 'pulseregistry_promotions_total{decision="ALLOWED"} 1' in prom_resp.text
    assert 'pulseregistry_promotions_total{decision="BLOCKED"} 1' in prom_resp.text
