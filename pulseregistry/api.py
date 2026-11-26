"""FastAPI application and REST API endpoints for PulseRegistry."""

from __future__ import annotations

import base64
import binascii
import sqlite3
from pathlib import Path
from typing import Any

import uvicorn
from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field

from pulseregistry import __version__
from pulseregistry.blobs import (
    BlobNotFoundError,
    BlobStore,
    DigestFormatError,
    DigestMismatchError,
    compute_sha256_digest,
)
from pulseregistry.config import Settings
from pulseregistry.db import Database
from pulseregistry.sbom import evaluate_promotion_gate, parse_sbom_payload
from pulseregistry.security import (
    SlidingWindowRateLimiter,
    hash_registry_token,
    sanitize_text,
    validate_identifier,
    verify_registry_token,
)

WEB_DIR = Path(__file__).resolve().parent / "web"


# ---- Pydantic Schemas ----


class RepositoryCreateRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=128, examples=["core-platform/payments-api"])
    artifact_type: str = Field(default="oci-container", max_length=64)
    description: str = Field(default="", max_length=512)
    default_env: str = Field(default="staging", pattern="^(dev|staging|production)$")


class ArtifactPublishRequest(BaseModel):
    repository: str = Field(..., min_length=2, max_length=128)
    name: str = Field(..., min_length=1, max_length=128)
    version: str = Field(..., min_length=1, max_length=64)
    digest: str = Field(..., description="Expected SHA-256 digest in format sha256:<64 hex chars>")
    content_base64: str | None = Field(
        default=None, description="Base64-encoded binary payload of the artifact"
    )
    content_text: str | None = Field(
        default=None, description="UTF-8 string payload alternative if content_base64 is omitted"
    )
    media_type: str = Field(default="application/vnd.oci.image.layer.v1.tar+gzip", max_length=128)
    environment: str = Field(default="staging", pattern="^(dev|staging|production)$")
    sbom: dict[str, Any] | None = Field(
        default=None, description="Attached CycloneDX or SPDX JSON SBOM"
    )
    provenance: dict[str, Any] | None = Field(
        default=None, description="SLSA / build provenance metadata"
    )


class PolicyRuleRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=128)
    target_env: str = Field(default="production", pattern="^(dev|staging|production)$")
    max_critical: int = Field(default=0, ge=0, le=1000)
    max_high: int = Field(default=0, ge=0, le=1000)
    max_medium: int = Field(default=5, ge=0, le=1000)
    max_cvss: float = Field(default=6.9, ge=0.0, le=10.0)
    forbidden_licenses: list[str] = Field(
        default_factory=lambda: [
            "GPL-3.0-only",
            "AGPL-3.0-only",
            "SSPL-1.0",
            "strong-copyleft",
            "restricted",
        ]
    )
    require_sbom: bool = Field(default=True)
    disallow_unknown_license: bool = Field(default=False)
    enabled: bool = Field(default=True)


class PromoteArtifactRequest(BaseModel):
    artifact_id: int = Field(..., ge=1)
    target_env: str = Field(default="production", pattern="^(dev|staging|production)$")
    promoted_by: str = Field(default="secops-operator", max_length=128)
    dry_run: bool = Field(default=False)


# ---- Demo Seeding ----


def seed_default_data(db: Database, blobs: BlobStore) -> None:
    """Populate realistic supply-chain repositories, SBOM artifacts, and promotion policies on first boot."""
    if db.list_repositories():
        return

    # 1. Default Promotion Policy Gates
    db.upsert_policy(
        name="production-zero-trust-gate",
        target_env="production",
        max_critical=0,
        max_high=0,
        max_medium=3,
        max_cvss=6.9,
        forbidden_licenses=[
            "GPL-3.0-only",
            "AGPL-3.0-only",
            "SSPL-1.0",
            "strong-copyleft",
            "restricted",
        ],
        require_sbom=True,
        disallow_unknown_license=False,
        enabled=True,
        actor="system-bootstrap",
    )
    db.upsert_policy(
        name="staging-baseline-gate",
        target_env="staging",
        max_critical=0,
        max_high=2,
        max_medium=10,
        max_cvss=8.5,
        forbidden_licenses=["SSPL-1.0", "restricted"],
        require_sbom=True,
        disallow_unknown_license=False,
        enabled=True,
        actor="system-bootstrap",
    )

    # 2. Repositories
    db.create_repository(
        name="core-platform/payments-ledger",
        artifact_type="oci-container",
        description="High-assurance PCI-DSS ledger microservice OCI container images",
        default_env="staging",
        actor="system-bootstrap",
    )
    db.create_repository(
        name="ai-inference/edge-worker",
        artifact_type="oci-container",
        description="GPU inference worker container with native C/Rust dependencies",
        default_env="staging",
        actor="system-bootstrap",
    )
    db.create_repository(
        name="python-sdk/pulse-telemetry",
        artifact_type="pypi-wheel",
        description="Internal OpenTelemetry Python SDK distribution wheels",
        default_env="production",
        actor="system-bootstrap",
    )

    # 3. Artifact 1: Clean CycloneDX container ready for production
    payload_1 = b"OCI-LAYER-TAR-GZIP::payments-ledger:2.4.0::slsa-verified-clean"
    digest_1, size_1 = blobs.put_blob(payload_1)
    sbom_1 = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {
                "name": "fastapi",
                "version": "0.115.4",
                "purl": "pkg:pypi/fastapi@0.115.4",
                "licenses": [{"license": {"id": "MIT"}}],
                "supplier": {"name": "Tiangolo"},
            },
            {
                "name": "pydantic",
                "version": "2.9.2",
                "purl": "pkg:pypi/pydantic@2.9.2",
                "licenses": [{"license": {"id": "MIT"}}],
                "supplier": {"name": "Pydantic"},
            },
            {
                "name": "cryptography",
                "version": "43.0.3",
                "purl": "pkg:pypi/cryptography@43.0.3",
                "licenses": [{"license": {"id": "Apache-2.0"}}],
                "supplier": {"name": "PyCA"},
            },
            {
                "name": "libpq",
                "version": "16.4",
                "purl": "pkg:deb/debian/libpq5@16.4",
                "licenses": [{"license": {"id": "BSD-3-Clause"}}],
                "supplier": {"name": "PostgreSQL Global Development Group"},
            },
        ],
        "vulnerabilities": [
            {
                "id": "CVE-2026-1042",
                "component": "libpq",
                "ratings": [{"severity": "LOW", "score": 3.1}],
                "recommendation": "16.5",
                "description": "Minor diagnostic buffer over-read under verbose trace logging",
            }
        ],
    }
    art_1 = db.publish_artifact(
        repository_name="core-platform/payments-ledger",
        name="payments-ledger",
        version="2.4.0",
        digest=digest_1,
        size_bytes=size_1,
        media_type="application/vnd.oci.image.layer.v1.tar+gzip",
        environment="staging",
        parsed_sbom=parse_sbom_payload(sbom_1),
        sbom_raw=sbom_1,
        provenance={
            "builder": "github-actions/slsa-generator@v2.1",
            "commit_sha": "8d4a29f01e7b490c11a8f92e04b77c210e5f1a90",
            "slsa_level": 3,
            "signature": "cosign://fulcio.sigstore.dev/payments-ledger@2.4.0",
        },
        actor="ci-release-pipeline",
    )

    # Promote Artifact 1 to production so dashboard shows an allowed promotion
    policies_prod = db.list_policies(target_env="production")
    eval_1 = evaluate_promotion_gate(
        artifact=art_1,
        components=art_1["components"],
        vulnerabilities=art_1["vulnerabilities"],
        policies=policies_prod,
    )
    db.record_promotion(
        artifact_id=art_1["id"],
        source_env="staging",
        target_env="production",
        decision=eval_1["decision"],
        policy_id=eval_1["policy_id"],
        reasons=eval_1["reasons"],
        promoted_by="release-controller@fully-ai.dev",
        dry_run=False,
    )

    # 4. Artifact 2: Vulnerable + Strong-Copyleft staging build (Blocked by production gate)
    payload_2 = b"OCI-LAYER-TAR-GZIP::edge-worker:1.8.0-rc1::contains-cve-and-gpl3"
    digest_2, size_2 = blobs.put_blob(payload_2)
    sbom_2 = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {
                "name": "openssl",
                "version": "3.0.1",
                "purl": "pkg:deb/ubuntu/openssl@3.0.1",
                "licenses": [{"license": {"id": "Apache-2.0"}}],
            },
            {
                "name": "libx264-gpl",
                "version": "0.164.3108",
                "purl": "pkg:deb/ubuntu/libx264@0.164.3108",
                "licenses": [{"license": {"id": "GPL-3.0-only"}}],
            },
            {
                "name": "torch-runtime",
                "version": "2.4.1",
                "purl": "pkg:pypi/torch@2.4.1",
                "licenses": [{"license": {"id": "BSD-3-Clause"}}],
            },
        ],
        "vulnerabilities": [
            {
                "id": "CVE-2026-9918",
                "component": "openssl",
                "ratings": [{"severity": "CRITICAL", "score": 9.8}],
                "recommendation": "3.0.15",
                "description": "Remote X.509 certificate chain buffer overflow during TLS handshake",
            },
            {
                "id": "CVE-2026-4410",
                "component": "torch-runtime",
                "ratings": [{"severity": "HIGH", "score": 7.5}],
                "recommendation": "2.5.0",
                "description": "Untrusted tensor deserialization memory corruption",
            },
        ],
    }
    art_2 = db.publish_artifact(
        repository_name="ai-inference/edge-worker",
        name="edge-worker",
        version="1.8.0-rc1",
        digest=digest_2,
        size_bytes=size_2,
        media_type="application/vnd.oci.image.layer.v1.tar+gzip",
        environment="staging",
        parsed_sbom=parse_sbom_payload(sbom_2),
        sbom_raw=sbom_2,
        provenance={
            "builder": "gitlab-runner/gpu-builder-04",
            "commit_sha": "c019e43b812d93a10042f19a87c65100ff3109ab",
            "slsa_level": 2,
            "signature": "unsigned-rc",
        },
        actor="mlops-ci",
    )
    eval_2 = evaluate_promotion_gate(
        artifact=art_2,
        components=art_2["components"],
        vulnerabilities=art_2["vulnerabilities"],
        policies=policies_prod,
    )
    db.record_promotion(
        artifact_id=art_2["id"],
        source_env="staging",
        target_env="production",
        decision=eval_2["decision"],
        policy_id=eval_2["policy_id"],
        reasons=eval_2["reasons"],
        promoted_by="mlops-ci",
        dry_run=False,
    )

    # 5. Artifact 3: SPDX 2.3 Python Wheel in staging (ready to test promotion in UI)
    payload_3 = b"WHEEL-ARCHIVE::pulse_telemetry-0.9.2-py3-none-any.whl"
    digest_3, size_3 = blobs.put_blob(payload_3)
    sbom_3 = {
        "spdxVersion": "SPDX-2.3",
        "name": "pulse-telemetry-0.9.2",
        "packages": [
            {
                "name": "opentelemetry-api",
                "versionInfo": "1.27.0",
                "licenseConcluded": "Apache-2.0",
                "supplier": "Organization: CNCF OpenTelemetry",
                "externalRefs": [
                    {
                        "referenceType": "purl",
                        "referenceLocator": "pkg:pypi/opentelemetry-api@1.27.0",
                    }
                ],
            },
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
        ],
        "vulnerabilities": [],
    }
    db.publish_artifact(
        repository_name="python-sdk/pulse-telemetry",
        name="pulse-telemetry",
        version="0.9.2",
        digest=digest_3,
        size_bytes=size_3,
        media_type="application/vnd.pypi.wheel+zip",
        environment="staging",
        parsed_sbom=parse_sbom_payload(sbom_3),
        sbom_raw=sbom_3,
        provenance={
            "builder": "github-actions/pypa-publish@v1",
            "commit_sha": "44b19d20a18c77f00391e882a10042bc91a87e21",
            "slsa_level": 3,
            "signature": "sigstore://pypi.org/pulse-telemetry@0.9.2",
        },
        actor="sdk-release-bot",
    )


# ---- FastAPI Factory ----


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure the PulseRegistry FastAPI application instance."""
    cfg = settings or Settings.from_env()
    db = Database(cfg.db_path)
    blobs = BlobStore(cfg.blob_dir)
    limiter = SlidingWindowRateLimiter(
        max_requests=cfg.rate_limit, window_seconds=cfg.rate_window_seconds
    )
    hashed_api_token = hash_registry_token(cfg.api_token) if cfg.api_token else ""

    if cfg.seed_demo:
        seed_default_data(db, blobs)

    app = FastAPI(
        title="PulseRegistry",
        description=(
            "Self-Hosted Container, Package & CycloneDX/SPDX SBOM Artifact Registry "
            "with Vulnerability Policy Gate & Provenance UI"
        ),
        version=__version__,
    )
    app.state.settings = cfg
    app.state.db = db
    app.state.blobs = blobs
    app.state.limiter = limiter
    app.state.hashed_api_token = hashed_api_token

    @app.middleware("http")
    async def security_and_rate_limit_middleware(request: Request, call_next):
        client_host = request.client.host if request.client else "127.0.0.1"
        allowed, remaining, retry_after = limiter.check(client_host)
        if not allowed:
            return JSONResponse(
                status_code=429,
                content={
                    "detail": f"Rate limit exceeded. Try again in {retry_after}s.",
                    "retry_after_seconds": retry_after,
                },
                headers={"Retry-After": str(retry_after)},
            )

        # Enforce scoped token authentication on mutating API calls when PULSEREGISTRY_API_TOKEN is configured
        if (
            app.state.hashed_api_token
            and request.url.path.startswith("/api/")
            and request.method in {"POST", "PUT", "DELETE", "PATCH"}
        ):
            token = request.headers.get("X-Registry-Token", "").strip()
            if not token:
                auth_header = request.headers.get("Authorization", "").strip()
                if auth_header.lower().startswith("bearer "):
                    token = auth_header[7:].strip()
            if not verify_registry_token(token, app.state.hashed_api_token):
                return JSONResponse(
                    status_code=401,
                    content={"detail": "Invalid or missing registry authentication token."},
                )

        response: Response = await call_next(request)
        response.headers["X-RateLimit-Limit"] = str(limiter.max_requests)
        response.headers["X-RateLimit-Remaining"] = str(remaining)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        return response

    # ---- Health & Metrics ----

    @app.get("/healthz", tags=["System"])
    def healthz() -> dict[str, Any]:
        db_health = db.health_status()
        return {
            "service": "pulseregistry",
            "version": __version__,
            "status": "ok",
            "database": db_health,
            "blob_storage_bytes": blobs.total_storage_bytes(),
        }

    @app.get("/metrics", tags=["System"], response_model=None)
    def metrics(request: Request, format: str = Query(default="json")) -> Response:
        stats = db.get_overview_stats(blob_storage_bytes=blobs.total_storage_bytes())
        accept = request.headers.get("accept", "")
        if format.lower() == "prometheus" or "text/plain" in accept:
            lines = [
                "# HELP pulseregistry_repositories_total Total artifact repositories",
                "# TYPE pulseregistry_repositories_total gauge",
                f"pulseregistry_repositories_total {stats['repositories_total']}",
                "# HELP pulseregistry_artifacts_total Total published artifacts",
                "# TYPE pulseregistry_artifacts_total gauge",
                f"pulseregistry_artifacts_total {stats['artifacts_total']}",
                "# HELP pulseregistry_sbom_components_total Total indexed SBOM packages",
                "# TYPE pulseregistry_sbom_components_total gauge",
                f"pulseregistry_sbom_components_total {stats['sbom_components_total']}",
                "# HELP pulseregistry_blob_storage_bytes Content-addressable blob storage bytes",
                "# TYPE pulseregistry_blob_storage_bytes gauge",
                f"pulseregistry_blob_storage_bytes {stats['blob_storage_bytes']}",
                "# HELP pulseregistry_vulnerabilities_total Indexed vulnerabilities by severity",
                "# TYPE pulseregistry_vulnerabilities_total gauge",
            ]
            for sev, cnt in stats["vulnerabilities_by_severity"].items():
                lines.append(f'pulseregistry_vulnerabilities_total{{severity="{sev}"}} {cnt}')
            lines.append(
                "# HELP pulseregistry_promotions_total Promotion gate decisions by outcome"
            )
            lines.append("# TYPE pulseregistry_promotions_total gauge")
            for dec, cnt in stats["promotions_by_decision"].items():
                lines.append(f'pulseregistry_promotions_total{{decision="{dec}"}} {cnt}')
            return PlainTextResponse("\n".join(lines) + "\n")
        return JSONResponse(content=stats)

    @app.get("/api/v1/overview", tags=["Supply-Chain Console"])
    def get_overview() -> dict[str, Any]:
        stats = db.get_overview_stats(blob_storage_bytes=blobs.total_storage_bytes())
        recent_promotions = db.list_promotions(limit=10)
        recent_audit = db.list_audit_events(limit=10)
        policies = db.list_policies()
        return {
            "stats": stats,
            "policies": policies,
            "recent_promotions": recent_promotions,
            "recent_audit": recent_audit,
        }

    # ---- Repositories ----

    @app.get("/api/v1/repositories", tags=["Repositories"])
    def list_repositories() -> dict[str, Any]:
        repos = db.list_repositories()
        return {"count": len(repos), "items": repos}

    @app.post("/api/v1/repositories", status_code=201, tags=["Repositories"])
    def create_repository(payload: RepositoryCreateRequest) -> dict[str, Any]:
        try:
            clean_name = validate_identifier(payload.name, "repository name")
            clean_type = validate_identifier(payload.artifact_type, "artifact_type")
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        try:
            return db.create_repository(
                name=clean_name,
                artifact_type=clean_type,
                description=sanitize_text(payload.description, 512),
                default_env=payload.default_env,
            )
        except sqlite3.IntegrityError as exc:
            raise HTTPException(
                status_code=409,
                detail=f"Repository '{clean_name}' already exists.",
            ) from exc

    # ---- Artifacts & SBOMs ----

    @app.get("/api/v1/artifacts", tags=["Artifacts & SBOMs"])
    def list_artifacts(
        repository: str | None = Query(default=None),
        environment: str | None = Query(default=None),
    ) -> dict[str, Any]:
        items = db.list_artifacts(repository=repository, environment=environment)
        return {"count": len(items), "items": items}

    @app.post("/api/v1/artifacts", status_code=201, tags=["Artifacts & SBOMs"])
    def publish_artifact(payload: ArtifactPublishRequest) -> dict[str, Any]:
        try:
            repo_name = validate_identifier(payload.repository, "repository")
            art_name = validate_identifier(payload.name, "artifact name")
            art_version = validate_identifier(payload.version, "version")
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        # Decode raw payload bytes
        if payload.content_base64 is not None:
            try:
                raw_bytes = base64.b64decode(payload.content_base64, validate=True)
            except (binascii.Error, ValueError) as exc:
                raise HTTPException(
                    status_code=422, detail=f"Invalid base64 artifact payload: {exc}"
                ) from exc
        elif payload.content_text is not None:
            raw_bytes = payload.content_text.encode("utf-8")
        else:
            raise HTTPException(
                status_code=422,
                detail="Either 'content_base64' or 'content_text' must be provided.",
            )

        if len(raw_bytes) > cfg.max_blob_size_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"Artifact payload exceeds max size ({cfg.max_blob_size_bytes} bytes).",
            )

        # Verify SHA-256 digest and persist in content-addressable storage
        try:
            verified_digest, size_bytes = blobs.put_blob(
                raw_bytes, expected_digest=payload.digest
            )
        except DigestFormatError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except DigestMismatchError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        # Parse CycloneDX or SPDX SBOM if attached
        try:
            parsed_sbom = parse_sbom_payload(payload.sbom)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        try:
            artifact = db.publish_artifact(
                repository_name=repo_name,
                name=art_name,
                version=art_version,
                digest=verified_digest,
                size_bytes=size_bytes,
                media_type=sanitize_text(payload.media_type, 128),
                environment=payload.environment,
                parsed_sbom=parsed_sbom,
                sbom_raw=payload.sbom,
                provenance=payload.provenance,
            )
            return artifact
        except sqlite3.IntegrityError as exc:
            raise HTTPException(
                status_code=409,
                detail=f"Artifact '{repo_name}/{art_name}:{art_version}' already exists.",
            ) from exc

    @app.get("/api/v1/artifacts/{artifact_id}", tags=["Artifacts & SBOMs"])
    def get_artifact(artifact_id: int) -> dict[str, Any]:
        try:
            art = db.get_artifact(artifact_id)
            art["blob_verified"] = blobs.has_blob(art["digest"])
            return art
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/api/v1/artifacts/{artifact_id}/sbom", tags=["Artifacts & SBOMs"])
    def get_artifact_sbom(artifact_id: int) -> dict[str, Any]:
        try:
            return db.get_artifact_sbom_details(artifact_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/api/v1/artifacts/{artifact_id}/blob", tags=["Artifacts & SBOMs"])
    def download_artifact_blob(artifact_id: int) -> Response:
        try:
            art = db.get_artifact(artifact_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

        try:
            data = blobs.get_blob(art["digest"], verify_on_read=True)
        except (BlobNotFoundError, DigestMismatchError) as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

        return Response(
            content=data,
            media_type=art.get("media_type") or "application/octet-stream",
            headers={
                "X-Content-Digest": art["digest"],
                "Content-Disposition": f'attachment; filename="{art["name"]}-{art["version"]}.blob"',
            },
        )

    # ---- Policy Rules & Promotion Gate ----

    @app.get("/api/v1/policies", tags=["Policies & Promotions"])
    def list_policies(target_env: str | None = Query(default=None)) -> dict[str, Any]:
        items = db.list_policies(target_env=target_env)
        return {"count": len(items), "items": items}

    @app.post("/api/v1/policies", status_code=201, tags=["Policies & Promotions"])
    def upsert_policy(payload: PolicyRuleRequest) -> dict[str, Any]:
        try:
            clean_name = validate_identifier(payload.name, "policy name")
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        return db.upsert_policy(
            name=clean_name,
            target_env=payload.target_env,
            max_critical=payload.max_critical,
            max_high=payload.max_high,
            max_medium=payload.max_medium,
            max_cvss=payload.max_cvss,
            forbidden_licenses=[sanitize_text(lic, 64) for lic in payload.forbidden_licenses if lic],
            require_sbom=payload.require_sbom,
            disallow_unknown_license=payload.disallow_unknown_license,
            enabled=payload.enabled,
        )

    @app.post("/api/v1/promote", tags=["Policies & Promotions"])
    def promote_artifact(payload: PromoteArtifactRequest) -> dict[str, Any]:
        try:
            artifact = db.get_artifact(payload.artifact_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

        # Verify underlying CAS blob integrity before allowing promotion
        if not blobs.has_blob(artifact["digest"]):
            raise HTTPException(
                status_code=422,
                detail=f"Cannot promote artifact {payload.artifact_id}: CAS blob {artifact['digest']} failed integrity check.",
            )

        policies = db.list_policies(target_env=payload.target_env)
        evaluation = evaluate_promotion_gate(
            artifact=artifact,
            components=artifact["components"],
            vulnerabilities=artifact["vulnerabilities"],
            policies=policies,
        )

        promo_record = db.record_promotion(
            artifact_id=artifact["id"],
            source_env=artifact["environment"],
            target_env=payload.target_env,
            decision=evaluation["decision"],
            policy_id=evaluation["policy_id"],
            reasons=evaluation["reasons"],
            promoted_by=sanitize_text(payload.promoted_by, 128),
            dry_run=payload.dry_run,
        )

        updated_artifact = db.get_artifact(artifact["id"])
        return {
            "artifact_id": artifact["id"],
            "repository": artifact["repository_name"],
            "name": artifact["name"],
            "version": artifact["version"],
            "source_env": artifact["environment"],
            "target_env": payload.target_env,
            "current_environment": updated_artifact["environment"],
            "dry_run": payload.dry_run,
            "allowed": evaluation["allowed"],
            "decision": evaluation["decision"],
            "reasons": evaluation["reasons"],
            "evaluated_policies": evaluation["evaluated_policies"],
            "summary": evaluation["summary"],
            "promotion": promo_record,
        }

    @app.get("/api/v1/promotions", tags=["Policies & Promotions"])
    def list_promotions(limit: int = Query(default=50, ge=1, le=200)) -> dict[str, Any]:
        items = db.list_promotions(limit=limit)
        return {"count": len(items), "items": items}

    # ---- Global Dependency & License Search ----

    @app.get("/api/v1/search", tags=["Search"])
    def search_dependencies(
        q: str = Query(default="", description="Search package name, purl, license, or artifact"),
        license_category: str = Query(default="", description="Filter by license category"),
        license_id: str = Query(default="", description="Filter by exact SPDX license ID"),
        environment: str = Query(default="", description="Filter by artifact environment"),
    ) -> dict[str, Any]:
        items = db.search_dependencies(
            q=q,
            license_category=license_category,
            license_id=license_id,
            environment=environment,
        )
        return {"count": len(items), "query": q, "items": items}

    # ---- Audit & Admin Backup/Restore ----

    @app.get("/api/v1/audit", tags=["Audit & Admin"])
    def list_audit_events(limit: int = Query(default=100, ge=1, le=500)) -> dict[str, Any]:
        items = db.list_audit_events(limit=limit)
        return {"count": len(items), "items": items}

    @app.get("/api/v1/admin/backup", tags=["Audit & Admin"])
    def export_backup() -> dict[str, Any]:
        return db.export_backup()

    @app.post("/api/v1/admin/restore", tags=["Audit & Admin"])
    def restore_backup(snapshot: dict[str, Any]) -> dict[str, Any]:
        try:
            restored_counts = db.import_backup(snapshot)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return {"status": "restored", "restored_counts": restored_counts}

    @app.post("/api/v1/utils/sha256", tags=["Utilities"])
    def compute_digest_helper(payload: dict[str, str]) -> dict[str, Any]:
        """Helper endpoint to compute SHA-256 digest and base64 for raw text payload."""
        text = str(payload.get("content_text") or "")
        raw_bytes = text.encode("utf-8")
        return {
            "digest": compute_sha256_digest(raw_bytes),
            "content_base64": base64.b64encode(raw_bytes).decode("ascii"),
            "size_bytes": len(raw_bytes),
        }

    # ---- Web Console Static Assets ----

    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    def serve_index() -> FileResponse:
        return FileResponse(WEB_DIR / "index.html", media_type="text/html")

    @app.get("/styles.css", include_in_schema=False)
    def serve_styles() -> FileResponse:
        return FileResponse(WEB_DIR / "styles.css", media_type="text/css")

    @app.get("/app.js", include_in_schema=False)
    def serve_js() -> FileResponse:
        return FileResponse(WEB_DIR / "app.js", media_type="application/javascript")

    return app


app = create_app()


def main() -> None:
    """CLI entrypoint for `pulseregistry`."""
    cfg = Settings.from_env()
    uvicorn.run("pulseregistry.api:app", host=cfg.host, port=cfg.port, reload=False)


if __name__ == "__main__":
    main()
