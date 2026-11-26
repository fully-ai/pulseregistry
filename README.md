# PulseRegistry

[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3b82f6.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.110%2B-059669.svg)](https://fastapi.tiangolo.com/)
[![SBOM](https://img.shields.io/badge/SBOM-CycloneDX%20%7C%20SPDX-f59e0b.svg)](#6-sbom-parsing--license-intelligence)
[![Storage](https://img.shields.io/badge/Storage-SQLite%20WAL%20%2B%20CAS%20SHA--256-64748b.svg)](#4-system-architecture)

> **Self-Hosted Container, Package & CycloneDX/SPDX SBOM Artifact Registry with Vulnerability Policy Gate & Provenance UI**

---

## 1. Overview

**PulseRegistry** is a lightweight, self-hosted software supply-chain artifact and SBOM registry built for engineering teams that require cryptographic digest verification, automated CycloneDX and SPDX dependency extraction, license compliance classification, and deterministic environment promotion gates (`staging -> production`) without deploying heavyweight Java or distributed storage clusters.

---

## 2. Key Features

- **Content-Addressable SHA-256 Blob Engine**: Every published artifact payload is hashed and verified against its declared `sha256:<hex>` digest on upload and download. Tampered payloads are deterministically rejected with `422 Unprocessable Entity`.
- **Dual-Standard SBOM Parser**: Native support for **CycloneDX (v1.4 / v1.5 / v1.6)** and **SPDX (v2.2 / v2.3)** JSON documents with automatic component normalization, `purl` generation, and embedded vulnerability extraction.
- **Automated License Compliance Classifier**: Classifies SPDX license expressions into `permissive`, `weak-copyleft`, `strong-copyleft`, `restricted`, or `unknown` tiers.
- **Deterministic Vulnerability & License Policy Gate**: Blocks or approves artifact promotions (`dev -> staging -> production`) based on configurable CVE severity thresholds (`CRITICAL`, `HIGH`, `MEDIUM`), maximum CVSS scores, mandatory SBOM presence, and forbidden license lists (e.g., `GPL-3.0-only`, `AGPL-3.0-only`).
- **Global Transitive Dependency Search**: Instantly locate every container image, Python wheel, npm tarball, or binary across your entire registry that depends on a compromised library version (e.g. `openssl`, `log4j`, `xz`).
- **PulseRegistry Supply-Chain Web Console**: Built-in Emerald/Amber/Slate security dashboard with Dark/Light themes, interactive Artifact & SBOM Publisher, Dependency & License Explorer, Policy Gate Simulator, and live Audit Ledger.
- **Zero-External-DB Footprint**: Powered by SQLite3 in `WAL` mode with automatic migrations, foreign keys, sliding-window rate limiting, PBKDF2-HMAC-SHA256 scoped token authentication, and atomic JSON backup/restore.

---

## 3. Why PulseRegistry?

| Capability | Traditional Blob Registries | Enterprise Artifact Suites | **PulseRegistry** |
| :--- | :--- | :--- | :--- |
| SHA-256 Content-Addressable Verification | Yes | Yes | **Yes (Built-in CAS)** |
| Native CycloneDX & SPDX Indexing | External plugins required | Heavyweight add-on | **First-class on Publish** |
| Promotion Gate (`staging -> production`) | Manual scripts | Complex external OPA setups | **Built-in Policy Engine + Simulator** |
| License Tier Classification | No | Paid enterprise tier | **Automatic SPDX Classification** |
| Deployment Footprint | Go binary + Redis + Postgres | 8+ GB RAM / JVM + Postgres | **Single Python Process + SQLite WAL** |

---

## 4. System Architecture

```mermaid
flowchart LR
    subgraph ClientLayer["CI/CD Pipelines & Security Engineers"]
        CLI["CI/CD Publisher / curl"]
        UI["PulseRegistry Web Console"]
    end

    subgraph SecurityLayer["Security & Middleware"]
        RL["Sliding-Window Rate Limiter"]
        AUTH["PBKDF2-HMAC-SHA256 Token Auth"]
    end

    subgraph CoreEngine["PulseRegistry FastAPI Core"]
        API["REST API (/api/v1/*)"]
        CAS["SHA-256 Blob Store (blobs.py)"]
        SBOM["CycloneDX / SPDX Parser (sbom.py)"]
        GATE["Promotion Policy Gate Evaluator"]
    end

    subgraph Persistence["Transactional Persistence"]
        DB[("SQLite3 WAL Database")]
        FS[("CAS Filesystem Blobs")]
    end

    CLI --> RL --> AUTH --> API
    UI --> RL --> API
    API --> CAS --> FS
    API --> SBOM --> DB
    API --> GATE --> DB
```

---

## 5. Project Structure

```text
pulseregistry/
├── .github/workflows/ci.yml      # GitHub Actions CI pipeline (Python 3.12 + pytest)
├── Dockerfile                    # Production container image definition
├── docker-compose.yml            # Single-command compose deployment with persistent volumes
├── pyproject.toml                # PEP 621 package metadata, dependencies & CLI entrypoint
├── PROJECT_PLAN.md               # Architectural blueprint & design specifications
├── CHANGELOG.md                  # Release notes following Keep a Changelog
├── LICENSE                       # MIT License
├── .env.example                  # Sample environment configuration
├── pulseregistry/
│   ├── __init__.py               # Package version export
│   ├── config.py                 # Environment configuration & path settings
│   ├── db.py                     # SQLite WAL engine, migrations, search & backup/restore
│   ├── blobs.py                  # Content-addressable SHA-256 blob storage engine
│   ├── sbom.py                   # CycloneDX/SPDX parser, license classifier & policy evaluator
│   ├── security.py               # PBKDF2 token verification, rate limiting & sanitization
│   ├── api.py                    # FastAPI application, REST endpoints & demo data seeding
│   └── web/
│       ├── index.html            # Supply-Chain Console structure
│       ├── styles.css            # Emerald/Amber/Slate design system (Dark & Light themes)
│       └── app.js                # Interactive frontend wired to FastAPI endpoints
└── tests/
    └── test_pulseregistry.py     # Comprehensive pytest test suite
```

---

## 6. SBOM Parsing & License Intelligence

PulseRegistry inspects attached SBOM documents during `POST /api/v1/artifacts` and supports both major industry formats:

1. **CycloneDX (`bomFormat: "CycloneDX"`)**:
   - Extracts `components[]` (`name`, `version`, `purl`, `licenses`, `supplier`, `scope`).
   - Extracts top-level `vulnerabilities[]` (`id`, `ratings[].severity`, `ratings[].score`, `affects[]`, `recommendation`).
2. **SPDX (`spdxVersion: "SPDX-2.3"`)**:
   - Extracts `packages[]` (`name`, `versionInfo`, `licenseConcluded`, `licenseDeclared`, `supplier`, `externalRefs` for `purl`).
   - Extracts security advisories or inline vulnerability extensions when provided.

### License Compliance Matrix

| Category | License Identifiers | Default Production Policy |
| :--- | :--- | :--- |
| `permissive` | `MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `0BSD`, `Unlicense`, `Python-2.0` | Allowed |
| `weak-copyleft` | `LGPL-2.1-only`, `LGPL-3.0-only`, `MPL-2.0`, `EPL-2.0`, `CDDL-1.0` | Allowed (Configurable) |
| `strong-copyleft` | `GPL-2.0-only`, `GPL-3.0-only`, `GPL-3.0-or-later`, `AGPL-3.0-only`, `AGPL-3.0-or-later` | **Blocked in Strict Policies** |
| `restricted` | `SSPL-1.0`, `BUSL-1.1`, `Proprietary`, `Commons-Clause` | **Blocked** |
| `unknown` | `NOASSERTION`, `NONE`, unrecognized custom strings | Configurable (`disallow_unknown_license`) |

---

## 7. Vulnerability & License Policy Gate

When an artifact is submitted for promotion via `POST /api/v1/promote`, `evaluate_promotion_gate()` runs a deterministic multi-stage evaluation against all active policies matching `target_env`:

1. **SBOM Presence Check**: Verifies whether the artifact includes a parsed SBOM (`require_sbom=True`).
2. **CVE Severity Ceilings**: Counts `CRITICAL`, `HIGH`, and `MEDIUM` vulnerabilities and compares them against `max_critical`, `max_high`, and `max_medium`.
3. **Maximum CVSS Score Ceiling**: Compares the highest vulnerability CVSS score against `max_cvss`.
4. **Forbidden License Gate**: Rejects promotion if any component uses an explicitly forbidden SPDX license ID or belongs to a forbidden license category (such as `strong-copyleft` or `restricted`).
5. **Unknown License Gate**: Optionally blocks components lacking a valid SPDX license assertion (`disallow_unknown_license=True`).

Every evaluation produces a structured decision (`ALLOWED` or `BLOCKED`), detailed violation reasons, and an immutable record in both the `promotions` table and the `audit_events` ledger.

---

## 8. Quick Start (Local Python)

### Prerequisites
- Python `3.10` or newer

### Installation

```bash
git clone https://github.com/fully-ai/pulseregistry.git
cd pulseregistry
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

### Run the Server

```bash
pulseregistry
# Or directly with uvicorn:
uvicorn pulseregistry.api:app --host 0.0.0.0 --port 8090 --reload
```

Open **`http://localhost:8090`** in your browser to launch the **PulseRegistry Artifact & SBOM Supply-Chain Console**.

---

## 9. Docker & Docker Compose Deployment

### Using Docker Compose

```bash
docker compose up --build -d
```

### Using Docker Directly

```bash
docker build -t pulseregistry:0.1.0 .
docker run -d \
  --name pulseregistry \
  -p 8090:8090 \
  -v pulseregistry_data:/data \
  -e PULSEREGISTRY_DB_PATH=/data/pulseregistry.db \
  -e PULSEREGISTRY_BLOB_DIR=/data/blobs \
  pulseregistry:0.1.0
```

---

## 10. Configuration & Environment Variables

Copy `.env.example` to `.env` or export environment variables directly:

| Variable | Default | Description |
| :--- | :--- | :--- |
| `PULSEREGISTRY_DB_PATH` | `./data/pulseregistry.db` | Path to the SQLite3 WAL database file |
| `PULSEREGISTRY_BLOB_DIR` | `./data/blobs` | Root directory for content-addressable SHA-256 blobs |
| `PULSEREGISTRY_API_TOKEN` | `""` (open in dev/UI mode) | Optional write token required for mutating requests via `X-Registry-Token` or `Bearer` |
| `PULSEREGISTRY_RATE_LIMIT` | `180` | Max requests per client IP within the rate-limit window |
| `PULSEREGISTRY_RATE_WINDOW` | `60` | Sliding rate-limit window duration in seconds |
| `PULSEREGISTRY_SEED_DEMO` | `true` | Automatically populate realistic repositories, SBOMs, CVEs, and policies on first boot |
| `PULSEREGISTRY_HOST` | `0.0.0.0` | Bind host for the CLI runner |
| `PULSEREGISTRY_PORT` | `8090` | Bind port for the CLI runner |

---

## 11. REST API Reference

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/healthz` | Liveness, database WAL health, and schema migration version |
| `GET` | `/metrics` | Prometheus-formatted metrics and JSON supply-chain summary |
| `GET` | `/api/v1/overview` | Aggregated supply-chain KPIs, vulnerability distribution, and recent activity |
| `GET` | `/api/v1/repositories` | List all artifact repositories with artifact counts |
| `POST` | `/api/v1/repositories` | Create a new container, package, or binary repository |
| `GET` | `/api/v1/artifacts` | List published artifacts (filterable by `repository`, `environment`) |
| `POST` | `/api/v1/artifacts` | Publish an artifact with SHA-256 digest verification and attached CycloneDX/SPDX SBOM |
| `GET` | `/api/v1/artifacts/{id}` | Retrieve full artifact metadata, provenance, and promotion history |
| `GET` | `/api/v1/artifacts/{id}/sbom` | Retrieve normalized SBOM dependency graph, license breakdown, and CVEs |
| `GET` | `/api/v1/artifacts/{id}/blob` | Download raw verified content-addressable blob payload |
| `GET` | `/api/v1/policies` | List vulnerability & license promotion policy gates |
| `POST` | `/api/v1/policies` | Create or update a promotion policy rule |
| `POST` | `/api/v1/promote` | Evaluate an artifact against active policy gates and promote (`dry_run` supported) |
| `GET` | `/api/v1/promotions` | List historical promotion gate evaluations and decisions |
| `GET` | `/api/v1/search` | Search dependencies across all SBOMs by package name, `purl`, license, or CVE |
| `GET` | `/api/v1/audit` | Retrieve tamper-evident operational audit log events |
| `GET` | `/api/v1/admin/backup` | Export an atomic JSON snapshot of all database tables |
| `POST` | `/api/v1/admin/restore` | Restore registry state atomically from a backup snapshot |

---

## 12. End-to-End API Usage Examples

### Create a Repository

```bash
curl -s -X POST http://localhost:8090/api/v1/repositories \
  -H "Content-Type: application/json" \
  -d '{
    "name": "core-platform/payments-api",
    "artifact_type": "oci-container",
    "description": "PCI-DSS Payments Microservice Container Images",
    "default_env": "staging"
  }'
```

### Publish an Artifact with SHA-256 Verification & CycloneDX SBOM

```bash
PAYLOAD_B64=$(printf "payments-api-v2.4.0-layer-tarball" | base64 -w0)
DIGEST="sha256:$(printf "payments-api-v2.4.0-layer-tarball" | sha256sum | cut -d' ' -f1)"

curl -s -X POST http://localhost:8090/api/v1/artifacts \
  -H "Content-Type: application/json" \
  -d "{
    \"repository\": \"core-platform/payments-api\",
    \"name\": \"payments-api\",
    \"version\": \"2.4.0\",
    \"digest\": \"${DIGEST}\",
    \"content_base64\": \"${PAYLOAD_B64}\",
    \"media_type\": \"application/vnd.oci.image.layer.v1.tar+gzip\",
    \"environment\": \"staging\",
    \"provenance\": {
      \"builder\": \"github-actions/slsa-verifier@v2\",
      \"commit_sha\": \"9f81c3a40b12e479c2d111a0844e8211a79c3f11\",
      \"slsa_level\": 3,
      \"signed_by\": \"cosign-keyless@fulcio.sigstore.dev\"
    },
    \"sbom\": {
      \"bomFormat\": \"CycloneDX\",
      \"specVersion\": \"1.5\",
      \"components\": [
        {
          \"name\": \"fastapi\",
          \"version\": \"0.115.0\",
          \"purl\": \"pkg:pypi/fastapi@0.115.0\",
          \"licenses\": [{\"license\": {\"id\": \"MIT\"}}]
        },
        {
          \"name\": \"cryptography\",
          \"version\": \"43.0.1\",
          \"purl\": \"pkg:pypi/cryptography@43.0.1\",
          \"licenses\": [{\"license\": {\"id\": \"Apache-2.0\"}}]
        }
      ],
      \"vulnerabilities\": []
    }
  }"
```

### Promote Artifact from `staging` to `production`

```bash
curl -s -X POST http://localhost:8090/api/v1/promote \
  -H "Content-Type: application/json" \
  -d '{
    "artifact_id": 1,
    "target_env": "production",
    "promoted_by": "release-bot@fully-ai.dev",
    "dry_run": false
  }'
```

---

## 13. PulseRegistry Supply-Chain Web Console

The embedded Web Console (`pulseregistry/web/`) provides six purpose-built views:

1. **Supply-Chain Overview**: Real-time metric cards (Total Artifacts, Indexed SBOM Components, Active CVEs, Policy Gate Pass Rate), vulnerability severity distribution bars, license compliance breakdown, and recent promotion decisions.
2. **Repositories & Artifacts**: Filterable catalog of all OCI images, Python wheels, npm packages, and generic binaries with one-click SBOM & Provenance drawer inspection and SHA-256 digest verification badges.
3. **Publish Artifact & SBOM Wizard**: Interactive form with client-side WebCrypto SHA-256 digest calculation, preset CycloneDX (Clean vs Vulnerable/Copyleft) and SPDX payload templates, and provenance metadata fields.
4. **Dependency & License Explorer**: Instant search across every transitive package (`purl`, package name, license ID, or CVE severity) across all artifacts.
5. **Policy Gate & Promotion Simulator**: Configure `staging` and `production` policy thresholds (`max_critical`, `max_high`, `max_cvss`, `forbidden_licenses`) and run Dry-Run simulations or live promotions with detailed pass/fail explanations.
6. **Audit & Backup Ledger**: Live chronological audit trail plus one-click JSON registry snapshot export.

---

## 14. Security Model

- **Cryptographic Digest Integrity**: `BlobStore.put_blob()` computes `hashlib.sha256(data).hexdigest()` before writing to a temporary file and atomically moving it into `blobs/sha256/<prefix>/<digest>`. Any mismatch between the declared digest and actual payload bytes raises a `DigestMismatchError`.
- **PBKDF2-HMAC-SHA256 Token Authentication**: Registry tokens are hashed with 200,000 iterations of `PBKDF2-HMAC-SHA256` and compared using `hmac.compare_digest` to prevent timing side-channel attacks.
- **Sliding-Window Rate Limiting**: Per-client request timestamps are tracked in memory with automatic pruning and HTTP `429 Too Many Requests` responses when limits are exceeded.
- **Strict Input Sanitization**: Control characters and path traversal sequences are stripped or rejected before reaching filesystem or SQL layers.

---

## 15. Backup, Restore & Disaster Recovery

Create an atomic JSON backup of all repositories, artifacts, SBOM components, vulnerabilities, policies, promotions, and audit logs:

```bash
curl -s http://localhost:8090/api/v1/admin/backup > pulseregistry-backup.json
```

Restore a backup snapshot into a fresh or existing instance:

```bash
curl -s -X POST http://localhost:8090/api/v1/admin/restore \
  -H "Content-Type: application/json" \
  -d @pulseregistry-backup.json
```

---

## 16. Observability & Prometheus Metrics

Query `/metrics?format=prometheus` for Prometheus scraping or `/metrics` for structured JSON telemetry:

- `pulseregistry_repositories_total`
- `pulseregistry_artifacts_total`
- `pulseregistry_sbom_components_total`
- `pulseregistry_vulnerabilities_total{severity="CRITICAL|HIGH|MEDIUM|LOW"}`
- `pulseregistry_promotions_total{decision="ALLOWED|BLOCKED"}`
- `pulseregistry_blob_storage_bytes`

---

## 17. Testing & Quality Assurance

Run the full automated test suite with `pytest`:

```bash
pytest -v
```

The test suite verifies:
1. SQLite WAL initialization & schema migrations.
2. Content-addressable SHA-256 blob storage and digest mismatch rejection (`422`).
3. CycloneDX 1.5 SBOM component, license, and CVE parsing.
4. SPDX 2.3 SBOM package and `purl` extraction.
5. License compliance classification (`permissive`, `weak-copyleft`, `strong-copyleft`, `restricted`, `unknown`).
6. Promotion policy gate blocking artifacts with `CRITICAL` CVEs or forbidden `GPL-3.0-only` / `AGPL-3.0-only` licenses.
7. Promotion policy gate approving clean artifacts (`staging -> production`).
8. Dry-run promotion simulation without mutating artifact environment state.
9. Cross-artifact transitive dependency and license search (`/api/v1/search`).
10. Scoped PBKDF2-HMAC-SHA256 token authentication and sliding-window rate limiting (`401` and `429`).
11. Atomic database backup and full state restore (`/api/v1/admin/backup` & `/api/v1/admin/restore`).
12. Web Console HTML, CSS, JavaScript, `/healthz`, and `/metrics` endpoints.

---

## 18. Troubleshooting

| Symptom | Cause | Resolution |
| :--- | :--- | :--- |
| `422 Digest mismatch` when publishing | Declared `sha256:<hex>` does not match raw decoded bytes of `content_base64` | Use the Web Console's **Auto-Compute SHA-256** button or calculate `sha256sum` over the exact raw payload bytes before base64 encoding |
| `401 Unauthorized` on POST routes | `PULSEREGISTRY_API_TOKEN` is set in the environment | Include `-H "X-Registry-Token: <token>"` or `-H "Authorization: Bearer <token>"` |
| `429 Too Many Requests` | Sliding-window rate limit exceeded | Increase `PULSEREGISTRY_RATE_LIMIT` or wait for `PULSEREGISTRY_RATE_WINDOW` seconds |

---

## 19. Roadmap

- [x] **v0.1.0**: Content-addressable SHA-256 blob storage, CycloneDX & SPDX SBOM ingestion, license classifier, CVE/license policy gates, SQLite WAL engine, backup/restore, and Supply-Chain Web Console.
- [ ] **v0.2.0**: OCI Distribution Spec v1.1 `/v2/` push/pull protocol compatibility layer.
- [ ] **v0.3.0**: In-toto / DSSE attestation signature verification via Sigstore Rekor transparency log lookup.
- [ ] **v0.4.0**: Webhook notifications for blocked production promotions (Slack, PagerDuty, Microsoft Teams).

---

## 20. License & Credits

Released under the [MIT License](LICENSE). Built as part of the **Fully-AI** open-source supply-chain and developer infrastructure ecosystem.
