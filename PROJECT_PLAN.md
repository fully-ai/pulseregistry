# PulseRegistry — Project Plan & Architectural Blueprint

## 1. Executive Summary
**PulseRegistry** (`v0.1.0`) is a self-hosted container, package, and CycloneDX/SPDX Software Bill of Materials (SBOM) artifact registry with built-in vulnerability policy gates, license compliance classifiers, content-addressable SHA-256 blob storage, and an interactive supply-chain provenance web console.

## 2. Core Objectives
1. **Cryptographic Content-Addressable Storage**: Guarantee artifact integrity by enforcing `sha256:<hex>` digest verification on every upload and read operation.
2. **Universal SBOM Ingestion (CycloneDX & SPDX)**: Automatically extract dependency graphs, Package URLs (`purl`), licenses, and CVE vulnerability disclosures from attached SBOM payloads.
3. **License Compliance Classification**: Categorize SPDX license identifiers into `permissive`, `weak-copyleft`, `strong-copyleft`, `restricted`, or `unknown` tiers.
4. **Deterministic Promotion Policy Gates**: Evaluate artifacts against active CVE severity ceilings and forbidden license rules before permitting promotion across environments (`dev -> staging -> production`).
5. **Zero-Dependency Relational Persistence**: Run on SQLite3 in Write-Ahead Logging (`WAL`) mode with automatic schema migrations, foreign key enforcement, transactional safety, and one-call atomic JSON backup/restore.
6. **Interactive Supply-Chain Console**: Provide a responsive, dark/light-themed web console connected directly to the FastAPI backend.

## 3. Architecture & Module Breakdown
| Module | Responsibility |
| :--- | :--- |
| `pulseregistry/__init__.py` | Package version and metadata exports |
| `pulseregistry/config.py` | Environment-driven configuration (`Settings`), paths, rate limits, and seed behavior |
| `pulseregistry/db.py` | SQLite3 WAL engine, migrations, CRUD operations, search queries, and atomic JSON backup/restore |
| `pulseregistry/blobs.py` | Content-addressable SHA-256 blob store (`blobs/sha256/<prefix>/<digest>`) with strict digest verification |
| `pulseregistry/sbom.py` | CycloneDX 1.4/1.5 & SPDX 2.3 parser, license classifier, and `evaluate_promotion_gate` policy engine |
| `pulseregistry/security.py` | PBKDF2-HMAC-SHA256 token hashing, scoped authentication middleware, sliding-window rate limiter, and input sanitizer |
| `pulseregistry/api.py` | FastAPI application, REST endpoints, Prometheus-compatible metrics, demo seeding, and static UI serving |
| `pulseregistry/web/` | PulseRegistry Artifact & SBOM Supply-Chain Console (`index.html`, `styles.css`, `app.js`) |
| `tests/test_pulseregistry.py` | Comprehensive `pytest` test suite covering database migrations, digest checks, SBOM parsing, policy gates, search, security, and UI |

## 4. Database Schema (`SQLite3 WAL`)
- `schema_migrations`: Tracks applied migration versions and timestamps.
- `repositories`: Logical namespaces (`name`, `artifact_type`, `description`, `default_env`, `created_at`).
- `artifacts`: Published immutable artifacts (`repo_id`, `name`, `version`, `digest`, `size_bytes`, `media_type`, `environment`, `sbom_format`, `sbom_raw`, `provenance_json`, `created_at`).
- `sbom_components`: Normalized dependencies extracted from artifact SBOMs (`artifact_id`, `name`, `version`, `purl`, `license_id`, `license_category`, `supplier`, `direct_dependency`).
- `vulnerabilities`: Normalized CVEs associated with an artifact (`artifact_id`, `cve_id`, `component_name`, `severity`, `cvss_score`, `fixed_version`, `description`).
- `policy_rules`: Configurable promotion gates (`name`, `target_env`, `max_critical`, `max_high`, `max_medium`, `max_cvss`, `forbidden_licenses`, `require_sbom`, `require_disallow_unknown_license`, `enabled`).
- `promotions`: Immutable ledger of promotion attempts (`artifact_id`, `source_env`, `target_env`, `decision`, `policy_id`, `reasons_json`, `promoted_by`, `created_at`).
- `audit_events`: Tamper-evident operational audit log (`event_type`, `actor`, `resource`, `details_json`, `created_at`).

## 5. Verification Strategy
- At least 15 automated tests in `tests/test_pulseregistry.py` executed via `pytest -v`.
- End-to-end verification of every REST route and web UI asset.
