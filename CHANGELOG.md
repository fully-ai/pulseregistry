# Changelog

All notable changes to **PulseRegistry** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-11-26

### Added
- **Content-Addressable SHA-256 Blob Engine (`pulseregistry/blobs.py`)**: Verified `sha256:<hex>` storage and retrieval with deterministic digest mismatch rejection.
- **CycloneDX & SPDX SBOM Engine (`pulseregistry/sbom.py`)**: Dependency tree parser, `purl` normalizer, SPDX license compliance classifier (`permissive`, `weak-copyleft`, `strong-copyleft`, `restricted`, `unknown`), and promotion policy gate evaluator (`evaluate_promotion_gate`).
- **SQLite3 WAL Persistence (`pulseregistry/db.py`)**: Schema migrations, foreign-key integrity, indexed search across `repositories`, `artifacts`, `sbom_components`, `vulnerabilities`, `policy_rules`, `promotions`, and `audit_events`, plus atomic JSON backup and restore.
- **Security Middleware (`pulseregistry/security.py`)**: PBKDF2-HMAC-SHA256 token hashing and verification, sliding-window rate limiter, and input sanitization.
- **FastAPI REST Service (`pulseregistry/api.py`)**: Full REST API (`/healthz`, `/metrics`, `/api/v1/overview`, `/api/v1/repositories`, `/api/v1/artifacts`, `/api/v1/artifacts/{id}/sbom`, `/api/v1/policies`, `/api/v1/promote`, `/api/v1/search`, `/api/v1/audit`, `/api/v1/admin/backup`, `/api/v1/admin/restore`) with realistic default supply-chain demo seeding.
- **PulseRegistry Supply-Chain Web Console (`pulseregistry/web/`)**: Custom Emerald/Amber/Slate themed UI with Dark/Light mode toggle, Supply-Chain Overview, Repositories & Artifacts inspector, Publish Artifact & SBOM Wizard with live SHA-256 hashing, Dependency & License Explorer, Policy Gate & Promotion Simulator, and Audit Ledger.
- **Comprehensive Test Suite (`tests/test_pulseregistry.py`)**: 16 automated `pytest` tests verifying migrations, digest checks, CycloneDX/SPDX parsing, policy gates, search, security controls, backup/restore, and UI rendering.
