"""SQLite3 WAL persistence engine with migrations, transactions, search, and atomic backup/restore."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from pulseregistry.sbom import ParsedSBOM


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


MIGRATIONS: list[tuple[int, str, str]] = [
    (
        1,
        "001_initial_schema",
        """
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            applied_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS repositories (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            artifact_type TEXT NOT NULL DEFAULT 'oci-container',
            description TEXT NOT NULL DEFAULT '',
            default_env TEXT NOT NULL DEFAULT 'staging',
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS artifacts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            repo_id INTEGER NOT NULL,
            name TEXT NOT NULL,
            version TEXT NOT NULL,
            digest TEXT NOT NULL,
            size_bytes INTEGER NOT NULL DEFAULT 0,
            media_type TEXT NOT NULL DEFAULT 'application/vnd.oci.image.layer.v1.tar+gzip',
            environment TEXT NOT NULL DEFAULT 'staging',
            sbom_format TEXT NOT NULL DEFAULT 'none',
            sbom_raw TEXT NOT NULL DEFAULT '{}',
            provenance_json TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL,
            FOREIGN KEY (repo_id) REFERENCES repositories(id) ON DELETE CASCADE,
            UNIQUE (repo_id, name, version)
        );

        CREATE TABLE IF NOT EXISTS sbom_components (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            artifact_id INTEGER NOT NULL,
            name TEXT NOT NULL,
            version TEXT NOT NULL,
            purl TEXT NOT NULL,
            license_id TEXT NOT NULL,
            license_category TEXT NOT NULL,
            supplier TEXT NOT NULL DEFAULT 'unspecified',
            direct_dependency INTEGER NOT NULL DEFAULT 1,
            FOREIGN KEY (artifact_id) REFERENCES artifacts(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS vulnerabilities (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            artifact_id INTEGER NOT NULL,
            cve_id TEXT NOT NULL,
            component_name TEXT NOT NULL,
            severity TEXT NOT NULL,
            cvss_score REAL NOT NULL DEFAULT 0.0,
            fixed_version TEXT NOT NULL DEFAULT '',
            description TEXT NOT NULL DEFAULT '',
            FOREIGN KEY (artifact_id) REFERENCES artifacts(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS policy_rules (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            target_env TEXT NOT NULL DEFAULT 'production',
            max_critical INTEGER NOT NULL DEFAULT 0,
            max_high INTEGER NOT NULL DEFAULT 0,
            max_medium INTEGER NOT NULL DEFAULT 5,
            max_cvss REAL NOT NULL DEFAULT 6.9,
            forbidden_licenses TEXT NOT NULL DEFAULT '["GPL-3.0-only","AGPL-3.0-only","SSPL-1.0","strong-copyleft","restricted"]',
            require_sbom INTEGER NOT NULL DEFAULT 1,
            disallow_unknown_license INTEGER NOT NULL DEFAULT 0,
            enabled INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS promotions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            artifact_id INTEGER NOT NULL,
            source_env TEXT NOT NULL,
            target_env TEXT NOT NULL,
            decision TEXT NOT NULL,
            policy_id INTEGER,
            reasons_json TEXT NOT NULL DEFAULT '[]',
            promoted_by TEXT NOT NULL DEFAULT 'system',
            dry_run INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            FOREIGN KEY (artifact_id) REFERENCES artifacts(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS audit_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_type TEXT NOT NULL,
            actor TEXT NOT NULL,
            resource TEXT NOT NULL,
            details_json TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL
        );
        """,
    ),
    (
        2,
        "002_performance_indexes",
        """
        CREATE INDEX IF NOT EXISTS idx_artifacts_repo_env ON artifacts(repo_id, environment);
        CREATE INDEX IF NOT EXISTS idx_artifacts_digest ON artifacts(digest);
        CREATE INDEX IF NOT EXISTS idx_sbom_components_artifact ON sbom_components(artifact_id);
        CREATE INDEX IF NOT EXISTS idx_sbom_components_name ON sbom_components(name);
        CREATE INDEX IF NOT EXISTS idx_sbom_components_license ON sbom_components(license_category, license_id);
        CREATE INDEX IF NOT EXISTS idx_vulnerabilities_artifact ON vulnerabilities(artifact_id);
        CREATE INDEX IF NOT EXISTS idx_vulnerabilities_severity ON vulnerabilities(severity);
        CREATE INDEX IF NOT EXISTS idx_promotions_artifact ON promotions(artifact_id);
        CREATE INDEX IF NOT EXISTS idx_audit_events_created ON audit_events(created_at DESC);
        """,
    ),
]


class Database:
    """SQLite3 WAL relational persistence layer for PulseRegistry."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path).resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.run_migrations()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        conn = self._connect()
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def run_migrations(self) -> list[int]:
        """Apply any pending SQLite schema migrations atomically."""
        applied_versions: list[int] = []
        with self.transaction() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version INTEGER PRIMARY KEY,
                    name TEXT NOT NULL,
                    applied_at TEXT NOT NULL
                );
                """
            )
            existing = {
                int(row["version"])
                for row in conn.execute("SELECT version FROM schema_migrations").fetchall()
            }
            for version, name, sql in MIGRATIONS:
                if version not in existing:
                    conn.executescript(sql)
                    conn.execute(
                        "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)",
                        (version, name, utc_now_iso()),
                    )
                    applied_versions.append(version)
        return applied_versions

    def health_status(self) -> dict[str, Any]:
        """Return database WAL status and migration state."""
        with self.transaction() as conn:
            journal_mode = str(conn.execute("PRAGMA journal_mode;").fetchone()[0]).upper()
            fk_enabled = bool(conn.execute("PRAGMA foreign_keys;").fetchone()[0])
            migrations = [
                dict(row)
                for row in conn.execute(
                    "SELECT version, name, applied_at FROM schema_migrations ORDER BY version ASC"
                ).fetchall()
            ]
        return {
            "status": "healthy",
            "journal_mode": journal_mode,
            "foreign_keys": fk_enabled,
            "schema_version": migrations[-1]["version"] if migrations else 0,
            "migrations": migrations,
        }

    def record_audit(
        self,
        conn: sqlite3.Connection,
        *,
        event_type: str,
        actor: str,
        resource: str,
        details: dict[str, Any],
    ) -> int:
        cur = conn.execute(
            """
            INSERT INTO audit_events (event_type, actor, resource, details_json, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (event_type, actor, resource, json.dumps(details, sort_keys=True), utc_now_iso()),
        )
        return int(cur.lastrowid)

    # ---- Repositories ----

    def create_repository(
        self,
        *,
        name: str,
        artifact_type: str = "oci-container",
        description: str = "",
        default_env: str = "staging",
        actor: str = "api",
    ) -> dict[str, Any]:
        now = utc_now_iso()
        with self.transaction() as conn:
            cur = conn.execute(
                """
                INSERT INTO repositories (name, artifact_type, description, default_env, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (name, artifact_type, description, default_env, now),
            )
            repo_id = int(cur.lastrowid)
            self.record_audit(
                conn,
                event_type="repository.created",
                actor=actor,
                resource=f"repo:{name}",
                details={"repo_id": repo_id, "artifact_type": artifact_type, "default_env": default_env},
            )
            row = conn.execute("SELECT * FROM repositories WHERE id = ?", (repo_id,)).fetchone()
            return dict(row)

    def get_or_create_repository(
        self,
        *,
        name: str,
        artifact_type: str = "oci-container",
        description: str = "",
        default_env: str = "staging",
    ) -> dict[str, Any]:
        with self.transaction() as conn:
            row = conn.execute("SELECT * FROM repositories WHERE name = ?", (name,)).fetchone()
            if row:
                return dict(row)
        return self.create_repository(
            name=name,
            artifact_type=artifact_type,
            description=description,
            default_env=default_env,
        )

    def list_repositories(self) -> list[dict[str, Any]]:
        with self.transaction() as conn:
            rows = conn.execute(
                """
                SELECT
                    r.*,
                    COUNT(a.id) AS artifact_count,
                    SUM(CASE WHEN a.environment = 'production' THEN 1 ELSE 0 END) AS production_count,
                    SUM(CASE WHEN a.environment = 'staging' THEN 1 ELSE 0 END) AS staging_count
                FROM repositories r
                LEFT JOIN artifacts a ON a.repo_id = r.id
                GROUP BY r.id
                ORDER BY r.name ASC
                """
            ).fetchall()
            result = []
            for r in rows:
                d = dict(r)
                d["artifact_count"] = int(d.get("artifact_count") or 0)
                d["production_count"] = int(d.get("production_count") or 0)
                d["staging_count"] = int(d.get("staging_count") or 0)
                result.append(d)
            return result

    # ---- Artifacts & SBOMs ----

    def publish_artifact(
        self,
        *,
        repository_name: str,
        name: str,
        version: str,
        digest: str,
        size_bytes: int,
        media_type: str,
        environment: str,
        parsed_sbom: ParsedSBOM,
        sbom_raw: dict[str, Any] | None,
        provenance: dict[str, Any] | None,
        actor: str = "publisher",
    ) -> dict[str, Any]:
        repo = self.get_or_create_repository(name=repository_name, default_env=environment)
        now = utc_now_iso()
        sbom_json = json.dumps(sbom_raw or {}, sort_keys=True)
        prov_json = json.dumps(provenance or {}, sort_keys=True)

        with self.transaction() as conn:
            cur = conn.execute(
                """
                INSERT INTO artifacts (
                    repo_id, name, version, digest, size_bytes, media_type,
                    environment, sbom_format, sbom_raw, provenance_json, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    repo["id"],
                    name,
                    version,
                    digest,
                    size_bytes,
                    media_type,
                    environment,
                    parsed_sbom.sbom_format,
                    sbom_json,
                    prov_json,
                    now,
                ),
            )
            artifact_id = int(cur.lastrowid)

            for comp in parsed_sbom.components:
                conn.execute(
                    """
                    INSERT INTO sbom_components (
                        artifact_id, name, version, purl, license_id,
                        license_category, supplier, direct_dependency
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        artifact_id,
                        comp.name,
                        comp.version,
                        comp.purl,
                        comp.license_id,
                        comp.license_category,
                        comp.supplier,
                        1 if comp.direct_dependency else 0,
                    ),
                )

            for vuln in parsed_sbom.vulnerabilities:
                conn.execute(
                    """
                    INSERT INTO vulnerabilities (
                        artifact_id, cve_id, component_name, severity,
                        cvss_score, fixed_version, description
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        artifact_id,
                        vuln.cve_id,
                        vuln.component_name,
                        vuln.severity,
                        vuln.cvss_score,
                        vuln.fixed_version,
                        vuln.description,
                    ),
                )

            self.record_audit(
                conn,
                event_type="artifact.published",
                actor=actor,
                resource=f"artifact:{repository_name}/{name}:{version}",
                details={
                    "artifact_id": artifact_id,
                    "digest": digest,
                    "size_bytes": size_bytes,
                    "environment": environment,
                    "sbom_format": parsed_sbom.sbom_format,
                    "components": len(parsed_sbom.components),
                    "vulnerabilities": len(parsed_sbom.vulnerabilities),
                },
            )

        return self.get_artifact(artifact_id)

    def get_artifact(self, artifact_id: int) -> dict[str, Any]:
        with self.transaction() as conn:
            row = conn.execute(
                """
                SELECT a.*, r.name AS repository_name, r.artifact_type
                FROM artifacts a
                JOIN repositories r ON r.id = a.repo_id
                WHERE a.id = ?
                """,
                (artifact_id,),
            ).fetchone()
            if not row:
                raise KeyError(f"Artifact ID {artifact_id} not found")

            art = dict(row)
            art["provenance"] = json.loads(art.get("provenance_json") or "{}")
            art.pop("provenance_json", None)
            art.pop("sbom_raw", None)

            comps = [
                dict(c)
                for c in conn.execute(
                    "SELECT * FROM sbom_components WHERE artifact_id = ? ORDER BY name ASC",
                    (artifact_id,),
                ).fetchall()
            ]
            vulns = [
                dict(v)
                for v in conn.execute(
                    "SELECT * FROM vulnerabilities WHERE artifact_id = ? ORDER BY cvss_score DESC",
                    (artifact_id,),
                ).fetchall()
            ]
            promos = [
                self._deserialize_promotion(dict(p))
                for p in conn.execute(
                    "SELECT * FROM promotions WHERE artifact_id = ? ORDER BY id DESC",
                    (artifact_id,),
                ).fetchall()
            ]

            art["component_count"] = len(comps)
            art["vulnerability_count"] = len(vulns)
            art["critical_count"] = sum(1 for v in vulns if v["severity"] == "CRITICAL")
            art["high_count"] = sum(1 for v in vulns if v["severity"] == "HIGH")
            art["medium_count"] = sum(1 for v in vulns if v["severity"] == "MEDIUM")
            art["low_count"] = sum(1 for v in vulns if v["severity"] == "LOW")
            art["components"] = comps
            art["vulnerabilities"] = vulns
            art["promotions"] = promos
            return art

    def get_artifact_sbom_details(self, artifact_id: int) -> dict[str, Any]:
        with self.transaction() as conn:
            row = conn.execute(
                """
                SELECT a.*, r.name AS repository_name
                FROM artifacts a
                JOIN repositories r ON r.id = a.repo_id
                WHERE a.id = ?
                """,
                (artifact_id,),
            ).fetchone()
            if not row:
                raise KeyError(f"Artifact ID {artifact_id} not found")

            art = dict(row)
            components = [
                dict(c)
                for c in conn.execute(
                    "SELECT * FROM sbom_components WHERE artifact_id = ? ORDER BY name ASC",
                    (artifact_id,),
                ).fetchall()
            ]
            vulnerabilities = [
                dict(v)
                for v in conn.execute(
                    "SELECT * FROM vulnerabilities WHERE artifact_id = ? ORDER BY cvss_score DESC",
                    (artifact_id,),
                ).fetchall()
            ]

            license_summary: dict[str, int] = {}
            for comp in components:
                cat = comp["license_category"]
                license_summary[cat] = license_summary.get(cat, 0) + 1

            severity_summary = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
            for vuln in vulnerabilities:
                sev = vuln["severity"]
                if sev in severity_summary:
                    severity_summary[sev] += 1

            return {
                "artifact_id": artifact_id,
                "repository": art["repository_name"],
                "name": art["name"],
                "version": art["version"],
                "digest": art["digest"],
                "environment": art["environment"],
                "sbom_format": art["sbom_format"],
                "provenance": json.loads(art.get("provenance_json") or "{}"),
                "component_count": len(components),
                "vulnerability_count": len(vulnerabilities),
                "license_summary": license_summary,
                "severity_summary": severity_summary,
                "components": components,
                "vulnerabilities": vulnerabilities,
                "raw_sbom": json.loads(art.get("sbom_raw") or "{}"),
            }

    def list_artifacts(
        self,
        *,
        repository: str | None = None,
        environment: str | None = None,
    ) -> list[dict[str, Any]]:
        query = """
            SELECT
                a.id, a.repo_id, r.name AS repository_name, r.artifact_type,
                a.name, a.version, a.digest, a.size_bytes, a.media_type,
                a.environment, a.sbom_format, a.provenance_json, a.created_at,
                (SELECT COUNT(*) FROM sbom_components sc WHERE sc.artifact_id = a.id) AS component_count,
                (SELECT COUNT(*) FROM vulnerabilities v WHERE v.artifact_id = a.id) AS vulnerability_count,
                (SELECT COUNT(*) FROM vulnerabilities v WHERE v.artifact_id = a.id AND v.severity = 'CRITICAL') AS critical_count,
                (SELECT COUNT(*) FROM vulnerabilities v WHERE v.artifact_id = a.id AND v.severity = 'HIGH') AS high_count,
                (SELECT COUNT(*) FROM vulnerabilities v WHERE v.artifact_id = a.id AND v.severity = 'MEDIUM') AS medium_count,
                (SELECT COUNT(*) FROM sbom_components sc WHERE sc.artifact_id = a.id AND sc.license_category IN ('strong-copyleft', 'restricted')) AS restricted_license_count
            FROM artifacts a
            JOIN repositories r ON r.id = a.repo_id
            WHERE 1=1
        """
        params: list[Any] = []
        if repository:
            query += " AND r.name = ?"
            params.append(repository)
        if environment:
            query += " AND a.environment = ?"
            params.append(environment)
        query += " ORDER BY a.id DESC"

        with self.transaction() as conn:
            rows = conn.execute(query, params).fetchall()
            items = []
            for row in rows:
                d = dict(row)
                d["provenance"] = json.loads(d.pop("provenance_json", "{}") or "{}")
                items.append(d)
            return items

    # ---- Policy Rules ----

    def _deserialize_policy(self, row_dict: dict[str, Any]) -> dict[str, Any]:
        raw_forb = row_dict.get("forbidden_licenses") or "[]"
        try:
            forb = json.loads(raw_forb) if isinstance(raw_forb, str) else list(raw_forb)
        except json.JSONDecodeError:
            forb = [s.strip() for s in str(raw_forb).split(",") if s.strip()]
        row_dict["forbidden_licenses"] = forb
        row_dict["require_sbom"] = bool(row_dict.get("require_sbom", 1))
        row_dict["disallow_unknown_license"] = bool(row_dict.get("disallow_unknown_license", 0))
        row_dict["enabled"] = bool(row_dict.get("enabled", 1))
        return row_dict

    def upsert_policy(
        self,
        *,
        name: str,
        target_env: str = "production",
        max_critical: int = 0,
        max_high: int = 0,
        max_medium: int = 5,
        max_cvss: float = 6.9,
        forbidden_licenses: list[str] | None = None,
        require_sbom: bool = True,
        disallow_unknown_license: bool = False,
        enabled: bool = True,
        actor: str = "admin",
    ) -> dict[str, Any]:
        forb_json = json.dumps(
            forbidden_licenses
            if forbidden_licenses is not None
            else ["GPL-3.0-only", "AGPL-3.0-only", "SSPL-1.0", "strong-copyleft", "restricted"]
        )
        now = utc_now_iso()
        with self.transaction() as conn:
            existing = conn.execute("SELECT id FROM policy_rules WHERE name = ?", (name,)).fetchone()
            if existing:
                policy_id = int(existing["id"])
                conn.execute(
                    """
                    UPDATE policy_rules
                    SET target_env = ?, max_critical = ?, max_high = ?, max_medium = ?,
                        max_cvss = ?, forbidden_licenses = ?, require_sbom = ?,
                        disallow_unknown_license = ?, enabled = ?
                    WHERE id = ?
                    """,
                    (
                        target_env,
                        max_critical,
                        max_high,
                        max_medium,
                        max_cvss,
                        forb_json,
                        1 if require_sbom else 0,
                        1 if disallow_unknown_license else 0,
                        1 if enabled else 0,
                        policy_id,
                    ),
                )
                event_type = "policy.updated"
            else:
                cur = conn.execute(
                    """
                    INSERT INTO policy_rules (
                        name, target_env, max_critical, max_high, max_medium,
                        max_cvss, forbidden_licenses, require_sbom,
                        disallow_unknown_license, enabled, created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        name,
                        target_env,
                        max_critical,
                        max_high,
                        max_medium,
                        max_cvss,
                        forb_json,
                        1 if require_sbom else 0,
                        1 if disallow_unknown_license else 0,
                        1 if enabled else 0,
                        now,
                    ),
                )
                policy_id = int(cur.lastrowid)
                event_type = "policy.created"

            self.record_audit(
                conn,
                event_type=event_type,
                actor=actor,
                resource=f"policy:{name}",
                details={
                    "policy_id": policy_id,
                    "target_env": target_env,
                    "max_critical": max_critical,
                    "max_high": max_high,
                    "max_cvss": max_cvss,
                    "forbidden_licenses": json.loads(forb_json),
                },
            )
            row = conn.execute("SELECT * FROM policy_rules WHERE id = ?", (policy_id,)).fetchone()
            return self._deserialize_policy(dict(row))

    def list_policies(self, target_env: str | None = None) -> list[dict[str, Any]]:
        with self.transaction() as conn:
            if target_env:
                rows = conn.execute(
                    "SELECT * FROM policy_rules WHERE target_env = ? ORDER BY id ASC",
                    (target_env,),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM policy_rules ORDER BY id ASC").fetchall()
            return [self._deserialize_policy(dict(r)) for r in rows]

    # ---- Promotions ----

    def _deserialize_promotion(self, row_dict: dict[str, Any]) -> dict[str, Any]:
        row_dict["reasons"] = json.loads(row_dict.pop("reasons_json", "[]") or "[]")
        row_dict["dry_run"] = bool(row_dict.get("dry_run", 0))
        return row_dict

    def record_promotion(
        self,
        *,
        artifact_id: int,
        source_env: str,
        target_env: str,
        decision: str,
        policy_id: int | None,
        reasons: list[str],
        promoted_by: str,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        now = utc_now_iso()
        with self.transaction() as conn:
            cur = conn.execute(
                """
                INSERT INTO promotions (
                    artifact_id, source_env, target_env, decision, policy_id,
                    reasons_json, promoted_by, dry_run, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    artifact_id,
                    source_env,
                    target_env,
                    decision,
                    policy_id,
                    json.dumps(reasons),
                    promoted_by,
                    1 if dry_run else 0,
                    now,
                ),
            )
            promo_id = int(cur.lastrowid)

            if decision == "ALLOWED" and not dry_run:
                conn.execute(
                    "UPDATE artifacts SET environment = ? WHERE id = ?",
                    (target_env, artifact_id),
                )

            self.record_audit(
                conn,
                event_type=f"promotion.{decision.lower()}",
                actor=promoted_by,
                resource=f"artifact:{artifact_id}",
                details={
                    "promotion_id": promo_id,
                    "source_env": source_env,
                    "target_env": target_env,
                    "decision": decision,
                    "dry_run": dry_run,
                    "reasons": reasons,
                },
            )

            row = conn.execute("SELECT * FROM promotions WHERE id = ?", (promo_id,)).fetchone()
            return self._deserialize_promotion(dict(row))

    def list_promotions(self, limit: int = 50) -> list[dict[str, Any]]:
        with self.transaction() as conn:
            rows = conn.execute(
                """
                SELECT p.*, a.name AS artifact_name, a.version AS artifact_version,
                       r.name AS repository_name
                FROM promotions p
                JOIN artifacts a ON a.id = p.artifact_id
                JOIN repositories r ON r.id = a.repo_id
                ORDER BY p.id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [self._deserialize_promotion(dict(r)) for r in rows]

    # ---- Global Dependency & License Search ----

    def search_dependencies(
        self,
        *,
        q: str = "",
        license_category: str = "",
        license_id: str = "",
        environment: str = "",
    ) -> list[dict[str, Any]]:
        sql = """
            SELECT
                sc.id, sc.artifact_id, sc.name AS component_name, sc.version AS component_version,
                sc.purl, sc.license_id, sc.license_category, sc.supplier, sc.direct_dependency,
                a.name AS artifact_name, a.version AS artifact_version, a.digest AS artifact_digest,
                a.environment, r.name AS repository_name
            FROM sbom_components sc
            JOIN artifacts a ON a.id = sc.artifact_id
            JOIN repositories r ON r.id = a.repo_id
            WHERE 1=1
        """
        params: list[Any] = []
        if q:
            like = f"%{q.strip()}%"
            sql += " AND (sc.name LIKE ? OR sc.purl LIKE ? OR sc.license_id LIKE ? OR a.name LIKE ?)"
            params.extend([like, like, like, like])
        if license_category:
            sql += " AND sc.license_category = ?"
            params.append(license_category.strip().lower())
        if license_id:
            sql += " AND UPPER(sc.license_id) = UPPER(?)"
            params.append(license_id.strip())
        if environment:
            sql += " AND a.environment = ?"
            params.append(environment.strip())

        sql += " ORDER BY sc.name ASC, a.id DESC LIMIT 250"
        with self.transaction() as conn:
            rows = conn.execute(sql, params).fetchall()
            return [dict(r) for r in rows]

    # ---- Overview & Audit ----

    def list_audit_events(self, limit: int = 100) -> list[dict[str, Any]]:
        with self.transaction() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_events ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
            result = []
            for r in rows:
                d = dict(r)
                d["details"] = json.loads(d.pop("details_json", "{}") or "{}")
                result.append(d)
            return result

    def get_overview_stats(self, blob_storage_bytes: int = 0) -> dict[str, Any]:
        with self.transaction() as conn:
            repo_count = int(conn.execute("SELECT COUNT(*) FROM repositories").fetchone()[0])
            artifact_count = int(conn.execute("SELECT COUNT(*) FROM artifacts").fetchone()[0])
            prod_artifacts = int(
                conn.execute(
                    "SELECT COUNT(*) FROM artifacts WHERE environment = 'production'"
                ).fetchone()[0]
            )
            staging_artifacts = int(
                conn.execute(
                    "SELECT COUNT(*) FROM artifacts WHERE environment = 'staging'"
                ).fetchone()[0]
            )
            component_count = int(
                conn.execute("SELECT COUNT(*) FROM sbom_components").fetchone()[0]
            )

            vuln_rows = conn.execute(
                "SELECT severity, COUNT(*) AS cnt FROM vulnerabilities GROUP BY severity"
            ).fetchall()
            vuln_by_sev = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
            for r in vuln_rows:
                sev = str(r["severity"]).upper()
                if sev in vuln_by_sev:
                    vuln_by_sev[sev] = int(r["cnt"])

            lic_rows = conn.execute(
                "SELECT license_category, COUNT(*) AS cnt FROM sbom_components GROUP BY license_category"
            ).fetchall()
            lic_by_cat = {
                "permissive": 0,
                "weak-copyleft": 0,
                "strong-copyleft": 0,
                "restricted": 0,
                "unknown": 0,
            }
            for r in lic_rows:
                cat = str(r["license_category"])
                lic_by_cat[cat] = int(r["cnt"])

            promo_rows = conn.execute(
                "SELECT decision, COUNT(*) AS cnt FROM promotions GROUP BY decision"
            ).fetchall()
            promo_by_decision = {"ALLOWED": 0, "BLOCKED": 0}
            for r in promo_rows:
                dec = str(r["decision"]).upper()
                if dec in promo_by_decision:
                    promo_by_decision[dec] = int(r["cnt"])

        return {
            "repositories_total": repo_count,
            "artifacts_total": artifact_count,
            "production_artifacts": prod_artifacts,
            "staging_artifacts": staging_artifacts,
            "sbom_components_total": component_count,
            "vulnerabilities_total": sum(vuln_by_sev.values()),
            "vulnerabilities_by_severity": vuln_by_sev,
            "licenses_by_category": lic_by_cat,
            "promotions_by_decision": promo_by_decision,
            "blob_storage_bytes": blob_storage_bytes,
        }

    # ---- Atomic JSON Backup & Restore ----

    def export_backup(self) -> dict[str, Any]:
        """Export an atomic point-in-time snapshot of all database tables."""
        tables = [
            "repositories",
            "artifacts",
            "sbom_components",
            "vulnerabilities",
            "policy_rules",
            "promotions",
            "audit_events",
        ]
        snapshot: dict[str, Any] = {
            "backup_format": "pulseregistry-snapshot-v1",
            "created_at": utc_now_iso(),
            "tables": {},
        }
        with self.transaction() as conn:
            for tbl in tables:
                rows = conn.execute(f"SELECT * FROM {tbl} ORDER BY id ASC").fetchall()
                snapshot["tables"][tbl] = [dict(r) for r in rows]
        return snapshot

    def import_backup(self, snapshot: dict[str, Any], actor: str = "admin") -> dict[str, int]:
        """Atomically restore all registry tables from a backup snapshot."""
        if snapshot.get("backup_format") != "pulseregistry-snapshot-v1":
            raise ValueError("Unsupported backup format. Expected 'pulseregistry-snapshot-v1'.")

        tables_data = snapshot.get("tables")
        if not isinstance(tables_data, dict):
            raise ValueError("Backup snapshot is missing 'tables' object.")

        delete_order = [
            "promotions",
            "vulnerabilities",
            "sbom_components",
            "artifacts",
            "repositories",
            "policy_rules",
            "audit_events",
        ]
        insert_order = list(reversed(delete_order))
        restored_counts: dict[str, int] = {}

        with self.transaction() as conn:
            for tbl in delete_order:
                conn.execute(f"DELETE FROM {tbl}")

            for tbl in insert_order:
                rows = tables_data.get(tbl) or []
                restored_counts[tbl] = len(rows)
                for row in rows:
                    cols = list(row.keys())
                    placeholders = ", ".join(["?"] * len(cols))
                    col_names = ", ".join(cols)
                    conn.execute(
                        f"INSERT INTO {tbl} ({col_names}) VALUES ({placeholders})",
                        [row[c] for c in cols],
                    )

            self.record_audit(
                conn,
                event_type="admin.backup_restored",
                actor=actor,
                resource="database:pulseregistry",
                details={"restored_counts": restored_counts},
            )
        return restored_counts
