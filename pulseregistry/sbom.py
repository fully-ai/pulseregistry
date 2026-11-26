"""CycloneDX & SPDX SBOM parser, license compliance classifier, and promotion policy gate."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

PERMISSIVE_LICENSES = {
    "MIT",
    "APACHE-2.0",
    "BSD-2-CLAUSE",
    "BSD-3-CLAUSE",
    "ISC",
    "0BSD",
    "UNLICENSE",
    "PYTHON-2.0",
    "ZLIB",
    "CC0-1.0",
    "BSL-1.0",
    "ARTISTIC-2.0",
}

WEAK_COPYLEFT_LICENSES = {
    "LGPL-2.1",
    "LGPL-2.1-ONLY",
    "LGPL-2.1-OR-LATER",
    "LGPL-3.0",
    "LGPL-3.0-ONLY",
    "LGPL-3.0-OR-LATER",
    "MPL-2.0",
    "EPL-1.0",
    "EPL-2.0",
    "CDDL-1.0",
    "CDDL-1.1",
    "EUPL-1.2",
}

STRONG_COPYLEFT_LICENSES = {
    "GPL-2.0",
    "GPL-2.0-ONLY",
    "GPL-2.0-OR-LATER",
    "GPL-3.0",
    "GPL-3.0-ONLY",
    "GPL-3.0-OR-LATER",
    "AGPL-3.0",
    "AGPL-3.0-ONLY",
    "AGPL-3.0-OR-LATER",
    "CPAL-1.0",
    "OSL-3.0",
}

RESTRICTED_LICENSES = {
    "SSPL-1.0",
    "BUSL-1.1",
    "BSL-1.1",
    "COMMONS-CLAUSE",
    "PROPRIETARY",
    "COMMERCIAL",
    "CC-BY-NC-4.0",
    "CC-BY-NC-SA-4.0",
}

SEVERITY_DEFAULTS = {
    "CRITICAL": 9.5,
    "HIGH": 7.8,
    "MEDIUM": 5.3,
    "LOW": 2.5,
    "NONE": 0.0,
    "UNKNOWN": 5.0,
}


def classify_license(license_id: str | None) -> tuple[str, str]:
    """Normalize an SPDX license string and return (normalized_license_id, category).

    Categories: 'permissive', 'weak-copyleft', 'strong-copyleft', 'restricted', 'unknown'.
    """
    raw = (license_id or "").strip()
    if not raw or raw.upper() in {"NOASSERTION", "NONE", "UNKNOWN", "UNSPECIFIED"}:
        return ("NOASSERTION", "unknown")

    upper = raw.upper()
    # Handle compound expressions like "MIT OR Apache-2.0" or "GPL-3.0-only WITH Classpath-exception-2.0"
    tokens = [
        tok.strip("() ")
        for tok in upper.replace(" OR ", "|").replace(" AND ", "|").split("|")
        if tok.strip("() ")
    ]

    # Check if any token in the expression falls into restricted / strong-copyleft / weak-copyleft / permissive
    categories_found: list[str] = []
    for token in tokens:
        base_tok = token.split(" WITH ")[0].strip()
        if base_tok in RESTRICTED_LICENSES or "PROPRIETARY" in base_tok or "SSPL" in base_tok:
            categories_found.append("restricted")
        elif base_tok in STRONG_COPYLEFT_LICENSES or base_tok.startswith(("GPL-", "AGPL-")):
            categories_found.append("strong-copyleft")
        elif base_tok in WEAK_COPYLEFT_LICENSES or base_tok.startswith(("LGPL-", "MPL-", "EPL-")):
            categories_found.append("weak-copyleft")
        elif base_tok in PERMISSIVE_LICENSES or base_tok.startswith(("MIT", "APACHE-", "BSD-")):
            categories_found.append("permissive")
        else:
            categories_found.append("unknown")

    # If the expression uses "OR", a permissive alternative satisfies permissive compliance.
    if " OR " in upper and "permissive" in categories_found:
        return (raw, "permissive")

    for priority in ("restricted", "strong-copyleft", "weak-copyleft", "unknown", "permissive"):
        if priority in categories_found:
            return (raw, priority)

    return (raw, "unknown")


@dataclass
class ParsedComponent:
    name: str
    version: str
    purl: str
    license_id: str
    license_category: str
    supplier: str = "unspecified"
    direct_dependency: bool = True


@dataclass
class ParsedVulnerability:
    cve_id: str
    component_name: str
    severity: str
    cvss_score: float
    fixed_version: str = ""
    description: str = ""


@dataclass
class ParsedSBOM:
    sbom_format: str
    spec_version: str
    components: list[ParsedComponent] = field(default_factory=list)
    vulnerabilities: list[ParsedVulnerability] = field(default_factory=list)


def _extract_cyclonedx_license(comp: dict[str, Any]) -> str:
    licenses = comp.get("licenses") or []
    if not isinstance(licenses, list) or not licenses:
        return "NOASSERTION"
    first = licenses[0]
    if isinstance(first, dict):
        if "expression" in first and first["expression"]:
            return str(first["expression"])
        lic_obj = first.get("license") or {}
        if isinstance(lic_obj, dict):
            return str(lic_obj.get("id") or lic_obj.get("name") or "NOASSERTION")
    return "NOASSERTION"


def _normalize_severity(raw_severity: str | None, score: float | None = None) -> tuple[str, float]:
    sev = (raw_severity or "").strip().upper()
    if sev in {"CRIT", "CRITICAL"}:
        norm_sev = "CRITICAL"
    elif sev == "HIGH":
        norm_sev = "HIGH"
    elif sev in {"MODERATE", "MEDIUM", "MED"}:
        norm_sev = "MEDIUM"
    elif sev in {"LOW", "INFO", "INFORMATIONAL"}:
        norm_sev = "LOW"
    elif score is not None:
        if score >= 9.0:
            norm_sev = "CRITICAL"
        elif score >= 7.0:
            norm_sev = "HIGH"
        elif score >= 4.0:
            norm_sev = "MEDIUM"
        elif score > 0:
            norm_sev = "LOW"
        else:
            norm_sev = "NONE"
    else:
        norm_sev = "UNKNOWN"

    final_score = float(score) if score is not None else SEVERITY_DEFAULTS.get(norm_sev, 5.0)
    return norm_sev, round(final_score, 1)


def parse_sbom_payload(sbom_data: dict[str, Any] | str | None) -> ParsedSBOM:
    """Parse a CycloneDX or SPDX JSON document into normalized components and vulnerabilities."""
    if not sbom_data:
        return ParsedSBOM(sbom_format="none", spec_version="0.0")

    if isinstance(sbom_data, str):
        try:
            doc = json.loads(sbom_data)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid SBOM JSON document: {exc}") from exc
    elif isinstance(sbom_data, dict):
        doc = sbom_data
    else:
        raise ValueError("SBOM payload must be a JSON object or JSON string.")

    # Detect CycloneDX vs SPDX
    bom_format = str(doc.get("bomFormat", "")).strip()
    spdx_version = str(doc.get("spdxVersion", "")).strip()

    if bom_format.lower() == "cyclonedx" or "components" in doc:
        return _parse_cyclonedx(doc)
    if spdx_version.upper().startswith("SPDX") or "packages" in doc:
        return _parse_spdx(doc)

    raise ValueError(
        "Unrecognized SBOM format. Expected CycloneDX ('bomFormat': 'CycloneDX') or SPDX ('spdxVersion': 'SPDX-2.3')."
    )


def _parse_cyclonedx(doc: dict[str, Any]) -> ParsedSBOM:
    spec_version = str(doc.get("specVersion", "1.5"))
    parsed = ParsedSBOM(sbom_format="CycloneDX", spec_version=spec_version)

    bom_ref_to_name: dict[str, str] = {}
    for comp in doc.get("components") or []:
        if not isinstance(comp, dict):
            continue
        name = str(comp.get("name") or "").strip()
        if not name:
            continue
        version = str(comp.get("version") or "0.0.0").strip()
        purl = str(comp.get("purl") or f"pkg:generic/{name}@{version}").strip()
        raw_lic = _extract_cyclonedx_license(comp)
        lic_id, lic_cat = classify_license(raw_lic)
        supplier_obj = comp.get("supplier")
        if isinstance(supplier_obj, dict):
            supplier = str(supplier_obj.get("name") or "unspecified")
        elif isinstance(supplier_obj, str):
            supplier = supplier_obj
        else:
            supplier = str(comp.get("publisher") or "unspecified")

        scope = str(comp.get("scope") or "required").lower()
        direct = scope != "transitive" and bool(comp.get("direct", True))
        bom_ref = str(comp.get("bom-ref") or purl or name)
        bom_ref_to_name[bom_ref] = name

        parsed.components.append(
            ParsedComponent(
                name=name,
                version=version,
                purl=purl,
                license_id=lic_id,
                license_category=lic_cat,
                supplier=supplier,
                direct_dependency=direct,
            )
        )

    for vuln in doc.get("vulnerabilities") or []:
        if not isinstance(vuln, dict):
            continue
        cve_id = str(vuln.get("id") or "CVE-UNKNOWN").strip()
        ratings = vuln.get("ratings") or []
        raw_sev = vuln.get("severity")
        raw_score = vuln.get("cvss_score")
        if isinstance(ratings, list) and ratings:
            first_rating = ratings[0]
            if isinstance(first_rating, dict):
                raw_sev = raw_sev or first_rating.get("severity")
                raw_score = raw_score if raw_score is not None else first_rating.get("score")

        severity, score = _normalize_severity(
            str(raw_sev) if raw_sev is not None else None,
            float(raw_score) if raw_score is not None else None,
        )

        # Resolve affected component name
        comp_name = str(vuln.get("component") or "").strip()
        affects = vuln.get("affects") or []
        if not comp_name and isinstance(affects, list) and affects:
            first_target = affects[0]
            if isinstance(first_target, dict):
                ref = str(first_target.get("ref") or "")
                comp_name = bom_ref_to_name.get(ref, ref)
        if not comp_name:
            comp_name = parsed.components[0].name if parsed.components else "root-artifact"

        fixed_version = str(vuln.get("fixed_version") or vuln.get("recommendation") or "").strip()
        description = str(vuln.get("description") or "").strip()

        parsed.vulnerabilities.append(
            ParsedVulnerability(
                cve_id=cve_id,
                component_name=comp_name,
                severity=severity,
                cvss_score=score,
                fixed_version=fixed_version,
                description=description,
            )
        )

    return parsed


def _parse_spdx(doc: dict[str, Any]) -> ParsedSBOM:
    spdx_version = str(doc.get("spdxVersion", "SPDX-2.3"))
    parsed = ParsedSBOM(sbom_format="SPDX", spec_version=spdx_version)

    for pkg in doc.get("packages") or []:
        if not isinstance(pkg, dict):
            continue
        name = str(pkg.get("name") or "").strip()
        if not name:
            continue
        version = str(pkg.get("versionInfo") or pkg.get("version") or "0.0.0").strip()

        purl = str(pkg.get("purl") or "").strip()
        if not purl:
            for ext in pkg.get("externalRefs") or []:
                if isinstance(ext, dict) and str(ext.get("referenceType", "")).lower() == "purl":
                    purl = str(ext.get("referenceLocator") or "").strip()
                    break
        if not purl:
            purl = f"pkg:spdx/{name}@{version}"

        raw_lic = str(
            pkg.get("licenseConcluded")
            or pkg.get("licenseDeclared")
            or pkg.get("license")
            or "NOASSERTION"
        )
        lic_id, lic_cat = classify_license(raw_lic)
        supplier = str(pkg.get("supplier") or pkg.get("originator") or "unspecified").strip()

        parsed.components.append(
            ParsedComponent(
                name=name,
                version=version,
                purl=purl,
                license_id=lic_id,
                license_category=lic_cat,
                supplier=supplier,
                direct_dependency=True,
            )
        )

    for vuln in doc.get("vulnerabilities") or []:
        if not isinstance(vuln, dict):
            continue
        cve_id = str(vuln.get("id") or vuln.get("cve_id") or "CVE-UNKNOWN").strip()
        comp_name = str(
            vuln.get("component")
            or vuln.get("component_name")
            or (parsed.components[0].name if parsed.components else "root-artifact")
        ).strip()
        raw_sev = vuln.get("severity")
        raw_score = vuln.get("cvss_score") if "cvss_score" in vuln else vuln.get("score")
        severity, score = _normalize_severity(
            str(raw_sev) if raw_sev is not None else None,
            float(raw_score) if raw_score is not None else None,
        )
        parsed.vulnerabilities.append(
            ParsedVulnerability(
                cve_id=cve_id,
                component_name=comp_name,
                severity=severity,
                cvss_score=score,
                fixed_version=str(vuln.get("fixed_version") or ""),
                description=str(vuln.get("description") or ""),
            )
        )

    return parsed


def evaluate_promotion_gate(
    *,
    artifact: dict[str, Any],
    components: list[dict[str, Any]],
    vulnerabilities: list[dict[str, Any]],
    policies: list[dict[str, Any]],
) -> dict[str, Any]:
    """Evaluate an artifact's SBOM components and CVEs against active environment promotion policies.

    Returns a structured evaluation dictionary with:
      - allowed (bool)
      - decision ('ALLOWED' | 'BLOCKED')
      - evaluated_policies (list[dict])
      - reasons (list[str])
      - summary (dict of severity counts, max_cvss, license categories)
    """
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    max_cvss = 0.0
    for vuln in vulnerabilities:
        sev = str(vuln.get("severity", "UNKNOWN")).upper()
        if sev in severity_counts:
            severity_counts[sev] += 1
        score = float(vuln.get("cvss_score") or 0.0)
        if score > max_cvss:
            max_cvss = score

    license_categories: dict[str, int] = {}
    component_licenses: list[tuple[str, str, str]] = []
    for comp in components:
        cat = str(comp.get("license_category") or "unknown")
        lic_id = str(comp.get("license_id") or "NOASSERTION")
        comp_name = f"{comp.get('name')}@{comp.get('version')}"
        license_categories[cat] = license_categories.get(cat, 0) + 1
        component_licenses.append((comp_name, lic_id, cat))

    has_sbom = (
        str(artifact.get("sbom_format") or "none").lower() != "none" and len(components) > 0
    )

    reasons: list[str] = []
    evaluated_policies: list[dict[str, Any]] = []
    primary_policy_id: int | None = None

    active_policies = [p for p in policies if bool(p.get("enabled", True))]
    for policy in active_policies:
        if primary_policy_id is None:
            primary_policy_id = policy.get("id")
        policy_name = str(policy.get("name") or "default-policy")
        policy_violations: list[str] = []

        if bool(policy.get("require_sbom", True)) and not has_sbom:
            policy_violations.append(
                f"[{policy_name}] Artifact is missing an attached CycloneDX/SPDX SBOM (require_sbom=true)."
            )

        max_crit = int(policy.get("max_critical", 0))
        if severity_counts["CRITICAL"] > max_crit:
            policy_violations.append(
                f"[{policy_name}] CRITICAL vulnerabilities ({severity_counts['CRITICAL']}) exceed allowed ceiling ({max_crit})."
            )

        max_high = int(policy.get("max_high", 0))
        if severity_counts["HIGH"] > max_high:
            policy_violations.append(
                f"[{policy_name}] HIGH vulnerabilities ({severity_counts['HIGH']}) exceed allowed ceiling ({max_high})."
            )

        max_med = int(policy.get("max_medium", 999))
        if severity_counts["MEDIUM"] > max_med:
            policy_violations.append(
                f"[{policy_name}] MEDIUM vulnerabilities ({severity_counts['MEDIUM']}) exceed allowed ceiling ({max_med})."
            )

        policy_max_cvss = float(policy.get("max_cvss", 10.0))
        if max_cvss > policy_max_cvss:
            policy_violations.append(
                f"[{policy_name}] Highest CVSS score ({max_cvss:.1f}) exceeds policy threshold ({policy_max_cvss:.1f})."
            )

        raw_forbidden = policy.get("forbidden_licenses") or []
        if isinstance(raw_forbidden, str):
            forbidden_list = [
                item.strip().upper() for item in raw_forbidden.split(",") if item.strip()
            ]
        else:
            forbidden_list = [str(item).strip().upper() for item in raw_forbidden if str(item).strip()]
        forbidden_set = set(forbidden_list)

        for comp_name, lic_id, lic_cat in component_licenses:
            lic_upper = lic_id.upper()
            cat_upper = lic_cat.upper()
            if lic_upper in forbidden_set or cat_upper in forbidden_set:
                policy_violations.append(
                    f"[{policy_name}] Component '{comp_name}' uses forbidden license '{lic_id}' (category: {lic_cat})."
                )
            elif any(
                forb in lic_upper
                for forb in forbidden_set
                if forb not in {"PERMISSIVE", "WEAK-COPYLEFT", "STRONG-COPYLEFT", "RESTRICTED", "UNKNOWN"}
            ):
                policy_violations.append(
                    f"[{policy_name}] Component '{comp_name}' license '{lic_id}' matches forbidden rule in {sorted(forbidden_set)}."
                )

        if bool(policy.get("disallow_unknown_license", False)):
            unknown_comps = [c for c, _, cat in component_licenses if cat == "unknown"]
            if unknown_comps:
                policy_violations.append(
                    f"[{policy_name}] Disallowed unknown/unasserted licenses found on: {', '.join(unknown_comps)}."
                )

        evaluated_policies.append(
            {
                "policy_id": policy.get("id"),
                "policy_name": policy_name,
                "target_env": policy.get("target_env"),
                "passed": len(policy_violations) == 0,
                "violations": policy_violations,
            }
        )
        reasons.extend(policy_violations)

    allowed = len(reasons) == 0
    if allowed:
        reasons.append(
            f"All {len(active_policies)} active promotion policy gate(s) passed with 0 violations."
        )

    return {
        "allowed": allowed,
        "decision": "ALLOWED" if allowed else "BLOCKED",
        "policy_id": primary_policy_id,
        "evaluated_policies": evaluated_policies,
        "reasons": reasons,
        "summary": {
            "has_sbom": has_sbom,
            "component_count": len(components),
            "vulnerability_counts": severity_counts,
            "max_cvss": round(max_cvss, 1),
            "license_categories": license_categories,
        },
    }
