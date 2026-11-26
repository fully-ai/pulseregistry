/* PulseRegistry Artifact & SBOM Supply-Chain Console Frontend */

const PRESET_SBOMS = {
  clean: {
    repo: "core-platform/payments-ledger",
    name: "payments-ledger",
    version: "2.5.0",
    payloadText: "OCI-IMAGE-LAYER::payments-ledger:2.5.0::slsa-verified-clean-build",
    sbom: {
      bomFormat: "CycloneDX",
      specVersion: "1.5",
      components: [
        {
          name: "fastapi",
          version: "0.115.5",
          purl: "pkg:pypi/fastapi@0.115.5",
          licenses: [{ license: { id: "MIT" } }],
          supplier: { name: "Tiangolo" }
        },
        {
          name: "uvicorn",
          version: "0.32.0",
          purl: "pkg:pypi/uvicorn@0.32.0",
          licenses: [{ license: { id: "BSD-3-Clause" } }],
          supplier: { name: "Encode" }
        },
        {
          name: "cryptography",
          version: "43.0.3",
          purl: "pkg:pypi/cryptography@43.0.3",
          licenses: [{ license: { id: "Apache-2.0" } }],
          supplier: { name: "PyCA" }
        }
      ],
      vulnerabilities: []
    }
  },
  vulnerable: {
    repo: "ai-inference/edge-worker",
    name: "edge-worker",
    version: "1.9.0-beta",
    payloadText: "OCI-IMAGE-LAYER::edge-worker:1.9.0-beta::unpatched-openssl-and-agpl",
    sbom: {
      bomFormat: "CycloneDX",
      specVersion: "1.5",
      components: [
        {
          name: "openssl",
          version: "3.0.0",
          purl: "pkg:deb/ubuntu/openssl@3.0.0",
          licenses: [{ license: { id: "Apache-2.0" } }]
        },
        {
          name: "minio-agpl-core",
          version: "2026.10.1",
          purl: "pkg:golang/github.com/minio/minio@2026.10.1",
          licenses: [{ license: { id: "AGPL-3.0-only" } }]
        }
      ],
      vulnerabilities: [
        {
          id: "CVE-2026-8801",
          component: "openssl",
          ratings: [{ severity: "CRITICAL", score: 9.8 }],
          recommendation: "3.0.15",
          description: "Critical remote code execution in X.509 punycode constraint decoding"
        }
      ]
    }
  },
  spdx: {
    repo: "python-sdk/pulse-telemetry",
    name: "pulse-telemetry",
    version: "1.0.0",
    payloadText: "PYPI-WHEEL::pulse_telemetry-1.0.0-py3-none-any.whl",
    sbom: {
      spdxVersion: "SPDX-2.3",
      name: "pulse-telemetry-1.0.0",
      packages: [
        {
          name: "opentelemetry-sdk",
          versionInfo: "1.28.0",
          licenseConcluded: "Apache-2.0",
          supplier: "Organization: CNCF",
          externalRefs: [
            {
              referenceType: "purl",
              referenceLocator: "pkg:pypi/opentelemetry-sdk@1.28.0"
            }
          ]
        },
        {
          name: "anyio",
          versionInfo: "4.6.2",
          licenseConcluded: "MIT",
          supplier: "Organization: Agronholm",
          externalRefs: [
            {
              referenceType: "purl",
              referenceLocator: "pkg:pypi/anyio@4.6.2"
            }
          ]
        }
      ],
      vulnerabilities: []
    }
  }
};

function showToast(message, isError = false) {
  const container = document.getElementById("toastContainer");
  const el = document.createElement("div");
  el.className = `toast ${isError ? "error" : ""}`;
  el.textContent = message;
  container.appendChild(el);
  setTimeout(() => el.remove(), 4200);
}

function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

async function apiFetch(url, options = {}) {
  const resp = await fetch(url, {
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    throw new Error(data.detail || `HTTP ${resp.status}`);
  }
  return data;
}

function envPill(env) {
  if (env === "production") return `<span class="pill pill-emerald">production</span>`;
  if (env === "staging") return `<span class="pill pill-amber">staging</span>`;
  return `<span class="pill pill-slate">${escapeHtml(env)}</span>`;
}

function decisionPill(decision) {
  if (decision === "ALLOWED") return `<span class="pill pill-emerald">ALLOWED</span>`;
  return `<span class="pill pill-crimson">BLOCKED</span>`;
}

function licensePill(category) {
  if (category === "permissive") return `<span class="pill pill-emerald">permissive</span>`;
  if (category === "weak-copyleft") return `<span class="pill pill-amber">weak-copyleft</span>`;
  if (category === "strong-copyleft" || category === "restricted") {
    return `<span class="pill pill-crimson">${escapeHtml(category)}</span>`;
  }
  return `<span class="pill pill-slate">${escapeHtml(category)}</span>`;
}

/* ---- Overview Tab ---- */
async function loadOverview() {
  const [health, overview] = await Promise.all([
    apiFetch("/healthz"),
    apiFetch("/api/v1/overview")
  ]);

  document.getElementById("healthText").textContent =
    `SQLite ${health.database.journal_mode} • v${health.database.schema_version}`;

  const s = overview.stats;
  document.getElementById("kpiArtifacts").textContent = s.artifacts_total;
  document.getElementById("kpiArtifactsEnv").textContent =
    `${s.production_artifacts} production • ${s.staging_artifacts} staging`;
  document.getElementById("kpiComponents").textContent = s.sbom_components_total;
  document.getElementById("kpiReposCount").textContent =
    `Across ${s.repositories_total} repositories`;
  document.getElementById("kpiVulns").textContent = s.vulnerabilities_total;
  document.getElementById("kpiCritHigh").textContent =
    `${s.vulnerabilities_by_severity.CRITICAL} CRITICAL • ${s.vulnerabilities_by_severity.HIGH} HIGH`;

  const allowedCnt = s.promotions_by_decision.ALLOWED || 0;
  const blockedCnt = s.promotions_by_decision.BLOCKED || 0;
  document.getElementById("kpiPromotions").textContent = allowedCnt + blockedCnt;
  document.getElementById("kpiPromoSplit").textContent =
    `${allowedCnt} ALLOWED • ${blockedCnt} BLOCKED`;

  // Render severity distribution bars
  const maxVuln = Math.max(1, s.vulnerabilities_total);
  const sevColors = {
    CRITICAL: "var(--accent-crimson)",
    HIGH: "var(--accent-amber)",
    MEDIUM: "var(--accent-slate)",
    LOW: "var(--accent-emerald)"
  };
  document.getElementById("severityBars").innerHTML = Object.entries(
    s.vulnerabilities_by_severity
  )
    .map(([sev, count]) => {
      const pct = Math.round((count / maxVuln) * 100);
      return `
        <div class="bar-row">
          <div class="bar-label-line">
            <strong>${escapeHtml(sev)}</strong>
            <span>${count} CVE(s)</span>
          </div>
          <div class="bar-track">
            <div class="bar-fill" style="width:${pct}%;background:${sevColors[sev]}"></div>
          </div>
        </div>
      `;
    })
    .join("");

  // Render license compliance distribution bars
  const maxComp = Math.max(1, s.sbom_components_total);
  const licColors = {
    permissive: "var(--accent-emerald)",
    "weak-copyleft": "var(--accent-amber)",
    "strong-copyleft": "var(--accent-crimson)",
    restricted: "var(--accent-crimson)",
    unknown: "var(--text-muted)"
  };
  document.getElementById("licenseBars").innerHTML = Object.entries(
    s.licenses_by_category
  )
    .map(([cat, count]) => {
      const pct = Math.round((count / maxComp) * 100);
      return `
        <div class="bar-row">
          <div class="bar-label-line">
            <strong>${escapeHtml(cat)}</strong>
            <span>${count} package(s)</span>
          </div>
          <div class="bar-track">
            <div class="bar-fill" style="width:${pct}%;background:${licColors[cat] || "var(--accent-slate)"}"></div>
          </div>
        </div>
      `;
    })
    .join("");

  // Render recent promotions table
  const promoBody = document.getElementById("overviewPromotionsTable");
  promoBody.innerHTML = overview.recent_promotions
    .map(
      (p) => `
      <tr>
        <td class="mono">#${p.id}</td>
        <td><strong>${escapeHtml(p.repository_name)}/${escapeHtml(p.artifact_name)}:${escapeHtml(p.artifact_version)}</strong></td>
        <td>${envPill(p.source_env)} &rarr; ${envPill(p.target_env)}</td>
        <td>${decisionPill(p.decision)} ${p.dry_run ? '<span class="pill pill-slate">DRY-RUN</span>' : ""}</td>
        <td>${escapeHtml((p.reasons || [])[0] || "")}</td>
        <td>${escapeHtml(p.promoted_by)}</td>
        <td class="mono">${escapeHtml(p.created_at)}</td>
      </tr>
    `
    )
    .join("");
}

/* ---- Repositories & Artifacts Tab ---- */
async function loadRepositoriesAndArtifacts() {
  const envFilter = document.getElementById("filterArtifactEnv").value;
  const qs = envFilter ? `?environment=${encodeURIComponent(envFilter)}` : "";

  const [reposData, artifactsData] = await Promise.all([
    apiFetch("/api/v1/repositories"),
    apiFetch(`/api/v1/artifacts${qs}`)
  ]);

  document.getElementById("repoCountBadge").textContent = `${reposData.count} namespaces`;
  document.getElementById("repositoriesList").innerHTML = reposData.items
    .map(
      (r) => `
      <div class="repo-item">
        <div>
          <strong>${escapeHtml(r.name)}</strong>
          <div class="muted-note">${escapeHtml(r.description || "No description")}</div>
        </div>
        <div style="text-align:right">
          <span class="pill pill-slate">${escapeHtml(r.artifact_type)}</span>
          <div class="kpi-meta" style="margin-top:4px">${r.artifact_count} artifact(s)</div>
        </div>
      </div>
    `
    )
    .join("");

  const tbody = document.getElementById("artifactsTableBody");
  tbody.innerHTML = artifactsData.items
    .map((a) => {
      const shortDigest = a.digest.slice(0, 23) + "...";
      const cveSummary =
        a.critical_count > 0
          ? `<span class="pill pill-crimson">${a.critical_count} CRIT / ${a.high_count} HIGH</span>`
          : a.high_count > 0
          ? `<span class="pill pill-amber">${a.high_count} HIGH</span>`
          : `<span class="pill pill-emerald">${a.vulnerability_count} Low/Clean</span>`;
      return `
        <tr>
          <td class="mono">#${a.id}</td>
          <td>
            <strong>${escapeHtml(a.repository_name)}/${escapeHtml(a.name)}:${escapeHtml(a.version)}</strong>
            <div class="kpi-meta">${a.size_bytes} bytes • ${escapeHtml(a.media_type)}</div>
          </td>
          <td>${envPill(a.environment)}</td>
          <td class="mono" title="${escapeHtml(a.digest)}">${escapeHtml(shortDigest)}</td>
          <td><span class="pill pill-slate">${escapeHtml(a.sbom_format)}</span></td>
          <td>${a.component_count} pkgs</td>
          <td>${cveSummary}</td>
          <td>
            <button class="btn btn-secondary btn-sm" onclick="inspectArtifactSbom(${a.id})">
              Inspect SBOM
            </button>
          </td>
        </tr>
      `;
    })
    .join("");

  // Populate promotion selector dropdown
  const selectEl = document.getElementById("promoteArtifactSelect");
  selectEl.innerHTML = artifactsData.items
    .map(
      (a) =>
        `<option value="${a.id}">#${a.id} — ${escapeHtml(a.repository_name)}/${escapeHtml(a.name)}:${escapeHtml(a.version)} [${escapeHtml(a.environment)}]</option>`
    )
    .join("");
}

window.inspectArtifactSbom = async function (artifactId) {
  try {
    const data = await apiFetch(`/api/v1/artifacts/${artifactId}/sbom`);
    const card = document.getElementById("sbomInspectorCard");
    card.classList.remove("hidden");
    document.getElementById("inspectorTitle").textContent =
      `SBOM & Provenance Inspector — ${data.repository}/${data.name}:${data.version}`;

    const compsRows = data.components
      .map(
        (c) => `
        <tr>
          <td><strong>${escapeHtml(c.name)}</strong></td>
          <td class="mono">${escapeHtml(c.version)}</td>
          <td class="mono">${escapeHtml(c.purl)}</td>
          <td>${escapeHtml(c.license_id)}</td>
          <td>${licensePill(c.license_category)}</td>
          <td>${escapeHtml(c.supplier)}</td>
        </tr>
      `
      )
      .join("");

    const vulnRows =
      data.vulnerabilities.length === 0
        ? `<tr><td colspan="5" class="emerald-text">0 vulnerabilities detected in this artifact SBOM.</td></tr>`
        : data.vulnerabilities
            .map(
              (v) => `
            <tr>
              <td class="mono"><strong>${escapeHtml(v.cve_id)}</strong></td>
              <td>${escapeHtml(v.component_name)}</td>
              <td><span class="pill ${v.severity === "CRITICAL" ? "pill-crimson" : "pill-amber"}">${escapeHtml(v.severity)}</span></td>
              <td class="mono">${v.cvss_score}</td>
              <td>${escapeHtml(v.description || v.fixed_version)}</td>
            </tr>
          `
            )
            .join("");

    document.getElementById("inspectorContent").innerHTML = `
      <div class="kpi-meta" style="margin-bottom:0.8rem">
        <strong>Verified SHA-256 Digest:</strong> <code class="mono">${escapeHtml(data.digest)}</code>
        &nbsp;|&nbsp; <strong>SLSA Provenance:</strong> <code class="mono">${escapeHtml(JSON.stringify(data.provenance))}</code>
      </div>
      <h4 style="margin:0.75rem 0 0.4rem">Normalized SBOM Components (${data.component_count})</h4>
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr><th>Package</th><th>Version</th><th>PURL</th><th>License</th><th>Tier</th><th>Supplier</th></tr>
          </thead>
          <tbody>${compsRows}</tbody>
        </table>
      </div>
      <h4 style="margin:1rem 0 0.4rem">Vulnerability Disclosures (${data.vulnerability_count})</h4>
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr><th>CVE ID</th><th>Component</th><th>Severity</th><th>CVSS</th><th>Advisory / Fix</th></tr>
          </thead>
          <tbody>${vulnRows}</tbody>
        </table>
      </div>
    `;
    card.scrollIntoView({ behavior: "smooth" });
  } catch (err) {
    showToast(`Failed to inspect SBOM: ${err.message}`, true);
  }
};

/* ---- Publish Wizard & SHA-256 Computation ---- */
async function computeCurrentPayloadDigest() {
  const contentText = document.getElementById("pubContentText").value;
  try {
    const res = await apiFetch("/api/v1/utils/sha256", {
      method: "POST",
      body: JSON.stringify({ content_text: contentText })
    });
    document.getElementById("pubDigest").value = res.digest;
    return res;
  } catch (err) {
    showToast(`Digest computation failed: ${err.message}`, true);
  }
}

function loadPublishPreset(key) {
  const p = PRESET_SBOMS[key];
  if (!p) return;
  document.getElementById("pubRepo").value = p.repo;
  document.getElementById("pubName").value = p.name;
  document.getElementById("pubVersion").value = p.version;
  document.getElementById("pubContentText").value = p.payloadText;
  document.getElementById("pubSbomJson").value = JSON.stringify(p.sbom, null, 2);
  computeCurrentPayloadDigest();
}

/* ---- Dependency & License Search ---- */
async function runDependencySearch() {
  const q = document.getElementById("searchQueryInput").value.trim();
  const cat = document.getElementById("searchLicenseCatInput").value;
  const env = document.getElementById("searchEnvInput").value;
  const params = new URLSearchParams();
  if (q) params.set("q", q);
  if (cat) params.set("license_category", cat);
  if (env) params.set("environment", env);

  const data = await apiFetch(`/api/v1/search?${params.toString()}`);
  const tbody = document.getElementById("searchResultsTable");
  if (data.items.length === 0) {
    tbody.innerHTML = `<tr><td colspan="7">No matching SBOM dependencies found.</td></tr>`;
    return;
  }
  tbody.innerHTML = data.items
    .map(
      (item) => `
      <tr>
        <td><strong>${escapeHtml(item.component_name)}</strong></td>
        <td class="mono">${escapeHtml(item.component_version)}</td>
        <td class="mono">${escapeHtml(item.purl)}</td>
        <td>${escapeHtml(item.license_id)}</td>
        <td>${licensePill(item.license_category)}</td>
        <td>${escapeHtml(item.repository_name)}/${escapeHtml(item.artifact_name)}:${escapeHtml(item.artifact_version)}</td>
        <td>${envPill(item.environment)}</td>
      </tr>
    `
    )
    .join("");
}

/* ---- Policies & Promotions ---- */
async function loadPolicies() {
  const data = await apiFetch("/api/v1/policies");
  document.getElementById("policiesTableBody").innerHTML = data.items
    .map(
      (p) => `
      <tr>
        <td><strong>${escapeHtml(p.name)}</strong></td>
        <td>${envPill(p.target_env)}</td>
        <td class="mono">${p.max_critical}</td>
        <td class="mono">${p.max_high}</td>
        <td class="mono">${p.max_cvss}</td>
        <td><code>${escapeHtml((p.forbidden_licenses || []).join(", "))}</code></td>
        <td>${p.require_sbom ? "Required" : "Optional"}</td>
      </tr>
    `
    )
    .join("");
}

/* ---- Audit & Backup ---- */
async function loadAuditLog() {
  const data = await apiFetch("/api/v1/audit?limit=80");
  document.getElementById("auditTableBody").innerHTML = data.items
    .map(
      (e) => `
      <tr>
        <td class="mono">#${e.id}</td>
        <td><span class="pill pill-slate">${escapeHtml(e.event_type)}</span></td>
        <td>${escapeHtml(e.actor)}</td>
        <td class="mono">${escapeHtml(e.resource)}</td>
        <td><code class="mono">${escapeHtml(JSON.stringify(e.details))}</code></td>
        <td class="mono">${escapeHtml(e.created_at)}</td>
      </tr>
    `
    )
    .join("");
}

async function refreshAllData() {
  try {
    await Promise.all([
      loadOverview(),
      loadRepositoriesAndArtifacts(),
      runDependencySearch(),
      loadPolicies(),
      loadAuditLog()
    ]);
  } catch (err) {
    showToast(`Telemetry refresh error: ${err.message}`, true);
  }
}

/* ---- Event Listeners ---- */
document.addEventListener("DOMContentLoaded", () => {
  // Navigation tabs
  document.querySelectorAll(".nav-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".nav-btn").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      const tab = btn.dataset.tab;
      document.getElementById(`tab-${tab}`).classList.add("active");
    });
  });

  // Theme toggle
  const savedTheme = localStorage.getItem("pulseregistry_theme") || "dark";
  document.documentElement.setAttribute("data-theme", savedTheme);
  document.getElementById("themeToggleBtn").addEventListener("click", () => {
    const current = document.documentElement.getAttribute("data-theme");
    const next = current === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    localStorage.setItem("pulseregistry_theme", next);
  });

  document.getElementById("refreshAllBtn").addEventListener("click", () => {
    refreshAllData();
    showToast("Supply-chain telemetry refreshed");
  });

  // Create repository form
  document.getElementById("createRepoForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const repo = await apiFetch("/api/v1/repositories", {
        method: "POST",
        body: JSON.stringify({
          name: document.getElementById("repoNameInput").value.trim(),
          artifact_type: document.getElementById("repoTypeInput").value,
          default_env: document.getElementById("repoEnvInput").value,
          description: document.getElementById("repoDescInput").value.trim()
        })
      });
      showToast(`Repository '${repo.name}' created`);
      document.getElementById("repoNameInput").value = "";
      document.getElementById("repoDescInput").value = "";
      await refreshAllData();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("filterArtifactsBtn").addEventListener("click", loadRepositoriesAndArtifacts);
  document.getElementById("closeInspectorBtn").addEventListener("click", () => {
    document.getElementById("sbomInspectorCard").classList.add("hidden");
  });

  // Publish presets & SHA-256 helper
  document.getElementById("presetCleanBtn").addEventListener("click", () => loadPublishPreset("clean"));
  document.getElementById("presetVulnBtn").addEventListener("click", () => loadPublishPreset("vulnerable"));
  document.getElementById("presetSpdxBtn").addEventListener("click", () => loadPublishPreset("spdx"));
  document.getElementById("computeDigestBtn").addEventListener("click", computeCurrentPayloadDigest);
  document.getElementById("pubContentText").addEventListener("input", computeCurrentPayloadDigest);

  document.getElementById("publishArtifactForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const sbomObj = JSON.parse(document.getElementById("pubSbomJson").value);
      const contentText = document.getElementById("pubContentText").value;
      const art = await apiFetch("/api/v1/artifacts", {
        method: "POST",
        body: JSON.stringify({
          repository: document.getElementById("pubRepo").value.trim(),
          name: document.getElementById("pubName").value.trim(),
          version: document.getElementById("pubVersion").value.trim(),
          environment: document.getElementById("pubEnv").value,
          media_type: document.getElementById("pubMediaType").value.trim(),
          content_text: contentText,
          digest: document.getElementById("pubDigest").value.trim(),
          sbom: sbomObj,
          provenance: {
            builder: document.getElementById("pubBuilder").value.trim(),
            slsa_level: 3
          }
        })
      });
      showToast(`Published ${art.repository_name}/${art.name}:${art.version} (${art.component_count} SBOM pkgs)`);
      await refreshAllData();
    } catch (err) {
      showToast(`Publish rejected: ${err.message}`, true);
    }
  });

  // Dependency search form
  document.getElementById("searchDepsForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    await runDependencySearch();
  });

  // Promotion Gate form
  document.getElementById("promoteForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await apiFetch("/api/v1/promote", {
        method: "POST",
        body: JSON.stringify({
          artifact_id: Number(document.getElementById("promoteArtifactSelect").value),
          target_env: document.getElementById("promoteTargetEnv").value,
          promoted_by: document.getElementById("promoteActor").value.trim(),
          dry_run: document.getElementById("promoteDryRun").checked
        })
      });
      const box = document.getElementById("promotionEvaluationResult");
      box.classList.remove("hidden");
      const reasonsHtml = (res.reasons || [])
        .map((r) => `<li>${escapeHtml(r)}</li>`)
        .join("");
      box.innerHTML = `
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:0.5rem">
          <strong>Gate Outcome for ${escapeHtml(res.repository)}/${escapeHtml(res.name)}:${escapeHtml(res.version)}</strong>
          ${decisionPill(res.decision)}
        </div>
        <ul style="padding-left:1.2rem;font-size:0.84rem">${reasonsHtml}</ul>
      `;
      showToast(`Promotion Gate Decision: ${res.decision}`, !res.allowed);
      await refreshAllData();
    } catch (err) {
      showToast(`Promotion evaluation failed: ${err.message}`, true);
    }
  });

  // Policy Upsert form
  document.getElementById("policyForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const forbidden = document
        .getElementById("polForbiddenLicenses")
        .value.split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      const pol = await apiFetch("/api/v1/policies", {
        method: "POST",
        body: JSON.stringify({
          name: document.getElementById("polName").value.trim(),
          target_env: document.getElementById("polTargetEnv").value,
          max_critical: Number(document.getElementById("polMaxCrit").value),
          max_high: Number(document.getElementById("polMaxHigh").value),
          max_medium: 5,
          max_cvss: Number(document.getElementById("polMaxCvss").value),
          forbidden_licenses: forbidden,
          require_sbom: document.getElementById("polRequireSbom").checked,
          disallow_unknown_license: document.getElementById("polDisallowUnknown").checked,
          enabled: true
        })
      });
      showToast(`Saved policy rule '${pol.name}'`);
      await refreshAllData();
    } catch (err) {
      showToast(`Failed to save policy: ${err.message}`, true);
    }
  });

  // Backup & Restore buttons
  document.getElementById("exportBackupBtn").addEventListener("click", async () => {
    try {
      const snap = await apiFetch("/api/v1/admin/backup");
      document.getElementById("backupJsonArea").value = JSON.stringify(snap, null, 2);
      showToast("Atomic JSON snapshot exported");
    } catch (err) {
      showToast(`Backup failed: ${err.message}`, true);
    }
  });

  document.getElementById("restoreBackupBtn").addEventListener("click", async () => {
    try {
      const raw = document.getElementById("backupJsonArea").value.trim();
      if (!raw) {
        showToast("Paste or export a snapshot JSON first", true);
        return;
      }
      const parsed = JSON.parse(raw);
      await apiFetch("/api/v1/admin/restore", {
        method: "POST",
        body: JSON.stringify(parsed)
      });
      showToast("Database state restored from snapshot");
      await refreshAllData();
    } catch (err) {
      showToast(`Restore failed: ${err.message}`, true);
    }
  });

  // Initialize default preset and load live telemetry
  loadPublishPreset("clean");
  refreshAllData();
});
