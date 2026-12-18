"use strict";

function esc(val) {
  return String(val ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function statusTag(val) {
  const s = String(val ?? "");
  if (["VERIFIED", "SUPPORTED", "RECOVERED", "APPROVED", "1", "true", "True"].includes(s)) {
    return `<span class="tag tag-green">${esc(s)}</span>`;
  }
  if (["PARTIALLY_SUPPORTED", "STALE", "INCONCLUSIVE", "DEFERRED_INCONCLUSIVE"].includes(s)) {
    return `<span class="tag tag-amber">${esc(s)}</span>`;
  }
  if (["REJECTED", "UNSUPPORTED", "RECOVERY_FAILED", "BLOCKED_BY_POLICY", "DENIED", "false", "False", "0"].includes(s)) {
    return `<span class="tag tag-red">${esc(s)}</span>`;
  }
  return esc(s);
}

function buildTable(columns, rows, tagCols = new Set(), warnRowFn = null) {
  const head = columns.map((c) => `<th>${esc(c)}</th>`).join("");
  const body = rows.map((row) => {
    const cls = warnRowFn && warnRowFn(row) ? ' class="row-warn"' : "";
    const cells = columns.map((c) => {
      const v = Array.isArray(row) ? row[c] : row[c];
      return `<td>${tagCols.has(c) ? statusTag(v) : esc(v)}</td>`;
    }).join("");
    return `<tr${cls}>${cells}</tr>`;
  }).join("");
  return `<table><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table>`;
}

async function fetchJson(url) {
  const res = await fetch(url);
  if (!res.ok) throw new Error(`HTTP ${res.status} on ${url}`);
  return res.json();
}

function renderAblationSvg(rows) {
  const box = document.getElementById("ablation-svg-chart");
  const W = 860, H = 250, padL = 48, padB = 34, padT = 28, padR = 20;
  const plotW = W - padL - padR, plotH = H - padT - padB;
  const n = rows.length;
  const grpW = plotW / Math.max(1, n);
  const bw = Math.min(24, grpW / 5);

  let bars = "";
  let labels = "";
  for (let i = 0; i < 5; i++) {
    const y = padT + plotH * (1 - i * 0.25);
    bars += `<line x1="${padL}" y1="${y}" x2="${W - padR}" y2="${y}" stroke="#e2e8f0" stroke-dasharray="3,3"/>`;
    bars += `<text x="${padL - 6}" y="${y + 4}" text-anchor="end" font-size="10" fill="#475569">${(i * 0.25).toFixed(2)}</text>`;
  }
  rows.forEach((r, idx) => {
    const cx = padL + grpW * (idx + 0.5);
    const metrics = [
      { v: parseFloat(r.m1_full_exact_match), col: "#0072B2" },
      { v: parseFloat(r.m2_claim_status_exact_match), col: "#56B4E9" },
      { v: parseFloat(r.strict_operational_success), col: "#009E73" },
      { v: parseFloat(r.pooled_unsupported_rate), col: "#D55E00" },
    ];
    metrics.forEach((m, mi) => {
      const h = Math.max(1, m.v * plotH);
      const x = cx + (mi - 2) * (bw + 2);
      const y = padT + plotH - h;
      bars += `<rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${bw}" height="${h.toFixed(1)}" fill="${m.col}" rx="2"><title>Cfg ${esc(r.config_id)}: ${m.v.toFixed(4)}</title></rect>`;
    });
    labels += `<text x="${cx}" y="${H - 12}" text-anchor="middle" font-size="11" font-weight="700" fill="#0f172a">Config ${esc(r.config_id)}</text>`;
  });

  const legend = [
    ["Metric 1 (Full)", "#0072B2", 52],
    ["Metric 2 (Claim Status)", "#56B4E9", 175],
    ["Strict Operational", "#009E73", 340],
    ["Pooled Unsupported FDR", "#D55E00", 485],
  ].map(([txt, col, lx]) => `<rect x="${lx}" y="6" width="11" height="11" fill="${col}" rx="2"/><text x="${lx + 15}" y="15" font-size="10.5" fill="#1e293b">${txt}</text>`).join("");

  box.innerHTML = `<svg viewBox="0 0 ${W} ${H}" width="100%" style="max-height:260px">${legend}${bars}${labels}</svg>`;
}

function openLightbox(pngUrl, title) {
  const modal = document.getElementById("lightbox");
  document.getElementById("lightbox-img").src = pngUrl;
  document.getElementById("lightbox-title").textContent = title || pngUrl;
  document.getElementById("lightbox-pdf").href = pngUrl.replace("/png/", "/pdf/").replace(/\.png$/, ".pdf");
  modal.classList.remove("hidden");
}

function bindEvents(state) {
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      document.getElementById(`tab-${btn.dataset.tab}`).classList.add("active");
    });
  });

  document.getElementById("dataset-select").addEventListener("change", (e) => {
    renderSelectedDataset(state.baselines, e.target.value);
  });

  document.getElementById("table-select").addEventListener("change", async (e) => {
    await loadPublicationTable(e.target.value, state.tablesMeta);
  });

  document.body.addEventListener("click", (e) => {
    const img = e.target.closest(".clickable-fig");
    if (img) {
      openLightbox(img.dataset.png || img.src, img.dataset.title || img.alt);
    }
  });
  document.getElementById("lightbox-close").addEventListener("click", () => {
    document.getElementById("lightbox").classList.add("hidden");
  });
  document.getElementById("lightbox").addEventListener("click", (e) => {
    if (e.target.id === "lightbox") e.target.classList.add("hidden");
  });
}

function renderSelectedDataset(baselines, dsId) {
  const rows = baselines.fair_comparison.filter(
    (r) => r.dataset_id === dsId || r.dataset_id === "v0.4_config_f"
  );
  renderAblationSvg(rows);
  document.getElementById("baselines-table-wrap").innerHTML = buildTable(
    ["dataset_id", "config_id", "n_runs", "m1_full_exact_match", "m1_num_den", "m2_claim_status_exact_match", "m2_num_den", "strict_operational_success", "pooled_unsupported_rate"],
    rows
  );
}

async function loadPublicationTable(filename, metaList) {
  const tbl = await fetchJson(`/api/tables/${encodeURIComponent(filename)}.json`);
  const meta = metaList.find((m) => m.csv_path.endsWith(filename));
  document.getElementById("table-caption").textContent = meta ? `${meta.caption} (${meta.notes})` : "";
  document.getElementById("pub-table-wrap").innerHTML = buildTable(tbl.columns, tbl.rows);
}

async function init() {
  const [overview, baselines, stats, stateRec, heldout, llmTel, claims, tablesMeta, figures] = await Promise.all([
    fetchJson("/api/overview.json"),
    fetchJson("/api/baselines.json"),
    fetchJson("/api/statistics.json"),
    fetchJson("/api/state-recovery.json"),
    fetchJson("/api/heldout.json"),
    fetchJson("/api/llm-telemetry.json"),
    fetchJson("/api/claims.json"),
    fetchJson("/api/tables.json"),
    fetchJson("/api/figures.json"),
  ]);

  document.getElementById("pill-tests").textContent = `${overview.pytest_passed}/${overview.pytest_total} Tests Passed`;

  const kpis = [
    ["Cumulative Ablation Runs", `${overview.cumulative_ablation_runs.toLocaleString()}`, `${overview.live_ollama_runs} live local Ollama + 48 deterministic Config F`],
    ["Config F vs Config E", "1.000 / 1.000", "0 LLM calls · 10.29 ms vs 18,914 ms (>1,800x speedup)"],
    ["OWASP Mutillidae II", `${overview.mutillidae_summary.matched} / ${overview.mutillidae_summary.total}`, "Frozen verifier; 1/8 FN on MUT-03 exposed honestly"],
    ["Automated Suite", `${overview.pytest_passed} / ${overview.pytest_total}`, `${overview.benchmark_v2_scenarios} VB-v2 + 8 EXT + 8 MUT scenarios`],
  ];
  document.getElementById("kpi-grid").innerHTML = kpis.map(([lbl, val, sub]) => `
    <div class="kpi-card">
      <div class="kpi-label">${esc(lbl)}</div>
      <div class="kpi-val">${esc(val)}</div>
      <div class="kpi-sub">${esc(sub)}</div>
    </div>
  `).join("");

  document.getElementById("overview-ef-table").innerHTML = buildTable(
    ["metric", "config_E_qwen", "config_F_det", "delta_E_minus_F"],
    overview.e_vs_f_summary
  );

  const cCounts = overview.claim_status_counts;
  document.getElementById("claim-counts").innerHTML = Object.entries(cCounts)
    .map(([k, v]) => `${statusTag(k)} <span class="muted">${v}</span>`).join(" ");
  document.getElementById("claims-table-wrap").innerHTML = buildTable(
    ["Claim ID", "Proposed scientific claim", "Supporting metric", "Statistical evidence", "Limitations", "Evidence status"],
    claims,
    new Set(["Evidence status"])
  );

  renderSelectedDataset(baselines, "v0.2_qwen25_3b");
  document.getElementById("paired-stats-wrap").innerHTML = buildTable(
    ["comparison", "metric", "k_nonzero_discordant", "mean_diff", "ci_95_low", "ci_95_high", "p_raw", "holm_p_qwen_m6_family", "test_method"],
    stats.paired_comparisons
  );

  document.getElementById("state-table-wrap").innerHTML = buildTable(
    ["scenario_id", "category", "has_state_change", "changed_properties", "relevant_invalidations", "preserved_unrelated_claims", "final_primary_status", "final_secondary_status"],
    stateRec.state_reconciliation,
    new Set(["final_primary_status", "final_secondary_status"]),
    (r) => r.has_state_change === "1"
  );

  document.getElementById("recovery-table-wrap").innerHTML = buildTable(
    ["scenario_id", "failure_category", "eligibility", "approval_status", "recovery_outcome", "final_claim_status"],
    stateRec.recovery_validation,
    new Set(["approval_status", "recovery_outcome", "final_claim_status"])
  );

  const mut = heldout.mutillidae_v4;
  document.getElementById("mutillidae-table-wrap").innerHTML = buildTable(
    ["scenario_id", "expected", "observed", "reason_code", "match"],
    mut.results || [],
    new Set(["observed", "match"]),
    (r) => !r.match
  );

  const ext = heldout.external_portal_v3;
  document.getElementById("external-table-wrap").innerHTML = buildTable(
    ["scenario_id", "condition", "baseline_predicted_status", "observed_final_status", "observed_reason_code", "veritas_passed"],
    ext.scenarios || [],
    new Set(["observed_final_status", "veritas_passed"])
  );

  const telRows = [];
  [["qwen2.5:3b (v0.2)", llmTel.qwen25_3b_v2], ["qwen2.5:3b (v0.3 rep)", llmTel.qwen25_3b_v3_rep], ["llama3.2:1b (v0.3)", llmTel.llama32_1b_v3]].forEach(([label, arr]) => {
    (arr || []).filter((x) => x.config_id !== "A").forEach((x) => {
      telRows.push({
        model_series: label,
        config_id: x.config_id,
        calls: x.total_llm_calls,
        errors: x.total_llm_errors,
        malformed: x.malformed_or_validation_errors,
        hallucinated: x.hallucinated_ref_errors,
        timeouts: x.timeouts,
        prompt_tokens: x.total_prompt_tokens,
        eval_tokens: x.total_eval_tokens,
        mean_inf_ms: x.mean_inference_latency_ms,
      });
    });
  });
  document.getElementById("llm-telemetry-wrap").innerHTML = buildTable(
    ["model_series", "config_id", "calls", "errors", "malformed", "hallucinated", "timeouts", "prompt_tokens", "eval_tokens", "mean_inf_ms"],
    telRows,
    new Set(),
    (r) => r.errors > 20
  );

  document.getElementById("figures-grid").innerHTML = figures.map((f) => `
    <div class="fig-card">
      <img class="clickable-fig" src="${esc(f.png_url)}" data-png="${esc(f.png_url)}" data-title="${esc(f.name)}" alt="${esc(f.name)}" loading="lazy" />
      <div class="fig-card-foot">
        <strong>${esc(f.name)}</strong>
        <a class="link-btn" href="${esc(f.pdf_url)}" target="_blank" rel="noopener">PDF</a>
      </div>
    </div>
  `).join("");

  const tblSel = document.getElementById("table-select");
  tblSel.innerHTML = tablesMeta.map((m) => {
    const fname = m.csv_path.split("/").pop();
    return `<option value="${esc(fname)}">Table ${m.table_number}: ${esc(m.title)}</option>`;
  }).join("");
  if (tablesMeta.length) {
    await loadPublicationTable(tablesMeta[0].csv_path.split("/").pop(), tablesMeta);
  }

  bindEvents({ baselines, tablesMeta });
}

init().catch((err) => {
  document.getElementById("pill-tests").textContent = "Error loading data";
  console.error(err);
});
