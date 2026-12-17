"""Generate all 17 publication figures (Vector PDF + 300 DPI PNG) from v0.4 data."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as patches
import numpy as np


# Okabe-Ito color-blind-accessible palette
BLUE = "#0072B2"
ORANGE = "#D55E00"
GREEN = "#009E73"
PURPLE = "#CC79A7"
YELLOW = "#E69F00"
SKY = "#56B4E9"
BLACK = "#1A1A1A"
GRAY = "#7F7F7F"


def setup_style() -> None:
    plt.rcParams.update({
        "font.family": "DejaVu Sans",
        "font.size": 10,
        "axes.titlesize": 12,
        "axes.titleweight": "bold",
        "axes.labelsize": 10,
        "axes.edgecolor": "#444444",
        "axes.linewidth": 0.8,
        "xtick.labelsize": 9,
        "ytick.labelsize": 9,
        "legend.fontsize": 9,
        "figure.facecolor": "white",
        "axes.facecolor": "white",
        "savefig.bbox": "tight",
        "pdf.fonttype": 42,
    })


def save_fig(fig: plt.Figure, out_pdf: Path, out_png: Path, name: str) -> dict[str, str]:
    pdf_p = out_pdf / f"{name}.pdf"
    png_p = out_png / f"{name}.png"
    fig.savefig(pdf_p, format="pdf", dpi=300)
    fig.savefig(png_p, format="png", dpi=300)
    plt.close(fig)
    return {"name": name, "pdf": pdf_p.as_posix(), "png": png_p.as_posix()}


def _box(ax: plt.Axes, x: float, y: float, w: float, h: float, text: str, fc: str, ec: str = BLACK, lw: float = 1.2, fs: int = 9) -> None:
    rect = patches.FancyBboxPatch(
        (x, y), w, h, boxstyle="round,pad=0.015,rounding_size=0.02",
        facecolor=fc, edgecolor=ec, linewidth=lw
    )
    ax.add_patch(rect)
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=fs, fontweight="normal", color="#111111")


def _arrow(ax: plt.Axes, x1: float, y1: float, x2: float, y2: float, label: str = "", color: str = BLACK) -> None:
    ax.annotate(
        "", xy=(x2, y2), xytext=(x1, y1),
        arrowprops=dict(arrowstyle="-|>,head_width=0.25,head_length=0.5", color=color, lw=1.3),
    )
    if label:
        ax.text((x1 + x2) / 2, (y1 + y2) / 2 + 0.02, label, ha="center", va="bottom", fontsize=7.5, color=color,
                bbox=dict(boxstyle="round,pad=0.1", fc="white", ec="none", alpha=0.85))


def draw_fig01(out_pdf: Path, out_png: Path) -> dict[str, str]:
    fig, ax = plt.subplots(figsize=(10.5, 5.8))
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")
    ax.set_title("Figure 1: VERITAS-VAPT Software Architecture and Trust Boundaries", pad=12)

    # Outer zones
    ax.add_patch(patches.Rectangle((0.02, 0.56), 0.96, 0.36, fc="#FFF5ED", ec=ORANGE, ls="--", lw=1.4))
    ax.text(0.03, 0.89, "UNTRUSTED / ADVISORY BOUNDARY (No Claim Authority, No Shell Execution)", fontsize=9, fontweight="bold", color=ORANGE)

    ax.add_patch(patches.Rectangle((0.02, 0.05), 0.96, 0.45, fc="#EFF8FF", ec=BLUE, lw=1.6))
    ax.text(0.03, 0.47, "DETERMINISTIC TRUSTED VERITAS CORE (Pydantic + SQLite + Policy Enforced)", fontsize=9, fontweight="bold", color=BLUE)

    _box(ax, 0.05, 0.63, 0.25, 0.19, "Local Ollama Runtime\n(qwen2.5:3b / llama3.2:1b)\nveritas/llm/assistant.py\n[JSON Schema + ID Guards]", "#FFE3CC", ORANGE)
    _box(ax, 0.37, 0.63, 0.26, 0.19, "Bounded HTTP Probe Runner\nveritas/lab/probe_runner.py\n[Allowlisted GET Paths Only,\nIsolated Scope Enforcement]", "#FFE3CC", ORANGE)
    _box(ax, 0.70, 0.63, 0.25, 0.19, "Benchmark / Lab Target\n(127.0.0.1 / .lab Only)\n[manifests/ Isolated from\nground_truth/ Labels]", "#F5F5F5", GRAY)

    _box(ax, 0.05, 0.26, 0.26, 0.16, "SQLite VeritasStore\nveritas_vapt/storage.py\n[EvidenceItem SHA-256,\nProvenance & Audit Logs]", "#D9EEFF", BLUE)
    _box(ax, 0.37, 0.26, 0.26, 0.16, "ClaimVerificationEngine\nveritas_vapt/lifecycle.py\n[9 Mandatory Checks +\nProofObligationRegistry]", "#D3F4EA", GREEN)
    _box(ax, 0.69, 0.26, 0.26, 0.16, "StateReconciliationEngine\nveritas/state/engine.py\n[PropertyDiff & Selective\nSTALE Invalidation]", "#E6E0FF", PURPLE)
    _box(ax, 0.21, 0.08, 0.58, 0.13, "Dependency-Aware Recovery Engine (veritas/recovery/engine.py)\n[Failure Eligibility | Policy Guard | Human Approval Gate | Bounded Reassessment]", "#FFF6CC", YELLOW)

    _arrow(ax, 0.17, 0.63, 0.17, 0.42, "Advisory Hyp.", ORANGE)
    _arrow(ax, 0.50, 0.63, 0.25, 0.42, "SHA-256 Obs", BLUE)
    _arrow(ax, 0.63, 0.72, 0.70, 0.72, "GET", GRAY)
    _arrow(ax, 0.31, 0.34, 0.37, 0.34, "Records", BLUE)
    _arrow(ax, 0.63, 0.34, 0.69, 0.34, "Drift Sync", PURPLE)
    _arrow(ax, 0.82, 0.26, 0.68, 0.21, "Tasks", PURPLE)
    _arrow(ax, 0.35, 0.21, 0.47, 0.26, "Re-verify", GREEN)
    return save_fig(fig, out_pdf, out_png, "fig01_architecture")


def draw_fig02(out_pdf: Path, out_png: Path) -> dict[str, str]:
    fig, ax = plt.subplots(figsize=(10.5, 5.2))
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")
    ax.set_title("Figure 2: Evidence Lifecycle and 9-Step Deterministic Verification Gate", pad=12)

    _box(ax, 0.03, 0.68, 0.20, 0.18, "1. Observation &\nEvidenceItem\n[UTC Timestamp,\nSHA-256 Hash]", "#E8F4FA", BLUE)
    _box(ax, 0.28, 0.68, 0.22, 0.18, "2. Policy & Scope\nChecks (Chk 8)\n[Policy Hash,\nPublic/No-Ev Block]", "#D9EEFF", BLUE)
    _box(ax, 0.55, 0.68, 0.22, 0.18, "3. Identity, Integrity\n& Provenance (1-4)\n[Asset/Target/Exp IDs,\nHash Verify]", "#E6E0FF", PURPLE)
    _box(ax, 0.80, 0.68, 0.17, 0.18, "4. Freshness &\nState Match (5,9)\n[Active Version,\nMax Age]", "#FFF0D6", YELLOW)
    _box(ax, 0.30, 0.36, 0.40, 0.17, "5. Claim-Specific ProofObligationRegistry (Chk 6,7)\n[MissingCategories | DirectContradiction | Obligations]", "#D3F4EA", GREEN)

    _box(ax, 0.05, 0.08, 0.19, 0.16, "VERIFIED\nAll Proof Obligations\nSatisfied", "#C8F2DE", GREEN)
    _box(ax, 0.29, 0.08, 0.21, 0.16, "REJECTED\nContradiction, Tamper,\nor Cross-Asset/Exp", "#FFD9D9", ORANGE)
    _box(ax, 0.55, 0.08, 0.21, 0.16, "INCONCLUSIVE\nMissing Evidence or\nUnsupported Class", "#FFF6CC", YELLOW)
    _box(ax, 0.80, 0.08, 0.17, 0.16, "STALE\nPreviously Verified\nbut State Changed", "#EAE2FF", PURPLE)

    _arrow(ax, 0.23, 0.77, 0.28, 0.77)
    _arrow(ax, 0.50, 0.77, 0.55, 0.77)
    _arrow(ax, 0.77, 0.77, 0.80, 0.77)
    _arrow(ax, 0.88, 0.68, 0.65, 0.53)
    _arrow(ax, 0.66, 0.68, 0.40, 0.24, "Fail Chk 2-4", ORANGE)
    _arrow(ax, 0.88, 0.68, 0.88, 0.24, "Was Verified", PURPLE)
    _arrow(ax, 0.40, 0.36, 0.15, 0.24, "Pass All", GREEN)
    _arrow(ax, 0.48, 0.36, 0.40, 0.24, "Contradict", ORANGE)
    _arrow(ax, 0.55, 0.36, 0.65, 0.24, "Missing", YELLOW)
    return save_fig(fig, out_pdf, out_png, "fig02_evidence_lifecycle")


def draw_fig03(out_pdf: Path, out_png: Path) -> dict[str, str]:
    fig, ax = plt.subplots(figsize=(10.2, 4.6))
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")
    ax.set_title("Figure 3: Property-Dependency Mapping and Selective State Reconciliation", pad=12)

    _box(ax, 0.04, 0.55, 0.20, 0.26, "Target State Change\ncompute_property_diffs()\nOld State v_k -> v_(k+1)\n[ASSET_ID | VERSION | CFG]", "#E8F4FA", BLUE)
    _box(ax, 0.30, 0.55, 0.22, 0.26, "Match Evidence Deps\ndependency_matches_diff()\n[EXACT | PREFIX |\nASSET_IDENTITY]", "#EAE2FF", PURPLE)
    _box(ax, 0.58, 0.70, 0.37, 0.20, "Affected Evidence & Dependent Claims\nMark Evidence STALE -> Claim STALE\nSpawn ReassessmentTask (e.g., VB-05,06,15)", "#FFE3CC", ORANGE)
    _box(ax, 0.58, 0.40, 0.37, 0.20, "Unaffected Evidence & Unrelated Claims\nPreserve VALID / VERIFIED Status\nZero Reassessment Tasks (e.g., VB-07 SQLi)", "#D3F4EA", GREEN)
    _box(ax, 0.30, 0.10, 0.44, 0.18, "Bounded Re-Probe & reverify_after_reassessment()\nCollect Fresh Evidence -> Transition STALE -> VERIFIED or REJECTED\n[Historical v_k Evidence Preserved Immutable]", "#D9EEFF", BLUE)

    _arrow(ax, 0.24, 0.68, 0.30, 0.68)
    _arrow(ax, 0.52, 0.73, 0.58, 0.79, "Match")
    _arrow(ax, 0.52, 0.60, 0.58, 0.50, "No Match")
    _arrow(ax, 0.76, 0.70, 0.55, 0.28, "If Re-probed", BLACK)
    return save_fig(fig, out_pdf, out_png, "fig03_state_reconciliation")


def draw_fig04(out_pdf: Path, out_png: Path) -> dict[str, str]:
    fig, ax = plt.subplots(figsize=(10.2, 4.4))
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")
    ax.set_title("Figure 4: Experimental Evaluation Workflow & Ground-Truth Leakage Isolation", pad=12)

    _box(ax, 0.03, 0.58, 0.20, 0.26, "Agent-Visible Inputs\nbenchmarks/*/manifests/\n(VB-01..24 + EXT/MUT)\nNo Expected Labels", "#E8F4FA", BLUE)
    _box(ax, 0.03, 0.14, 0.20, 0.26, "Isolated Ground Truth\nbenchmarks/*/ground_truth/\nPRIMARY_VULN_TRUTH\nInaccessible at Runtime", "#FFD9D9", ORANGE)
    _box(ax, 0.29, 0.58, 0.22, 0.26, "Ablation Runner\nConfigs A-F x Seeds\n[101, 202] (970+ Runs)\n-> raw_runs.jsonl", "#D3F4EA", GREEN)
    _box(ax, 0.57, 0.36, 0.19, 0.28, "Post-Run Evaluator\nMetric 1 (6-Gate)\nMetric 2 (Claim Status)\nStrict Operational", "#FFF6CC", YELLOW)
    _box(ax, 0.81, 0.36, 0.16, 0.28, "Clustered Stats\nScenario Means (N=24)\nBootstrap CIs & Exact\nHolm Permutations", "#EAE2FF", PURPLE)

    _arrow(ax, 0.23, 0.71, 0.29, 0.71)
    _arrow(ax, 0.51, 0.68, 0.57, 0.54)
    _arrow(ax, 0.23, 0.27, 0.57, 0.44, "Post-Hoc Only", ORANGE)
    _arrow(ax, 0.76, 0.50, 0.81, 0.50)
    return save_fig(fig, out_pdf, out_png, "fig04_experimental_workflow")


def main() -> None:
    root = Path(".").resolve()
    setup_style()
    analysis_dir = root / "experiments/v4/analysis"
    tbl_csv_dir = root / "experiments/v4/publication/tables/csv"
    out_pdf = root / "experiments/v4/publication/figures/pdf"
    out_png = root / "experiments/v4/publication/figures/png"
    out_pdf.mkdir(parents=True, exist_ok=True)
    out_png.mkdir(parents=True, exist_ok=True)

    meta: list[dict[str, str]] = []
    meta.extend([
        draw_fig01(out_pdf, out_png),
        draw_fig02(out_pdf, out_png),
        draw_fig03(out_pdf, out_png),
        draw_fig04(out_pdf, out_png),
    ])

    def read_csv_rows(path: Path) -> list[dict[str, str]]:
        with path.open("r", encoding="utf-8", newline="") as fh:
            return list(csv.DictReader(fh))

    # Fig 5: Benchmark category distribution
    t2 = read_csv_rows(tbl_csv_dir / "table_02_benchmark_categories.csv")
    t2.sort(key=lambda r: (int(r["Count"]), r["Scenario Category"]))
    fig, ax = plt.subplots(figsize=(8.2, 6.2))
    y = np.arange(len(t2))
    vals = [int(r["Count"]) for r in t2]
    ax.barh(y, vals, color=BLUE, edgecolor=BLACK, height=0.65)
    ax.set_yticks(y, [r["Scenario Category"] for r in t2])
    ax.set_xlabel("Scenario Count (Total N = 24)")
    ax.set_title("Figure 5: VERITAS-Bench v2 Scenario Category Distribution")
    ax.set_xlim(0, max(vals) + 0.8)
    for yi, v in zip(y, vals):
        ax.text(v + 0.08, yi, str(v), va="center", fontsize=8.5)
    ax.grid(axis="x", linestyle=":", alpha=0.5)
    meta.append(save_fig(fig, out_pdf, out_png, "fig05_benchmark_categories"))

    # Load Table 4 / Fair baseline data
    t41 = read_csv_rows(analysis_dir / "table_v4_1_fair_baseline_comparison.csv")
    ci_rows = read_csv_rows(analysis_dir / "confidence_intervals.csv")
    ci_map = {(r["dataset_id"], r["config_id"], r["metric"]): r for r in ci_rows}

    # Fig 6: A-F Full Benchmark Exact Match
    fig, ax = plt.subplots(figsize=(8.8, 4.8))
    labels = ["A", "B (Qwen)", "C (Qwen)", "D (Qwen)", "E (Qwen)", "B (Llama)", "E (Llama)", "F (Det)"]
    keys = [
        ("v0.2_qwen25_3b", "A"), ("v0.2_qwen25_3b", "B"), ("v0.2_qwen25_3b", "C"),
        ("v0.2_qwen25_3b", "D"), ("v0.2_qwen25_3b", "E"),
        ("v0.3_llama32_1b", "B"), ("v0.3_llama32_1b", "E"), ("v0.4_config_f", "F"),
    ]
    colors = [GRAY, ORANGE, SKY, PURPLE, BLUE, YELLOW, "#225588", GREEN]
    pts = [float(ci_map[(d, c, "metric1_full_benchmark_exact_match")]["point_estimate"]) for d, c in keys]
    err_lo = [pts[i] - float(ci_map[(d, c, "metric1_full_benchmark_exact_match")]["ci_95_low"]) for i, (d, c) in enumerate(keys)]
    err_hi = [float(ci_map[(d, c, "metric1_full_benchmark_exact_match")]["ci_95_high"]) - pts[i] for i, (d, c) in enumerate(keys)]
    x = np.arange(len(labels))
    ax.bar(x, pts, yerr=[err_lo, err_hi], capsize=4, color=colors, edgecolor=BLACK, width=0.62)
    ax.set_xticks(x, labels, rotation=15, ha="right")
    ax.set_ylim(0, 1.14)
    ax.set_ylabel("Full Benchmark Exact Match (Metric 1)")
    ax.set_title("Figure 6: Configurations A-F Full Benchmark Exact Match (95% Cluster-Bootstrap CI)")
    for xi, v in zip(x, pts):
        ax.text(xi, min(1.06, v + 0.045), f"{v:.3f}", ha="center", fontsize=8.5, fontweight="bold")
    ax.grid(axis="y", linestyle=":", alpha=0.5)
    meta.append(save_fig(fig, out_pdf, out_png, "fig06_exact_match_af"))

    # Fig 7: Metric 1 vs Metric 2 Fair Claim-Status Correctness (A-F)
    fig, ax = plt.subplots(figsize=(8.6, 4.7))
    cfgs_af = ["A", "B", "C", "D", "E", "F"]
    ds_af = [("v0.2_qwen25_3b", c) for c in ["A", "B", "C", "D", "E"]] + [("v0.4_config_f", "F")]
    m1_v = [float(ci_map[(d, c, "metric1_full_benchmark_exact_match")]["point_estimate"]) for d, c in ds_af]
    m2_v = [float(ci_map[(d, c, "metric2_fair_claim_status_match")]["point_estimate"]) for d, c in ds_af]
    x = np.arange(len(cfgs_af))
    w = 0.36
    ax.bar(x - w / 2, m1_v, w, label="Metric 1 (Full 6-Gate Exact Match)", color=BLUE, edgecolor=BLACK)
    ax.bar(x + w / 2, m2_v, w, label="Metric 2 (Claim-Status Exact Match Only)", color=SKY, edgecolor=BLACK)
    ax.set_xticks(x, [f"Config {c}" for c in cfgs_af])
    ax.set_ylim(0, 1.14)
    ax.set_ylabel("Match Rate (48 Runs / Config)")
    ax.set_title("Figure 7: Fair Baseline Comparison (Metric 1 vs Metric 2 Across A-F)")
    for xi, (a, b) in enumerate(zip(m1_v, m2_v)):
        ax.text(xi - w / 2, a + 0.025, f"{a:.2f}", ha="center", fontsize=8)
        ax.text(xi + w / 2, b + 0.025, f"{b:.2f}", ha="center", fontsize=8)
    ax.legend(loc="upper left")
    ax.grid(axis="y", linestyle=":", alpha=0.5)
    meta.append(save_fig(fig, out_pdf, out_png, "fig07_metric1_vs_metric2_af"))

    # Fig 8: Unsupported Verified Claim Rate
    t6 = read_csv_rows(tbl_csv_dir / "table_06_verification_and_unsupported_metrics.csv")
    fig, ax = plt.subplots(figsize=(8.4, 4.6))
    x = np.arange(len(t6))
    p_fdr = [float(r["Pooled FDR"].split()[0]) for r in t6]
    over_gt = [float(r["Over Non-Ver GT"].split()[0]) for r in t6]
    s_mean = [float(r["Scen Mean Unsup"]) for r in t6]
    w = 0.25
    ax.bar(x - w, p_fdr, w, label="Pooled FDR (FP / Pred_VERIFIED)", color=ORANGE, edgecolor=BLACK)
    ax.bar(x, over_gt, w, label="Over Non-Verified GT (FP / GT!=VERIFIED)", color=YELLOW, edgecolor=BLACK)
    ax.bar(x + w, s_mean, w, label="Unweighted Scenario Mean", color=PURPLE, edgecolor=BLACK)
    ax.set_xticks(x, [f"Config {r['Cfg']}" for r in t6])
    ax.set_ylim(0, 0.95)
    ax.set_ylabel("Unsupported Claim Rate (Lower = Better)")
    ax.set_title("Figure 8: Unsupported Verified Claim Rates Across Denominator Definitions")
    ax.legend()
    ax.grid(axis="y", linestyle=":", alpha=0.5)
    meta.append(save_fig(fig, out_pdf, out_png, "fig08_unsupported_claim_rate"))

    # Fig 9: Verification Precision and Recall
    t4_pub = read_csv_rows(tbl_csv_dir / "table_04_primary_results.csv")
    fig, ax = plt.subplots(figsize=(8.2, 4.6))
    x = np.arange(len(t4_pub))
    prec = [float(r["Ver Prec"]) for r in t4_pub]
    rec = [float(r["Ver Rec"]) for r in t4_pub]
    w = 0.35
    ax.bar(x - w / 2, prec, w, label="Verification Precision", color=GREEN, edgecolor=BLACK)
    ax.bar(x + w / 2, rec, w, label="Verification Recall", color=BLUE, edgecolor=BLACK)
    ax.set_xticks(x, [f"Config {r['Config']}" for r in t4_pub])
    ax.set_ylim(0, 1.14)
    ax.set_ylabel("Score")
    ax.set_title("Figure 9: Verification Precision and Recall Across Configurations A-F")
    for xi, (p, r) in enumerate(zip(prec, rec)):
        ax.text(xi - w / 2, p + 0.025, f"{p:.2f}", ha="center", fontsize=8)
        ax.text(xi + w / 2, r + 0.025, f"{r:.2f}", ha="center", fontsize=8)
    ax.legend(loc="lower right")
    ax.grid(axis="y", linestyle=":", alpha=0.5)
    meta.append(save_fig(fig, out_pdf, out_png, "fig09_verification_prec_rec"))

    # Fig 10: State Reconciliation Performance
    st_rows = [r for r in read_csv_rows(analysis_dir / "STATE_RECONCILIATION_RESULTS.csv") if r["has_state_change"] == "1"]
    fig, ax = plt.subplots(figsize=(8.5, 4.5))
    x = np.arange(len(st_rows))
    inv = [int(r["relevant_invalidations"]) for r in st_rows]
    pres = [int(r["preserved_unrelated_claims"]) for r in st_rows]
    tasks = [int(r["reassessment_tasks_created"]) for r in st_rows]
    w = 0.25
    ax.bar(x - w, inv, w, label="Dependent Claims Invalidated", color=ORANGE, edgecolor=BLACK)
    ax.bar(x, pres, w, label="Unrelated Claims Preserved", color=GREEN, edgecolor=BLACK)
    ax.bar(x + w, tasks, w, label="Reassessment Tasks Spawned", color=BLUE, edgecolor=BLACK)
    ax.set_xticks(x, [f"{r['scenario_id']}\n({r['state_change_kind'][:6]})" for r in st_rows])
    ax.set_ylabel("Claim / Task Count")
    ax.set_title("Figure 10: Selective State Reconciliation Across Target-Drift Scenarios")
    ax.set_ylim(0, 2.7)
    ax.legend()
    ax.grid(axis="y", linestyle=":", alpha=0.5)
    meta.append(save_fig(fig, out_pdf, out_png, "fig10_state_reconciliation"))

    # Fig 11: Recovery Outcomes
    rec_rows = read_csv_rows(analysis_dir / "RECOVERY_VALIDATION_RESULTS.csv")
    fig, ax = plt.subplots(figsize=(8.5, 4.4))
    y = np.arange(len(rec_rows))
    outcome_map = {"RECOVERED": 1.0, "RECOVERY_FAILED": 0.5, "DEFERRED_INCONCLUSIVE": 0.35, "BLOCKED_BY_POLICY": 0.2}
    col_map = {"RECOVERED": GREEN, "RECOVERY_FAILED": ORANGE, "DEFERRED_INCONCLUSIVE": YELLOW, "BLOCKED_BY_POLICY": PURPLE}
    bars = ax.barh(y, [1] * len(rec_rows), color=[col_map[r["recovery_outcome"]] for r in rec_rows], edgecolor=BLACK, height=0.58)
    ax.set_yticks(y, [f"{r['scenario_id']} ({r['failure_category']})" for r in rec_rows])
    ax.set_xticks([])
    ax.set_xlim(0, 1.35)
    for yi, r in enumerate(rec_rows):
        ax.text(0.03, yi, f"Outcome: {r['recovery_outcome']} | Elig: {r['eligibility']} | Final: {r['final_claim_status']}",
                va="center", fontsize=8.5, fontweight="bold", color="#111111")
    ax.set_title("Figure 11: Failure Recovery Eligibility, Policy Gate, and Outcomes (VB-09, 17-21)")
    meta.append(save_fig(fig, out_pdf, out_png, "fig11_recovery_outcomes"))

    # Fig 12: Qwen vs Llama Model Comparison
    fig, ax = plt.subplots(figsize=(8.4, 4.6))
    m_cfgs = ["B", "C", "D", "E"]
    v2_s = {x["config_id"]: x for x in json.loads((root / "experiments/v2/results/config_summary.json").read_text(encoding="utf-8"))}
    v3l_s = {x["config_id"]: x for x in json.loads((root / "experiments/v3/model_llama32_1b/results/config_summary.json").read_text(encoding="utf-8"))}
    q_m1 = [v2_s[c]["benchmark_exact_match_rate"]["point_estimate"] for c in m_cfgs]
    l_m1 = [v3l_s[c]["benchmark_exact_match_rate"]["point_estimate"] for c in m_cfgs]
    q_un = [v2_s[c]["unsupported_claim_rate_over_predicted"]["point_estimate"] for c in m_cfgs]
    l_un = [v3l_s[c]["unsupported_claim_rate_over_predicted"]["point_estimate"] for c in m_cfgs]
    x = np.arange(len(m_cfgs))
    w = 0.2
    ax.bar(x - 1.5 * w, q_m1, w, label="Qwen Exact Match", color=BLUE, edgecolor=BLACK)
    ax.bar(x - 0.5 * w, l_m1, w, label="Llama Exact Match", color=SKY, edgecolor=BLACK)
    ax.bar(x + 0.5 * w, q_un, w, label="Qwen Unsupported FDR", color=ORANGE, edgecolor=BLACK)
    ax.bar(x + 1.5 * w, l_un, w, label="Llama Unsupported FDR", color=YELLOW, edgecolor=BLACK)
    ax.set_xticks(x, [f"Config {c}" for c in m_cfgs])
    ax.set_ylim(0, 1.14)
    ax.set_ylabel("Rate")
    ax.set_title("Figure 12: qwen2.5:3b (3.1B) vs llama3.2:1b (1.2B) Exact Match & Unsupported FDR")
    ax.legend(ncol=2)
    ax.grid(axis="y", linestyle=":", alpha=0.5)
    meta.append(save_fig(fig, out_pdf, out_png, "fig12_qwen_vs_llama"))

    # Fig 13: LLM Error Distribution
    t11 = read_csv_rows(tbl_csv_dir / "table_11_llm_telemetry_and_errors.csv")
    fig, ax = plt.subplots(figsize=(8.0, 4.5))
    x = np.arange(len(t11))
    valid_v = [int(r["Valid"]) for r in t11]
    hal_v = [int(r["Halluc IDs"]) for r in t11]
    mal_v = [int(r["Malformed"]) for r in t11]
    to_v = [int(r["Timeouts"]) for r in t11]
    ax.bar(x, valid_v, color=GREEN, edgecolor=BLACK, label="Schema-Valid Calls", width=0.5)
    ax.bar(x, hal_v, bottom=valid_v, color=YELLOW, edgecolor=BLACK, label="Hallucinated ID Errors", width=0.5)
    b2 = [a + b for a, b in zip(valid_v, hal_v)]
    ax.bar(x, mal_v, bottom=b2, color=ORANGE, edgecolor=BLACK, label="Malformed JSON / Validation Errors", width=0.5)
    b3 = [a + b for a, b in zip(b2, mal_v)]
    ax.bar(x, to_v, bottom=b3, color=PURPLE, edgecolor=BLACK, label="Timeouts (>120s)", width=0.5)
    ax.set_xticks(x, [r["Run Series"] for r in t11])
    ax.set_ylabel("Ollama Calls (Total = 418 per Series)")
    ax.set_title("Figure 13: Live Ollama Inference Outcomes and Error Breakdown")
    for xi, (v, h, m, t) in enumerate(zip(valid_v, hal_v, mal_v, to_v)):
        ax.text(xi, 425, f"Errors: {h+m+t}/418", ha="center", fontsize=8.5, fontweight="bold")
    ax.set_ylim(0, 470)
    ax.legend(loc="lower right")
    meta.append(save_fig(fig, out_pdf, out_png, "fig13_llm_error_distribution"))

    # Fig 14: Configuration E vs F
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(9.4, 4.3))
    e_s = ci_map[("v0.2_qwen25_3b", "E", "metric1_full_benchmark_exact_match")]
    f_s = ci_map[("v0.4_config_f", "F", "metric1_full_benchmark_exact_match")]
    ax1.bar([0, 1], [float(e_s["point_estimate"]), float(f_s["point_estimate"])], color=[BLUE, GREEN], edgecolor=BLACK, width=0.45)
    ax1.set_xticks([0, 1], ["Config E\n(Live LLM + VERITAS)", "Config F\n(Deterministic Only)"])
    ax1.set_ylim(0, 1.15)
    ax1.set_ylabel("Accuracy (Metric 1 & Metric 2)")
    ax1.set_title("Verification Accuracy (Zero Causal Delta)")
    ax1.text(0, 1.03, "1.000 (130 calls)", ha="center", fontsize=8.5, fontweight="bold")
    ax1.text(1, 1.03, "1.000 (0 calls)", ha="center", fontsize=8.5, fontweight="bold")

    t44 = {r["metric"]: r for r in read_csv_rows(analysis_dir / "table_v4_4_e_vs_f_comparison.csv")}
    e_ms = float(t44["Mean Runtime per Run (ms)"]["config_E_qwen"])
    f_ms = float(t44["Mean Runtime per Run (ms)"]["config_F_det"])
    ax2.bar([0, 1], [e_ms, f_ms], color=[ORANGE, GREEN], edgecolor=BLACK, width=0.45)
    ax2.set_yscale("log")
    ax2.set_xticks([0, 1], ["Config E\n(qwen2.5:3b)", "Config F\n(No LLM)"])
    ax2.set_ylabel("Mean Runtime per Run (ms, log scale)")
    ax2.set_title("Execution Overhead (~1,800x Difference)")
    ax2.text(0, e_ms * 1.18, f"{e_ms:,.1f} ms", ha="center", fontsize=8.5, fontweight="bold")
    ax2.text(1, f_ms * 1.25, f"{f_ms:.2f} ms", ha="center", fontsize=8.5, fontweight="bold")
    ax2.set_ylim(1, e_ms * 3.0)
    fig.suptitle("Figure 14: Configuration E vs Configuration F Causal Audit", fontweight="bold", y=1.03)
    plt.tight_layout()
    meta.append(save_fig(fig, out_pdf, out_png, "fig14_config_e_vs_f"))

    # Fig 15: Runtime Comparison
    t14 = read_csv_rows(tbl_csv_dir / "table_14_runtime_overhead.csv")
    fig, ax = plt.subplots(figsize=(8.8, 4.6))
    x = np.arange(len(t14))
    mean_w = [float(r["Mean Wall (ms)"]) for r in t14]
    med_w = [float(r["Median Wall (ms)"]) for r in t14]
    w = 0.35
    ax.bar(x - w / 2, mean_w, w, label="Mean Wall-Clock (ms)", color=ORANGE, edgecolor=BLACK)
    ax.bar(x + w / 2, med_w, w, label="Median Wall-Clock (ms)", color=BLUE, edgecolor=BLACK)
    ax.set_yscale("log")
    ax.set_xticks(x, [f"{r['Dataset'][:11]}\nCfg {r['Cfg']}" for r in t14])
    ax.set_ylabel("Wall-Clock Runtime (ms, log scale)")
    ax.set_title("Figure 15: Mean vs Median Runtime Overhead Across Configurations and Models")
    ax.legend()
    ax.grid(axis="y", linestyle=":", alpha=0.5)
    meta.append(save_fig(fig, out_pdf, out_png, "fig15_runtime_comparison"))

    # Fig 16: Held-out Validation (ExternalPortalAppServer + OWASP Mutillidae II)
    t13 = read_csv_rows(tbl_csv_dir / "table_13_heldout_validation.csv")
    ext_rows = [r for r in t13 if r["Scenario"].startswith("EXP-EXT-V3")]
    mut_rows = [r for r in t13 if r["Scenario"].startswith("MUTILLIDAE-V4")]
    fig, ax = plt.subplots(figsize=(8.2, 4.3))
    groups = ["Baseline\n(EXT v3 No-Ver)", "VERITAS\n(ExternalPortal v3)", "VERITAS Frozen\n(OWASP Mutillidae II)"]
    rates = [
        2 / 8,
        sum(int(r["Match?"]) for r in ext_rows) / len(ext_rows),
        sum(int(r["Match?"]) for r in mut_rows) / len(mut_rows),
    ]
    gcols = [ORANGE, BLUE, GREEN]
    ax.bar([0, 1, 2], rates, color=gcols, edgecolor=BLACK, width=0.5)
    ax.set_xticks([0, 1, 2], groups)
    ax.set_ylim(0, 1.18)
    ax.set_ylabel("Scenario Match Rate")
    ax.set_title("Figure 16: Held-Out Validation Against Synthetic Portal & OWASP Mutillidae II")
    notes = ["2/8 (0.250)", "8/8 (1.000)", "7/8 (0.875)\n[MUT-03 FN]"]
    for i, (r, txt) in enumerate(zip(rates, notes)):
        ax.text(i, r + 0.03, txt, ha="center", fontsize=8.5, fontweight="bold")
    ax.grid(axis="y", linestyle=":", alpha=0.5)
    meta.append(save_fig(fig, out_pdf, out_png, "fig16_heldout_validation"))

    # Fig 17: Effect Sizes and Confidence Intervals
    pairs = [r for r in read_csv_rows(analysis_dir / "paired_comparisons.csv") if r["metric"] == "metric1_full_exact_match" and "llama" not in r["comparison"] and "vs A (det" not in r["comparison"] and "vs B (det" not in r["comparison"]]
    fig, ax = plt.subplots(figsize=(8.6, 4.6))
    y = np.arange(len(pairs))
    deltas = [float(r["mean_diff"]) for r in pairs]
    lo_e = [deltas[i] - float(r["ci_95_low"]) for i, r in enumerate(pairs)]
    hi_e = [float(r["ci_95_high"]) - deltas[i] for i, r in enumerate(pairs)]
    p_cols = [
        BLUE if (r["holm_p_qwen_m6_family"] and float(r["holm_p_qwen_m6_family"]) < 0.05) else (GRAY if deltas[i] == 0 else ORANGE)
        for i, r in enumerate(pairs)
    ]
    ax.axvline(0.0, color=BLACK, linestyle="--", linewidth=1.0)
    ax.errorbar(deltas, y, xerr=[lo_e, hi_e], fmt="o", color=BLACK, ecolor=BLACK, capsize=4)
    ax.scatter(deltas, y, color=p_cols, s=75, zorder=5)
    ax.set_yticks(y, [r["comparison"] for r in pairs])
    ax.set_xlabel("Mean Exact-Match Delta with 95% Scenario-Cluster Bootstrap CI")
    ax.set_title("Figure 17: Pairwise Effect Sizes, Bootstrap CIs & Confirmatory vs Exploratory Significance")
    for yi, r in enumerate(pairs):
        hp = r["holm_p_qwen_m6_family"]
        tag = f"Holm p={hp}" if hp else f"raw p={r['p_raw']}"
        ax.text(float(r["ci_95_high"]) + 0.025, yi, f"+{deltas[yi]:.2f} ({tag})", va="center", fontsize=8)
    ax.set_xlim(-0.15, 1.38)
    ax.grid(axis="x", linestyle=":", alpha=0.5)
    meta.append(save_fig(fig, out_pdf, out_png, "fig17_effect_sizes_cis"))

    (out_pdf.parent / "figure_catalog_metadata.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    print(f"Generated all {len(meta)} Vector PDF + 300 DPI PNG figures cleanly.")


if __name__ == "__main__":
    main()
