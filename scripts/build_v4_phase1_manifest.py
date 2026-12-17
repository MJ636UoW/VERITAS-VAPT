"""Build Phase 1 ENVIRONMENT_MANIFEST.json for VERITAS-VAPT v0.4-final-validation."""

from __future__ import annotations

import hashlib
import json
import platform
import subprocess
import sys
from pathlib import Path

from veritas.llm.prompts import PROMPT_TEMPLATES, PROMPT_VERSION
from veritas_vapt.models import utc_now


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> None:
    root = Path(".").resolve()
    git_commit = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    git_branch = subprocess.check_output(
        ["git", "rev-parse", "--abbrev-ref", "HEAD"], text=True
    ).strip()
    pip_list = json.loads(
        subprocess.check_output(
            [sys.executable, "-m", "pip", "list", "--format=json"], text=True
        )
    )
    gpu_csv = subprocess.check_output(
        [
            "nvidia-smi",
            "--query-gpu=name,memory.total,driver_version",
            "--format=csv,noheader",
        ],
        text=True,
    ).strip()

    frozen_files = sorted(
        [
            *Path("src/veritas_vapt").rglob("*.py"),
            Path("src/veritas/lab/probe_runner.py"),
            Path("src/veritas/state/engine.py"),
            Path("src/veritas/state/rules.py"),
            Path("src/veritas/recovery/engine.py"),
            Path("src/veritas/recovery/rules.py"),
            Path("src/veritas/bench/evaluator.py"),
        ]
    )

    manifest = {
        "research_version": "v0.4-final-validation",
        "generated_at_utc": utc_now().isoformat(),
        "git_branch": git_branch,
        "git_base_commit": git_commit,
        "preserved_tags": ["v0.2.0-research-freeze"],
        "framework_pyproject_version": "0.1.0",
        "benchmark_v1_scenarios": len(list(Path("benchmarks/veritas_bench/manifests").glob("VB-*.json"))),
        "benchmark_v2_scenarios": len(list(Path("benchmarks/veritas_bench_v2/manifests").glob("VB-*.json"))),
        "external_v3_scenarios": len(list(Path("benchmarks/external_validation_v3/manifests").glob("EXT-*.json"))),
        "dataset_release_version": Path("releases/v0.1.0/veritas-vapt-dataset-v0.1.0/DATASET_VERSION").read_text(encoding="utf-8").strip(),
        "python_version": sys.version,
        "os_platform": platform.platform(),
        "machine": platform.machine(),
        "processor": platform.processor(),
        "hardware": {
            "logical_cpus": 16,
            "system_ram_gib_reported_v2": 15.4,
            "gpu_nvidia_smi": gpu_csv,
        },
        "ollama": {
            "client_version": "0.32.13",
            "models": {
                "qwen2.5:3b": {
                    "digest_sha256": "357c53fb659c5076de1d65ccb0b397446227b71a42be9d1603d46168015c9e4b",
                    "parameter_size": "3.1B",
                    "quantization_level": "Q4_K_M",
                    "source_artifact": "experiments/v2/results/live_llm_telemetry_summary.json",
                },
                "llama3.2:1b": {
                    "digest_sha256": "baf6a787fdffd633537aa2eb51cfd54cb93ff08e28040095462bb63daf552878",
                    "parameter_size": "1.2B",
                    "quantization_level": "Q8_0",
                    "source_artifact": "experiments/v3/model_llama32_1b/results/live_llm_telemetry_summary.json",
                },
            },
        },
        "prompt_version": PROMPT_VERSION,
        "prompt_sha256": {k: v.prompt_sha256 for k, v in sorted(PROMPT_TEMPLATES.items())},
        "verification_policy_version": "policy-v0.2.0",
        "pip_dependencies": pip_list,
        "frozen_engine_sha256": {
            p.as_posix(): sha256_file(root / p) for p in frozen_files if (root / p).exists()
        },
    }

    out = root / "docs" / "v4" / "ENVIRONMENT_MANIFEST.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {out} ({len(manifest['frozen_engine_sha256'])} frozen source hashes)")


if __name__ == "__main__":
    main()
