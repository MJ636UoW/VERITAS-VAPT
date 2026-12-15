"""Verify live local Ollama daemon, model metadata, and real qwen2.5:3b inference."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

from veritas.llm.client import OllamaClient
from veritas.llm.telemetry import begin_telemetry, finish_telemetry


def main() -> None:
    ollama_exe = Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "Ollama" / "ollama.exe"
    ollama_env = dict(os.environ, OLLAMA_MODELS=r"D:\OllamaModels")

    cli_ver = subprocess.run(
        [str(ollama_exe), "--version"],
        capture_output=True,
        text=True,
        env=ollama_env,
        check=False,
    )
    cli_list = subprocess.run(
        [str(ollama_exe), "list"],
        capture_output=True,
        text=True,
        env=ollama_env,
        check=False,
    )
    cli_ps = subprocess.run(
        [str(ollama_exe), "ps"],
        capture_output=True,
        text=True,
        env=ollama_env,
        check=False,
    )

    client = OllamaClient("http://127.0.0.1:11434", timeout_seconds=180)
    avail = client.is_available()
    if not avail:
        raise RuntimeError("Local Ollama daemon at http://127.0.0.1:11434 is not reachable.")

    meta = client.inspect_model_metadata("qwen2.5:3b", "prompt-v0.5.0", "check")
    tel_start = begin_telemetry()
    raw = client.chat_json(
        "qwen2.5:3b",
        "Return ONLY valid JSON.",
        'Return JSON object: {"status": "live_ok", "model": "qwen2.5:3b", "note": "VERITAS check"}',
        options={"temperature": 0.0, "seed": 101},
    )
    tel = finish_telemetry(tel_start, raw.metrics)

    cli_ps_after = subprocess.run(
        [str(ollama_exe), "ps"],
        capture_output=True,
        text=True,
        env=ollama_env,
        check=False,
    )

    out = {
        "ollama_version_output": (cli_ver.stdout + cli_ver.stderr).strip(),
        "ollama_list_output": cli_list.stdout.strip(),
        "ollama_ps_before": cli_ps.stdout.strip(),
        "ollama_ps_after": cli_ps_after.stdout.strip(),
        "available": avail,
        "model_metadata": meta.model_dump(mode="json"),
        "raw_response_content": raw.content,
        "raw_response_metrics": raw.metrics,
        "telemetry": tel.model_dump(mode="json"),
    }
    out_path = Path("experiments/v2/live_ollama_check.json")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
