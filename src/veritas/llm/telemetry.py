"""Local CPU, NVIDIA GPU, and latency telemetry capture for Ollama inference."""

from __future__ import annotations

import os
import platform
import subprocess
import time
from dataclasses import dataclass

from veritas.llm.models import HardwareTelemetry


@dataclass(frozen=True)
class GpuSnapshot:
    """Point-in-time NVIDIA GPU metrics queried via nvidia-smi."""

    name: str | None = None
    vram_total_mib: int | None = None
    vram_used_mib: int | None = None
    utilization_pct: int | None = None


@dataclass(frozen=True)
class TelemetryStart:
    """Start markers captured immediately prior to an Ollama call."""

    wall_start: float
    cpu_start: float
    gpu_before: GpuSnapshot


def query_nvidia_gpu() -> GpuSnapshot:
    """Query local NVIDIA GPU telemetry using fixed literal nvidia-smi arguments."""
    try:
        proc = subprocess.run(
            [
                "nvidia-smi",
                "--query-gpu=name,memory.total,memory.used,utilization.gpu",
                "--format=csv,noheader,nounits",
            ],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return GpuSnapshot()

    if proc.returncode != 0 or not proc.stdout.strip():
        return GpuSnapshot()

    first_line = proc.stdout.strip().splitlines()[0]
    parts = [p.strip() for p in first_line.split(",")]
    if len(parts) < 4:
        return GpuSnapshot()

    def _safe_int(raw: str) -> int | None:
        try:
            return int(float(raw))
        except ValueError:
            return None

    return GpuSnapshot(
        name=parts[0] or None,
        vram_total_mib=_safe_int(parts[1]),
        vram_used_mib=_safe_int(parts[2]),
        utilization_pct=_safe_int(parts[3]),
    )


def get_host_hardware_summary() -> tuple[str, str, str | None]:
    """Return (os_platform, cpu_info, gpu_name) for experiment documentation."""
    os_platform = platform.platform()
    cpu_count = os.cpu_count() or 1
    proc = platform.processor() or platform.machine() or "unknown-cpu"
    cpu_info = f"{proc} ({cpu_count} logical CPUs)"
    gpu = query_nvidia_gpu()
    return os_platform, cpu_info, gpu.name


def begin_telemetry() -> TelemetryStart:
    """Capture wall-clock, process-CPU, and GPU baselines before inference."""
    return TelemetryStart(
        wall_start=time.perf_counter(),
        cpu_start=time.process_time(),
        gpu_before=query_nvidia_gpu(),
    )


def finish_telemetry(
    start: TelemetryStart,
    ollama_metrics: dict[str, int] | None = None,
) -> HardwareTelemetry:
    """Compute elapsed CPU/wall latency and post-inference GPU telemetry."""
    wall_ms = max(0.0, (time.perf_counter() - start.wall_start) * 1000.0)
    cpu_ms = max(0.0, (time.process_time() - start.cpu_start) * 1000.0)
    cpu_count = os.cpu_count() or 1
    cpu_pct = (cpu_ms / wall_ms * 100.0 / cpu_count) if wall_ms > 0.0 else 0.0
    gpu_after = query_nvidia_gpu()

    metrics = ollama_metrics or {}

    def _ns_to_ms(key: str) -> float | None:
        val = metrics.get(key)
        return (val / 1_000_000.0) if isinstance(val, int) and val >= 0 else None

    return HardwareTelemetry(
        wall_latency_ms=round(wall_ms, 3),
        process_cpu_time_ms=round(cpu_ms, 3),
        cpu_count=cpu_count,
        process_cpu_utilization_pct=round(cpu_pct, 2),
        gpu_name=gpu_after.name or start.gpu_before.name,
        gpu_vram_total_mib=gpu_after.vram_total_mib or start.gpu_before.vram_total_mib,
        gpu_vram_used_before_mib=start.gpu_before.vram_used_mib,
        gpu_vram_used_after_mib=gpu_after.vram_used_mib,
        gpu_utilization_pct=gpu_after.utilization_pct,
        ollama_total_duration_ms=_ns_to_ms("total_duration"),
        ollama_eval_duration_ms=_ns_to_ms("eval_duration"),
        ollama_prompt_eval_count=metrics.get("prompt_eval_count"),
        ollama_eval_count=metrics.get("eval_count"),
    )
