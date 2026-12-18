"""Export static Netlify-ready bundle in site/ using only Python stdlib."""

from __future__ import annotations

import importlib.util
import json
import shutil
import sys
from pathlib import Path


def _load_repository_class(root: Path):
    loader_path = root / "src" / "veritas" / "web" / "data_loader.py"
    spec = importlib.util.spec_from_file_location("veritas_web_data_loader", loader_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load {loader_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module.ResearchArtifactRepository


def build_site(root_dir: Path | str | None = None, out_dir: Path | str | None = None) -> dict[str, int]:
    root = Path(root_dir or Path(__file__).resolve().parents[1]).resolve()
    site = Path(out_dir or (root / "site")).resolve()
    if site.exists():
        shutil.rmtree(site)

    static_src = root / "src" / "veritas" / "web" / "static"
    (site / "static").mkdir(parents=True, exist_ok=True)
    (site / "api" / "tables").mkdir(parents=True, exist_ok=True)
    (site / "figures" / "png").mkdir(parents=True, exist_ok=True)
    (site / "figures" / "pdf").mkdir(parents=True, exist_ok=True)

    shutil.copy2(static_src / "index.html", site / "index.html")
    shutil.copy2(static_src / "styles.css", site / "static" / "styles.css")
    shutil.copy2(static_src / "app.js", site / "static" / "app.js")

    repo_cls = _load_repository_class(root)
    repo = repo_cls(root)

    api_payloads = {
        "overview.json": repo.get_overview(),
        "baselines.json": repo.get_baselines(),
        "statistics.json": repo.get_statistics(),
        "state-recovery.json": repo.get_state_and_recovery(),
        "heldout.json": repo.get_heldout(),
        "llm-telemetry.json": repo.get_llm_telemetry(),
        "claims.json": repo.get_claims(),
        "tables.json": repo.list_tables(),
        "figures.json": repo.list_figures(),
    }
    for fname, data in api_payloads.items():
        (site / "api" / fname).write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

    table_count = 0
    for meta in repo.list_tables():
        csv_name = Path(meta["csv_path"]).name
        tbl = repo.get_table(csv_name)
        if tbl is not None:
            (site / "api" / "tables" / f"{csv_name}.json").write_text(
                json.dumps(tbl, indent=2) + "\n", encoding="utf-8"
            )
            table_count += 1

    png_src = root / "experiments" / "v4" / "publication" / "figures" / "png"
    pdf_src = root / "experiments" / "v4" / "publication" / "figures" / "pdf"
    png_count = 0
    pdf_count = 0
    for p in sorted(png_src.glob("*.png")):
        shutil.copy2(p, site / "figures" / "png" / p.name)
        png_count += 1
    for p in sorted(pdf_src.glob("*.pdf")):
        shutil.copy2(p, site / "figures" / "pdf" / p.name)
        pdf_count += 1

    return {
        "api_files": len(api_payloads),
        "table_files": table_count,
        "png_files": png_count,
        "pdf_files": pdf_count,
    }


def main() -> None:
    counts = build_site()
    print(f"Built static Netlify site in site/: {json.dumps(counts)}")


if __name__ == "__main__":
    main()
