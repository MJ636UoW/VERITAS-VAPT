"""Build and audit versioned GitHub & DOI-ready Zenodo dataset packages (dry-run only)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from veritas.release.models import DatasetReleaseConfig
from veritas.release.packager import build_dataset_release


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Build and audit VERITAS-VAPT release packages without publishing."
    )
    parser.add_argument("--version", default="0.1.0", help="Dataset/release semantic version.")
    parser.add_argument("--tag", default="v0.1.0", help="Release tag name.")
    parser.add_argument("--root", default=".", help="Repository root directory.")
    args = parser.parse_args()

    cfg = DatasetReleaseConfig(dataset_version=args.version, tag_name=args.tag)
    summary = build_dataset_release(cfg, root_dir=Path(args.root).resolve())
    audit = summary.audit_report

    print(f"Dataset Version: {summary.dataset_version} (Tag: {summary.tag_name})")
    print(f"Public Dataset Package: {summary.public_package_dir} ({summary.public_file_count} files)")
    print(f"Public Archive: {summary.public_archive_path}")
    print(f"Separate Eval Package: {summary.eval_package_dir} ({summary.eval_file_count} files)")
    print(f"Eval Archive: {summary.eval_archive_path}")
    print(f"Audit Report: {summary.audit_report_path}")
    print(
        f"Audit Passed: {audit.passed} | ReadyToPublish: {audit.ready_to_publish} | "
        f"Published: {audit.published} | FilesScanned: {audit.files_scanned} | "
        f"RecordsScanned: {audit.records_scanned}"
    )
    print(
        f"Findings -> secrets={audit.secret_findings}, pii={audit.pii_findings}, "
        f"network/host={audit.network_findings}, leakage={audit.leakage_findings}, "
        f"license/disclosure={audit.license_disclosure_findings}"
    )

    if not audit.passed:
        for finding in audit.findings:
            print(
                f"  [FAIL] {finding.category.value} | {finding.file_path} | {finding.detail}",
                file=sys.stderr,
            )
        sys.exit(2)


if __name__ == "__main__":
    main()
