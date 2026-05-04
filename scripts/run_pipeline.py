# scripts/run_pipeline.py
"""
CLI entry point for the multi-agent vulnerability remediation pipeline.

Usage:
    python scripts/run_pipeline.py --cve CVE-2022-42969 --file path/to/app.py

Options:
    --cve         CVE identifier (required)
    --file        Path to the Python source file to analyse (required)
    --package     PyPI package name (optional; inferred from NVD if omitted)
    --ecosystem   Package ecosystem (default: PyPI)
    --output-dir  Directory to write patched file and tests (default: output)
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

# Ensure project root is on sys.path when run as a script
_root = Path(__file__).resolve().parent.parent
if str(_root) not in sys.path:
    sys.path.insert(0, str(_root))

from agents.orchestrator.orchestrator import Orchestrator


_BANNER = """
╔══════════════════════════════════════════════════════════════╗
║      Multi-Agent Vulnerability Remediation Pipeline          ║
║      Powered by Claude (Anthropic)                           ║
╚══════════════════════════════════════════════════════════════╝
"""


def _print_banner():
    print(_BANNER)


def _print_summary(result) -> None:
    status = "✅ SUCCESS" if result.success else "❌ FAILED"
    print(f"\n{'=' * 62}")
    print(f"  Pipeline Result: {status}")
    print(f"  CVE:             {result.cve_id}")
    print(f"  File:            {result.target_file}")
    print(f"  Duration:        {result.duration_seconds:.1f}s")
    print(f"  Stages done:     {', '.join(result.stages_completed) or 'none'}")

    if result.error_message:
        print(f"  Error:           {result.error_message}")

    if result.vuln_ctx:
        ctx = result.vuln_ctx
        print(f"\n  ── Vulnerability ──────────────────────────────────────")
        print(f"  Severity:        {ctx.severity.value}  (CVSS {ctx.cvss_score})")
        print(f"  Package:         {ctx.affected_package}")
        print(f"  Fixed in:        {ctx.fixed_version or 'unknown'}")
        print(f"  CWEs:            {', '.join(ctx.cwe_ids) or 'none'}")
        print(f"  Confidence:      {ctx.confidence:.0%}")

    if result.analysis:
        an = result.analysis
        print(f"\n  ── Static Analysis ────────────────────────────────────")
        print(f"  Vulnerable:      {an.is_vulnerable}")
        print(f"  Findings:        {len(an.findings)}")
        if an.findings:
            for f in an.findings:
                print(f"    Line {f.line_number:>4}: {f.function_name} — {f.suspicion_reason}")

    if result.patch:
        p = result.patch
        print(f"\n  ── Patch ──────────────────────────────────────────────")
        print(f"  Diff:            {p.diff_summary}")
        print(f"  Confidence:      {p.confidence:.0%}")

    if result.tests:
        t = result.tests
        print(f"\n  ── Generated Tests ────────────────────────────────────")
        print(f"  Test file:       {t.test_file_path}")
        print(f"  Tests:           {', '.join(t.test_names) or 'none'}")
        print(f"  Covers exploit:  {t.covers_exploit}")
        print(f"  Covers fix:      {t.covers_fix}")

    if result.validation:
        v = result.validation
        print(f"\n  ── Validation ─────────────────────────────────────────")
        print(f"  Passed:          {v.passed}")
        print(f"  Pass rate:       {v.passed_count}/{v.total_tests}")

    print(f"{'=' * 62}\n")


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="run_pipeline",
        description="Automatically patch a Python file for a given CVE.",
    )
    parser.add_argument("--cve", required=True, metavar="CVE-XXXX-XXXXX",
                        help="CVE identifier to remediate")
    parser.add_argument("--file", required=True, dest="file",
                        metavar="PATH", help="Python source file to analyse")
    parser.add_argument("--package", default=None,
                        help="PyPI package name (inferred from NVD if omitted)")
    parser.add_argument("--ecosystem", default="PyPI",
                        help="Package ecosystem (default: PyPI)")
    parser.add_argument("--output-dir", default="output", dest="output_dir",
                        help="Directory for patched file and tests (default: output)")
    return parser.parse_args()


def main() -> int:
    args = _parse_args()
    _print_banner()

    print(f"  CVE:   {args.cve}")
    print(f"  File:  {args.file}")
    print(f"  OutDir:{args.output_dir}\n")

    orchestrator = Orchestrator(
        nvd_api_key=os.environ.get("NVD_API_KEY"),
        anthropic_api_key=os.environ.get("ANTHROPIC_API_KEY"),
        output_dir=args.output_dir,
    )

    result = orchestrator.run(
        cve_id=args.cve,
        target_file=args.file,
        package=args.package,
        ecosystem=args.ecosystem,
    )

    _print_summary(result)
    return 0 if result.success else 1


if __name__ == "__main__":
    sys.exit(main())
