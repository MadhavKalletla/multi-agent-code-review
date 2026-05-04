# agents/test_validation/test_validator.py
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

from agents.code_generation.code_gen_agent import GeneratedTests
from agents.patch_proposer.patch_agent import PatchProposal


@dataclass
class TestRun:
    test_name: str
    passed: bool
    duration_ms: float
    error_message: Optional[str] = None


@dataclass
class ValidationResult:
    passed: bool
    total_tests: int
    passed_count: int
    failed_count: int
    error_count: int
    test_runs: List[TestRun] = field(default_factory=list)
    coverage_percent: float = 0.0
    stdout: str = ""
    stderr: str = ""

    @property
    def pass_rate(self) -> float:
        if self.total_tests == 0:
            return 0.0
        return self.passed_count / self.total_tests


# ── conftest.py template ───────────────────────────────────────────────────
_CONFTEST = """\
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent))
"""


class TestValidationAgent:
    """
    Agent 5 — Test Validation.
    Writes patch + tests to a temp dir, runs pytest, parses results.
    """

    TIMEOUT = 60  # seconds

    def run(self, patch: PatchProposal, tests: GeneratedTests) -> ValidationResult:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)

            # Write files
            (tmp / "target.py").write_text(patch.patched_code, encoding="utf-8")
            (tmp / "test_patch.py").write_text(tests.test_code, encoding="utf-8")
            (tmp / "conftest.py").write_text(_CONFTEST, encoding="utf-8")

            report_path = tmp / "report.json"

            cmd = [
                sys.executable, "-m", "pytest",
                "test_patch.py",
                "--tb=short",
                "-q",
                f"--json-report",
                f"--json-report-file={report_path}",
            ]

            start = time.monotonic()
            try:
                proc = subprocess.run(
                    cmd,
                    cwd=tmpdir,
                    capture_output=True,
                    text=True,
                    timeout=self.TIMEOUT,
                )
            except subprocess.TimeoutExpired:
                return ValidationResult(
                    passed=False,
                    total_tests=0,
                    passed_count=0,
                    failed_count=0,
                    error_count=1,
                    stdout="",
                    stderr="Pytest timed out after 60 seconds.",
                )
            elapsed = time.monotonic() - start

            stdout = proc.stdout or ""
            stderr = proc.stderr or ""

            # ── Parse JSON report ──────────────────────────────────────────
            if report_path.exists():
                return _parse_json_report(report_path, stdout, stderr)

            # ── Fallback: parse stdout heuristically ───────────────────────
            return _parse_stdout(stdout, stderr, elapsed)


# ── Parsers ────────────────────────────────────────────────────────────────

def _parse_json_report(
    report_path: Path, stdout: str, stderr: str
) -> ValidationResult:
    try:
        data = json.loads(report_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return _parse_stdout(stdout, stderr, 0.0)

    summary = data.get("summary", {})
    passed_count = summary.get("passed", 0)
    failed_count = summary.get("failed", 0)
    error_count = summary.get("error", 0)
    total = summary.get("total", passed_count + failed_count + error_count)

    test_runs: List[TestRun] = []
    for test in data.get("tests", []):
        outcome = test.get("outcome", "unknown")
        duration_ms = test.get("duration", 0.0) * 1000
        err_msg = None
        if outcome != "passed":
            call_info = test.get("call", {})
            err_msg = call_info.get("longrepr", None)
        test_runs.append(
            TestRun(
                test_name=test.get("nodeid", "unknown"),
                passed=(outcome == "passed"),
                duration_ms=duration_ms,
                error_message=err_msg,
            )
        )

    return ValidationResult(
        passed=(failed_count == 0 and error_count == 0 and total > 0),
        total_tests=total,
        passed_count=passed_count,
        failed_count=failed_count,
        error_count=error_count,
        test_runs=test_runs,
        stdout=stdout,
        stderr=stderr,
    )


def _parse_stdout(stdout: str, stderr: str, elapsed: float) -> ValidationResult:
    """Very simple heuristic: look for pytest summary line like '5 passed, 1 failed'."""
    import re

    passed_count = 0
    failed_count = 0
    error_count = 0

    m = re.search(r"(\d+) passed", stdout)
    if m:
        passed_count = int(m.group(1))

    m = re.search(r"(\d+) failed", stdout)
    if m:
        failed_count = int(m.group(1))

    m = re.search(r"(\d+) error", stdout)
    if m:
        error_count = int(m.group(1))

    total = passed_count + failed_count + error_count

    return ValidationResult(
        passed=(failed_count == 0 and error_count == 0 and total > 0),
        total_tests=total,
        passed_count=passed_count,
        failed_count=failed_count,
        error_count=error_count,
        stdout=stdout,
        stderr=stderr,
    )
