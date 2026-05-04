# scripts/test_day3.py
"""
Day 3 integration smoke-test: exercises the MemoryStore and logger.
Run from project root: python scripts/test_day3.py
"""
from __future__ import annotations

import sys
from pathlib import Path

_root = Path(__file__).resolve().parent.parent
if str(_root) not in sys.path:
    sys.path.insert(0, str(_root))

from agents.vulnerability_intake.models import Severity, VulnerabilityContext
from memory.memory_store import MemoryStore
from observability.logger import bind_pipeline_context, clear_context, get_logger

log = get_logger("test_day3")


def main() -> None:
    bind_pipeline_context(cve_id="CVE-2022-42969", run_id="smoke-001")
    log.info("smoke_test_start")

    # ── MemoryStore round-trip ─────────────────────────────────────────────
    store = MemoryStore(db_path="test_smoke.db")

    ctx = VulnerabilityContext(
        cve_id="CVE-2022-42969",
        severity=Severity.HIGH,
        cvss_score=7.5,
        affected_package="py",
        affected_versions=["<1.11.0"],
        fixed_version="1.11.0",
        cwe_ids=["CWE-400"],
        description="ReDoS in py library.",
        remediation_hint="Upgrade the dependency to the fixed version.",
        confidence=0.95,
    )

    store.store_vuln(ctx)
    log.info("vuln_stored", cve_id=ctx.cve_id)

    retrieved = store.get_vuln("CVE-2022-42969")
    assert retrieved is not None, "store_vuln / get_vuln round-trip failed"
    assert retrieved["fixed_version"] == "1.11.0"
    log.info("vuln_retrieved_ok")

    store.store_patch(
        cve_id="CVE-2022-42969",
        target_file="app.py",
        original_code="# original",
        patched_code="# patched",
        explanation="Replaced injectable query.",
        confidence=0.9,
    )
    patches = store.get_patch_history("CVE-2022-42969")
    assert len(patches) >= 1
    log.info("patch_history_ok", count=len(patches))

    store.log_run(
        cve_id="CVE-2022-42969",
        target_file="app.py",
        success=True,
        stages=["intake", "static_analysis", "patch"],
        duration_s=12.5,
    )
    runs = store.recent_runs()
    assert len(runs) >= 1
    log.info("pipeline_runs_ok", count=len(runs))

    clear_context()
    log.info("smoke_test_passed")
    print("\n✅ Day 3 smoke test passed.\n")


if __name__ == "__main__":
    main()