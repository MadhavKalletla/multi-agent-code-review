# agents/orchestrator/orchestrator.py
from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

from agents.code_generation.code_gen_agent import CodeGenerationAgent, GeneratedTests
from agents.patch_proposer.patch_agent import PatchProposerAgent, PatchProposal
from agents.static_analysis.analysis_agent import AnalysisResult, StaticAnalysisAgent
from agents.test_validation.test_validator import TestValidationAgent, ValidationResult
from agents.vulnerability_intake.intake_agent import VulnerabilityIntakeAgent
from agents.vulnerability_intake.models import VulnerabilityContext
from memory.memory_store import MemoryStore
from observability.logger import bind_pipeline_context, clear_context, get_logger

log = get_logger("orchestrator")


@dataclass
class PipelineResult:
    cve_id: str
    target_file: str
    success: bool
    vuln_ctx: Optional[VulnerabilityContext] = None
    analysis: Optional[AnalysisResult] = None
    patch: Optional[PatchProposal] = None
    tests: Optional[GeneratedTests] = None
    validation: Optional[ValidationResult] = None
    duration_seconds: float = 0.0
    error_message: Optional[str] = None
    stages_completed: List[str] = field(default_factory=list)


class Orchestrator:
    """
    Top-level coordinator. Runs all 5 agents in sequence, persists results,
    and returns a PipelineResult.
    """

    def __init__(
        self,
        nvd_api_key: Optional[str] = None,
        anthropic_api_key: Optional[str] = None,
        output_dir: str = "output",
    ):
        import os
        if anthropic_api_key:
            os.environ.setdefault("ANTHROPIC_API_KEY", anthropic_api_key)

        self.output_dir = Path(output_dir)
        self.intake = VulnerabilityIntakeAgent(nvd_api_key=nvd_api_key)
        self.analysis = StaticAnalysisAgent()
        self.patch_agent = PatchProposerAgent()
        self.code_gen = CodeGenerationAgent()
        self.validator = TestValidationAgent()
        self.memory = MemoryStore()

    def run(
        self,
        cve_id: str,
        target_file: str,
        package: Optional[str] = None,
        ecosystem: str = "PyPI",
    ) -> PipelineResult:
        run_id = str(uuid.uuid4())[:8]
        bind_pipeline_context(cve_id=cve_id, run_id=run_id)

        result = PipelineResult(cve_id=cve_id, target_file=target_file, success=False)
        t_start = time.monotonic()

        try:
            # ── Stage 1: Intake ────────────────────────────────────────────
            log.info("stage_start", stage="intake")
            try:
                vuln_ctx = self.intake.run(cve_id, package=package, ecosystem=ecosystem)
                self.memory.store_vuln(vuln_ctx)
                result.vuln_ctx = vuln_ctx
                result.stages_completed.append("intake")
                log.info("stage_done", stage="intake", severity=vuln_ctx.severity.value)
            except Exception as exc:
                result.error_message = f"Intake failed: {exc}"
                log.error("stage_failed", stage="intake", error=str(exc))
                return self._finish(result, t_start)

            # ── Stage 2: Static Analysis ───────────────────────────────────
            log.info("stage_start", stage="static_analysis")
            try:
                analysis = self.analysis.run(vuln_ctx, target_file)
                result.analysis = analysis
                result.stages_completed.append("static_analysis")
                log.info(
                    "stage_done",
                    stage="static_analysis",
                    findings=len(analysis.findings),
                    vulnerable=analysis.is_vulnerable,
                )
            except Exception as exc:
                result.error_message = f"Static analysis failed: {exc}"
                log.error("stage_failed", stage="static_analysis", error=str(exc))
                return self._finish(result, t_start)

            if not analysis.is_vulnerable:
                log.info("pipeline_early_exit", reason="no_findings")
                result.success = True
                return self._finish(result, t_start)

            # ── Stage 3: Patch ─────────────────────────────────────────────
            log.info("stage_start", stage="patch")
            try:
                patch = self.patch_agent.run(vuln_ctx, analysis)
                result.patch = patch
                result.stages_completed.append("patch")

                # Write patched file to output dir
                self.output_dir.mkdir(parents=True, exist_ok=True)
                out_file = self.output_dir / Path(target_file).name
                out_file.write_text(patch.patched_code, encoding="utf-8")

                self.memory.store_patch(
                    cve_id=cve_id,
                    target_file=target_file,
                    original_code=patch.original_code,
                    patched_code=patch.patched_code,
                    explanation=patch.explanation,
                    confidence=patch.confidence,
                )
                log.info("stage_done", stage="patch", confidence=patch.confidence)
            except Exception as exc:
                result.error_message = f"Patch generation failed: {exc}"
                log.error("stage_failed", stage="patch", error=str(exc))
                return self._finish(result, t_start)

            # ── Stage 4: Code Generation ───────────────────────────────────
            log.info("stage_start", stage="code_gen")
            try:
                test_path = str(self.output_dir / f"test_{cve_id.replace('-', '_')}.py")
                tests = self.code_gen.run(vuln_ctx, patch, test_path)
                result.tests = tests
                result.stages_completed.append("code_gen")
                log.info("stage_done", stage="code_gen", test_count=len(tests.test_names))
            except Exception as exc:
                result.error_message = f"Code generation failed: {exc}"
                log.error("stage_failed", stage="code_gen", error=str(exc))
                return self._finish(result, t_start)

            # ── Stage 5: Test Validation (non-fatal) ──────────────────────
            log.info("stage_start", stage="validation")
            try:
                validation = self.validator.run(patch, tests)
                result.validation = validation
                result.stages_completed.append("validation")
                log.info(
                    "stage_done",
                    stage="validation",
                    passed=validation.passed,
                    pass_rate=validation.pass_rate,
                )
            except Exception as exc:
                log.warning("stage_failed_non_fatal", stage="validation", error=str(exc))

            result.success = bool(patch and patch.patched_code)

        finally:
            clear_context()

        return self._finish(result, t_start)

    def _finish(self, result: PipelineResult, t_start: float) -> PipelineResult:
        result.duration_seconds = round(time.monotonic() - t_start, 2)
        try:
            self.memory.log_run(
                cve_id=result.cve_id,
                target_file=result.target_file,
                success=result.success,
                stages=result.stages_completed,
                duration_s=result.duration_seconds,
            )
        except Exception:  # noqa: BLE001
            pass
        return result
