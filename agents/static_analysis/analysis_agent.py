# agents/static_analysis/analysis_agent.py
from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

import anthropic

from agents.static_analysis.ast_parser import CallSite, parse_file, get_context_lines
from agents.static_analysis.cwe_heuristics import CWE_HEURISTICS
from agents.vulnerability_intake.models import VulnerabilityContext


@dataclass
class AnalysisResult:
    target_file: str
    cwe_ids_checked: List[str] = field(default_factory=list)
    findings: List[CallSite] = field(default_factory=list)
    llm_summary: Optional[str] = None
    is_vulnerable: bool = False
    confidence: float = 0.0


class StaticAnalysisAgent:
    """
    Agent 2 — Static Analysis.
    Pass 1: AST heuristics for each relevant CWE.
    Pass 2: LLM confirmation of findings.
    """

    MODEL = "claude-opus-4-5"

    def __init__(self):
        self.client = anthropic.Anthropic()

    def run(self, vuln_ctx: VulnerabilityContext, target_file: str) -> AnalysisResult:
        result = AnalysisResult(
            target_file=target_file,
            cwe_ids_checked=list(vuln_ctx.cwe_ids),
        )

        # ── Pass 1: heuristic scan ──────────────────────────────────────────
        source = Path(target_file).read_text(encoding="utf-8", errors="replace")
        source_lines = source.splitlines()

        tree = parse_file(target_file)
        if tree is None:
            result.llm_summary = "Could not parse target file (SyntaxError)."
            return result

        for cwe in vuln_ctx.cwe_ids:
            heuristic = CWE_HEURISTICS.get(cwe)
            if heuristic:
                hits = heuristic(tree, target_file, source_lines)
                result.findings.extend(hits)

        if result.findings:
            result.is_vulnerable = True
            result.confidence = 0.75

            # ── Pass 2: LLM confirmation ────────────────────────────────────
            try:
                summary = self._llm_review(
                    vuln_ctx, result.findings, source_lines, target_file
                )
                result.llm_summary = summary
                if "false positive" not in summary.lower():
                    result.confidence = min(result.confidence + 0.15, 1.0)
            except Exception as exc:  # noqa: BLE001
                result.llm_summary = f"LLM review unavailable: {exc}"

        return result

    # ── Private helpers ────────────────────────────────────────────────────

    def _llm_review(
        self,
        vuln_ctx: VulnerabilityContext,
        findings: List[CallSite],
        source_lines: List[str],
        file_path: str,
    ) -> str:
        finding_details = []
        for i, f in enumerate(findings, 1):
            ctx = "\n".join(f.context_lines)
            finding_details.append(
                f"Finding {i}: {f.function_name} at line {f.line_number}\n"
                f"Reason: {f.suspicion_reason}\n"
                f"Context:\n{ctx}"
            )

        prompt = (
            f"CVE: {vuln_ctx.cve_id}\n"
            f"Severity: {vuln_ctx.severity.value}  CVSS: {vuln_ctx.cvss_score}\n"
            f"CWEs: {', '.join(vuln_ctx.cwe_ids)}\n"
            f"Description: {vuln_ctx.description}\n\n"
            f"File under review: {file_path}\n\n"
            "The following potential vulnerability sites were identified by "
            "static analysis heuristics:\n\n"
            + "\n\n".join(finding_details)
            + "\n\nFor each finding, confirm whether it is a TRUE POSITIVE or "
            "FALSE POSITIVE. Explain your reasoning briefly. "
            "Finish with a one-paragraph executive summary."
        )

        msg = self.client.messages.create(
            model=self.MODEL,
            max_tokens=1024,
            messages=[{"role": "user", "content": prompt}],
        )
        return msg.content[0].text
