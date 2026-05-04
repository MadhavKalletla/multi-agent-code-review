# agents/patch_proposer/patch_agent.py
from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

import anthropic

from agents.static_analysis.analysis_agent import AnalysisResult
from agents.vulnerability_intake.models import VulnerabilityContext


@dataclass
class PatchProposal:
    original_code: str
    patched_code: str
    explanation: str
    cwe_ids_addressed: List[str] = field(default_factory=list)
    diff_summary: str = ""
    confidence: float = 0.0


_SYSTEM_PROMPT = """\
You are a security-focused Python developer.
Given a vulnerable Python file and CVE context, produce a secure patch.

Rules:
- Change ONLY the lines necessary to fix the vulnerability.
- Preserve all existing function signatures and public APIs.
- Add a brief inline comment on each changed line explaining WHY.
- Do NOT introduce any new third-party dependencies.
- Return ONLY the complete, corrected Python source code first,
  then a section starting exactly with the word EXPLANATION: followed by
  a plain-English description of every change you made.

Example output format:
<complete python source here>

EXPLANATION:
<your explanation here>
"""


class PatchProposerAgent:
    """
    Agent 3 — Patch Proposer.
    Reads the vulnerable file, asks Claude for a minimal secure patch.
    """

    MODEL = "claude-opus-4-5"

    def __init__(self):
        self.client = anthropic.Anthropic()

    def run(self, vuln_ctx: VulnerabilityContext, analysis: AnalysisResult) -> PatchProposal:
        if not analysis.findings:
            return PatchProposal(
                original_code="",
                patched_code="",
                explanation="No vulnerable patterns detected — no patch needed.",
                cwe_ids_addressed=[],
                diff_summary="0 lines changed",
                confidence=1.0,
            )

        original_code = Path(analysis.target_file).read_text(encoding="utf-8", errors="replace")
        findings_text = "\n".join(
            f"  - Line {f.line_number}: {f.function_name} — {f.suspicion_reason}"
            for f in analysis.findings
        )

        user_prompt = (
            f"CVE: {vuln_ctx.cve_id}\n"
            f"Severity: {vuln_ctx.severity.value}  CVSS: {vuln_ctx.cvss_score}\n"
            f"CWEs: {', '.join(vuln_ctx.cwe_ids)}\n"
            f"Description: {vuln_ctx.description}\n"
            f"Remediation hint: {vuln_ctx.remediation_hint or 'N/A'}\n\n"
            f"Vulnerable findings in {analysis.target_file}:\n{findings_text}\n\n"
            "Original file contents:\n"
            "```python\n"
            f"{original_code}\n"
            "```\n\n"
            "Produce the patched version following the rules in the system prompt."
        )

        msg = self.client.messages.create(
            model=self.MODEL,
            max_tokens=4096,
            system=_SYSTEM_PROMPT,
            messages=[{"role": "user", "content": user_prompt}],
        )

        raw = msg.content[0].text

        # Split on EXPLANATION:
        if "EXPLANATION:" in raw:
            code_part, explanation = raw.split("EXPLANATION:", 1)
            explanation = explanation.strip()
        else:
            code_part = raw
            explanation = "(No explanation provided by model)"

        # Strip markdown fences if present
        patched_code = _strip_fences(code_part.strip())

        # Validate the patch compiles
        confidence = _validate_python(patched_code)

        diff_summary = _diff_summary(original_code, patched_code)

        return PatchProposal(
            original_code=original_code,
            patched_code=patched_code,
            explanation=explanation,
            cwe_ids_addressed=list(vuln_ctx.cwe_ids),
            diff_summary=diff_summary,
            confidence=confidence,
        )


# ── Helpers ────────────────────────────────────────────────────────────────

def _strip_fences(text: str) -> str:
    """Remove ```python / ``` markdown fences."""
    lines = text.splitlines()
    if lines and lines[0].startswith("```"):
        lines = lines[1:]
    if lines and lines[-1].strip() == "```":
        lines = lines[:-1]
    return "\n".join(lines)


def _validate_python(code: str) -> float:
    try:
        ast.parse(code)
        return 0.9
    except SyntaxError:
        return 0.4


def _diff_summary(original: str, patched: str) -> str:
    orig_lines = set(original.splitlines())
    new_lines = set(patched.splitlines())
    added = len(new_lines - orig_lines)
    removed = len(orig_lines - new_lines)
    return f"+{added} lines added, -{removed} lines removed"
