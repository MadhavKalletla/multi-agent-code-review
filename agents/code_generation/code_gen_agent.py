# agents/code_generation/code_gen_agent.py
from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import List

import anthropic

from agents.patch_proposer.patch_agent import PatchProposal
from agents.vulnerability_intake.models import VulnerabilityContext


@dataclass
class GeneratedTests:
    test_file_path: str
    test_code: str
    test_names: List[str] = field(default_factory=list)
    covers_exploit: bool = False
    covers_fix: bool = False
    estimated_coverage: float = 0.0


_SYSTEM_PROMPT = """\
You are an expert Python test engineer specialising in security regression tests.

Write self-contained pytest tests that:
1. Import and exercise the patched code directly.
2. Name exploit tests: test_<cwe>_exploit_<scenario>
   Name fix tests:     test_<cwe>_fix_<scenario>
3. Use ONLY the standard library, pytest, and unittest.mock — no extra packages.
4. Return ONLY valid Python — no markdown, no explanation.

Required tests:
- At least 1 exploit test (would fail / raise on the ORIGINAL code).
- At least 1 fix test (must pass on the PATCHED code).
- At least 2 edge-case tests.
"""


class CodeGenerationAgent:
    """
    Agent 4 — Code Generation.
    Produces pytest regression tests for the patched file.
    """

    MODEL = "claude-opus-4-5"

    def __init__(self):
        self.client = anthropic.Anthropic()

    def run(
        self,
        vuln_ctx: VulnerabilityContext,
        patch: PatchProposal,
        output_path: str,
    ) -> GeneratedTests:
        user_prompt = (
            f"CVE: {vuln_ctx.cve_id}\n"
            f"CWEs: {', '.join(vuln_ctx.cwe_ids)}\n"
            f"Description: {vuln_ctx.description}\n\n"
            "=== ORIGINAL CODE ===\n"
            f"{patch.original_code}\n\n"
            "=== PATCHED CODE ===\n"
            f"{patch.patched_code}\n\n"
            "=== PATCH EXPLANATION ===\n"
            f"{patch.explanation}\n\n"
            "Write the required pytest tests as described in the system prompt."
        )

        msg = self.client.messages.create(
            model=self.MODEL,
            max_tokens=4096,
            system=_SYSTEM_PROMPT,
            messages=[{"role": "user", "content": user_prompt}],
        )

        raw = msg.content[0].text
        test_code = _strip_fences(raw.strip())

        # Parse test names
        test_names = _extract_test_names(test_code)

        covers_exploit = any("exploit" in n for n in test_names)
        covers_fix = any("fix" in n or "patch" in n for n in test_names)

        # Rough coverage estimate: 1 test ≈ 5 % up to 80 %
        estimated_coverage = min(len(test_names) * 5.0, 80.0)

        # Write to disk
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        Path(output_path).write_text(test_code, encoding="utf-8")

        return GeneratedTests(
            test_file_path=output_path,
            test_code=test_code,
            test_names=test_names,
            covers_exploit=covers_exploit,
            covers_fix=covers_fix,
            estimated_coverage=estimated_coverage,
        )


# ── Helpers ────────────────────────────────────────────────────────────────

def _strip_fences(text: str) -> str:
    lines = text.splitlines()
    if lines and lines[0].startswith("```"):
        lines = lines[1:]
    if lines and lines[-1].strip() == "```":
        lines = lines[:-1]
    return "\n".join(lines)


def _extract_test_names(code: str) -> List[str]:
    try:
        tree = ast.parse(code)
        return [
            node.name
            for node in ast.walk(tree)
            if isinstance(node, ast.FunctionDef) and node.name.startswith("test_")
        ]
    except SyntaxError:
        # Fallback: regex
        return re.findall(r"def (test_\w+)", code)
