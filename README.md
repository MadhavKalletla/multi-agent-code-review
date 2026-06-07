# Multi-Agent Vulnerability Remediation Pipeline

A CLI tool that automatically detects, patches, and validates Python security vulnerabilities using a five-stage AI agent pipeline powered by **Claude** (Anthropic).

> **Status: Active Development** — Core pipeline architecture and Stage 1–2 agents are functional. Stage 3–5 integration and end-to-end orchestration are in progress.

---

## Architecture

```
CVE ID + Python file
        │
        ▼
┌──────────────────┐
│  Stage 1: Intake │  → NVD + OSV APIs → VulnerabilityContext     ✅ Done
└──────────────────┘
        │
        ▼
┌─────────────────────────┐
│  Stage 2: Static Analysis│  → AST heuristics + LLM review → AnalysisResult   ✅ Done
└─────────────────────────┘
        │
        ▼
┌───────────────────────┐
│  Stage 3: Patch Proposer│  → Claude generates minimal secure patch    🔧 In Progress
└───────────────────────┘
        │
        ▼
┌──────────────────────────┐
│  Stage 4: Code Generation│  → Claude writes pytest regression tests   🔧 In Progress
└──────────────────────────┘
        │
        ▼
┌──────────────────────┐
│  Stage 5: Validation │  → Runs tests in isolated temp dir     ⏳ Planned
└──────────────────────┘
        │
        ▼
  PipelineResult (patched file + test file written to output/)
```

---

## Quick Start

### 1. Install dependencies

```bash
python -m venv venv
# Windows:
venv\Scripts\activate
# macOS/Linux:
source venv/bin/activate

pip install -r requirements.txt
```

### 2. Configure environment

```bash
cp .env.example .env
# Edit .env and add your ANTHROPIC_API_KEY
```

### 3. Run intake + static analysis (Stages 1–2)

```bash
python scripts/run_pipeline.py \
    --cve CVE-2022-42969 \
    --file tests/fixtures/vulnerable_app.py \
    --package py \
    --output-dir output
```

> Full end-to-end pipeline (Stages 3–5) currently being integrated. See [Roadmap](#roadmap) below.

### 4. Run unit tests

```bash
pytest tests/unit/ -v
```

---

## Project Structure

```
multi-agent-code-review/
├── agents/
│   ├── vulnerability_intake/   # Stage 1 — NVD + OSV clients         ✅
│   ├── static_analysis/        # Stage 2 — AST heuristics + LLM      ✅
│   ├── patch_proposer/         # Stage 3 — Claude patch generation    🔧
│   ├── code_generation/        # Stage 4 — Claude test generation     🔧
│   ├── test_validation/        # Stage 5 — pytest runner              ⏳
│   └── orchestrator/           # Pipeline coordinator                 🔧
├── memory/                     # SQLite persistence layer
├── observability/              # Structured logging (structlog)
├── tools/                      # GitHub PR integration
├── scripts/                    # CLI entry points
└── tests/
    ├── fixtures/               # Intentionally vulnerable sample app
    └── unit/                   # Unit tests for Stages 1–2
```

---

## Supported CWE Heuristics (Stage 2)

| CWE     | Vulnerability Type | Detection Method                                 |
|---------|--------------------|--------------------------------------------------|
| CWE-89  | SQL Injection      | String concat / f-string inside DB calls         |
| CWE-22  | Path Traversal     | Unvalidated path args (suppressed if sanitised)  |
| CWE-400 | ReDoS              | Dynamic regex patterns                           |
| CWE-78  | Command Injection  | Dynamic args to shell execution functions        |

---

## Roadmap

- [x] Stage 1: CVE ingestion via NVD + OSV APIs
- [x] Stage 2: AST-based static analysis with 4 CWE heuristics
- [x] SQLite memory layer for cross-stage context persistence
- [ ] Stage 3: Claude-powered patch proposal with diff output
- [ ] Stage 4: Automated pytest regression test generation
- [ ] Stage 5: Isolated test runner + validation loop
- [ ] End-to-end orchestrator integration
- [ ] GitHub PR creation via `GitHubPRTool`

---

## Environment Variables

| Variable             | Required | Description                                          |
|----------------------|----------|------------------------------------------------------|
| `ANTHROPIC_API_KEY`  | Yes      | Claude API key                                       |
| `NVD_API_KEY`        | No       | NVD REST API key (higher rate limit)                 |
| `GITHUB_TOKEN`       | No       | GitHub PAT for PR creation                           |
| `ENV`                | No       | `development` (coloured logs) or `production` (JSON) |

---

## GitHub PR Integration (Planned — Stage 5)

```python
from tools.github_tools import GitHubPRTool

tool = GitHubPRTool()  # reads GITHUB_TOKEN from env
url = tool.create_patch_pr(
    repo="owner/repo",
    vuln_ctx=vuln_ctx,
    patch=patch,
    target_file="app.py",
)
print(url)
```

---

## License

MIT
