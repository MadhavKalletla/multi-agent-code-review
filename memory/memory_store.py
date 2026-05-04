# memory/memory_store.py
from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import List, Optional

from agents.vulnerability_intake.models import VulnerabilityContext

_SCHEMA = """
CREATE TABLE IF NOT EXISTS vulnerabilities (
    cve_id          TEXT PRIMARY KEY,
    severity        TEXT,
    cvss_score      REAL,
    affected_package TEXT,
    affected_versions TEXT,
    fixed_version   TEXT,
    cwe_ids         TEXT,
    description     TEXT,
    remediation_hint TEXT,
    confidence      REAL,
    updated_at      TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS patches (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    cve_id          TEXT NOT NULL,
    target_file     TEXT NOT NULL,
    original_code   TEXT,
    patched_code    TEXT,
    explanation     TEXT,
    confidence      REAL,
    created_at      TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS pipeline_runs (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    cve_id          TEXT NOT NULL,
    target_file     TEXT NOT NULL,
    success         INTEGER,
    stages          TEXT,
    duration_s      REAL,
    created_at      TEXT DEFAULT (datetime('now'))
);
"""


class MemoryStore:
    """SQLite-backed persistence for vulnerabilities, patches, and pipeline runs."""

    def __init__(self, db_path: str = "app.db"):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(_SCHEMA)

    def store_vuln(self, ctx: VulnerabilityContext) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO vulnerabilities
                    (cve_id, severity, cvss_score, affected_package, affected_versions,
                     fixed_version, cwe_ids, description, remediation_hint, confidence)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(cve_id) DO UPDATE SET
                    severity=excluded.severity,
                    cvss_score=excluded.cvss_score,
                    affected_package=excluded.affected_package,
                    affected_versions=excluded.affected_versions,
                    fixed_version=excluded.fixed_version,
                    cwe_ids=excluded.cwe_ids,
                    description=excluded.description,
                    remediation_hint=excluded.remediation_hint,
                    confidence=excluded.confidence,
                    updated_at=datetime('now')
                """,
                (
                    ctx.cve_id, ctx.severity.value, ctx.cvss_score,
                    ctx.affected_package, json.dumps(ctx.affected_versions),
                    ctx.fixed_version, json.dumps(ctx.cwe_ids),
                    ctx.description, ctx.remediation_hint, ctx.confidence,
                ),
            )

    def get_vuln(self, cve_id: str) -> Optional[dict]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM vulnerabilities WHERE cve_id = ?", (cve_id,)
            ).fetchone()
        if row is None:
            return None
        d = dict(row)
        d["affected_versions"] = json.loads(d.get("affected_versions") or "[]")
        d["cwe_ids"] = json.loads(d.get("cwe_ids") or "[]")
        return d

    def store_patch(self, cve_id: str, target_file: str, original_code: str,
                    patched_code: str, explanation: str, confidence: float) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO patches (cve_id, target_file, original_code, patched_code,"
                " explanation, confidence) VALUES (?, ?, ?, ?, ?, ?)",
                (cve_id, target_file, original_code, patched_code, explanation, confidence),
            )

    def get_patch_history(self, cve_id: str) -> List[dict]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM patches WHERE cve_id = ? ORDER BY created_at DESC",
                (cve_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def log_run(self, cve_id: str, target_file: str, success: bool,
                stages: List[str], duration_s: float) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO pipeline_runs (cve_id, target_file, success, stages, duration_s)"
                " VALUES (?, ?, ?, ?, ?)",
                (cve_id, target_file, int(success), json.dumps(stages), duration_s),
            )

    def recent_runs(self, limit: int = 10) -> List[dict]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM pipeline_runs ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
        result = []
        for r in rows:
            d = dict(r)
            d["stages"] = json.loads(d.get("stages") or "[]")
            result.append(d)
        return result
