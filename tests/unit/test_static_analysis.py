# tests/unit/test_static_analysis.py
"""
Unit tests for ast_parser and cwe_heuristics.
All tests parse inline source strings — no file I/O is mocked.
"""
from __future__ import annotations

import ast
import tempfile
import textwrap
from pathlib import Path

import pytest

from agents.static_analysis.ast_parser import (
    CallSite,
    get_call_name,
    get_context_lines,
    get_imports,
    parse_file,
)
from agents.static_analysis.cwe_heuristics import (
    CWE_HEURISTICS,
    find_cwe22_path_traversal,
    find_cwe78_command_injection,
    find_cwe89_sql_injection,
    find_cwe400_redos,
)


# ── Helpers ────────────────────────────────────────────────────────────────

def _parse(src: str) -> tuple[ast.Module, list[str]]:
    """Parse a dedented source string and return (tree, lines)."""
    src = textwrap.dedent(src)
    tree = ast.parse(src)
    lines = src.splitlines()
    return tree, lines


def _parse_to_file(src: str) -> tuple[ast.Module, list[str], str]:
    """Write source to a temp file, parse it, return (tree, lines, path)."""
    src = textwrap.dedent(src)
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".py", delete=False, encoding="utf-8"
    ) as f:
        f.write(src)
        path = f.name
    tree = ast.parse(src)
    return tree, src.splitlines(), path


# ── parse_file ─────────────────────────────────────────────────────────────

def test_parse_file_returns_module_for_valid_file():
    src = "x = 1\n"
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".py", delete=False, encoding="utf-8"
    ) as f:
        f.write(src)
        path = f.name
    result = parse_file(path)
    assert isinstance(result, ast.Module)


def test_parse_file_returns_none_for_syntax_error():
    bad = "def broken(\n"
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".py", delete=False, encoding="utf-8"
    ) as f:
        f.write(bad)
        path = f.name
    result = parse_file(path)
    assert result is None


# ── get_imports ────────────────────────────────────────────────────────────

def test_get_imports_extracts_top_level_package_names():
    src = """
        import os
        import os.path
        from pathlib import Path
        from collections.abc import Mapping
        import sys
    """
    tree, _ = _parse(src)
    imports = set(get_imports(tree))
    assert "os" in imports
    assert "pathlib" in imports
    assert "collections" in imports
    assert "sys" in imports


# ── get_context_lines ──────────────────────────────────────────────────────

def test_get_context_lines_produces_correct_format():
    lines = ["line one", "line two", "line three", "line four", "line five"]
    ctx = get_context_lines(lines, lineno=3, window=1)
    # Should include lines 2, 3, 4 — numbered from 1
    texts = [c.split(": ", 1)[1] for c in ctx]
    assert "line two" in texts
    assert "line three" in texts
    assert "line four" in texts


def test_get_context_lines_clamps_to_file_bounds():
    lines = ["only line"]
    ctx = get_context_lines(lines, lineno=1, window=5)
    # Must not raise and should return at least one item
    assert len(ctx) >= 1
    assert ctx[0].startswith("1: ")


# ── get_call_name ──────────────────────────────────────────────────────────

def test_get_call_name_attribute_call():
    src = "conn.execute('SELECT 1')"
    tree = ast.parse(src)
    call_node = next(n for n in ast.walk(tree) if isinstance(n, ast.Call))
    assert get_call_name(call_node) == "conn.execute"


def test_get_call_name_simple_call():
    src = "open('file.txt')"
    tree = ast.parse(src)
    call_node = next(n for n in ast.walk(tree) if isinstance(n, ast.Call))
    assert get_call_name(call_node) == "open"


# ── CWE-89: SQL Injection ──────────────────────────────────────────────────

def test_cwe89_detects_string_concat():
    src = """
        def get_user(uid):
            conn.execute("SELECT * FROM users WHERE id = " + uid)
    """
    tree, lines = _parse(src)
    hits = find_cwe89_sql_injection(tree, "<test>", lines)
    assert len(hits) >= 1
    assert hits[0].is_suspicious


def test_cwe89_detects_fstring():
    src = """
        def search(name):
            conn.execute(f"SELECT * FROM users WHERE name = '{name}'")
    """
    tree, lines = _parse(src)
    hits = find_cwe89_sql_injection(tree, "<test>", lines)
    assert len(hits) >= 1


def test_cwe89_ignores_parameterised_query():
    src = """
        def get_user(uid):
            conn.execute("SELECT * FROM users WHERE id = ?", (uid,))
    """
    tree, lines = _parse(src)
    hits = find_cwe89_sql_injection(tree, "<test>", lines)
    assert hits == []


# ── CWE-22: Path Traversal ─────────────────────────────────────────────────

def test_cwe22_no_hits_when_sanitized():
    """abspath + startswith present → heuristic must return empty list."""
    src = """
        import os
        BASE_DIR = '/data'

        def read_file(filename):
            safe = os.path.abspath(os.path.join(BASE_DIR, filename))
            if not safe.startswith(os.path.abspath(BASE_DIR)):
                raise ValueError('bad path')
            with open(safe) as f:
                return f.read()
    """
    tree, lines = _parse(src)
    hits = find_cwe22_path_traversal(tree, "<test>", lines)
    assert hits == []


def test_cwe22_flags_unsanitized_join():
    """No abspath/startswith → open(variable) must be flagged."""
    src = """
        import os
        BASE = '/data'

        def read_unsafe(filename):
            path = os.path.join(BASE, filename)
            with open(path) as f:
                return f.read()
    """
    tree, lines = _parse(src)
    hits = find_cwe22_path_traversal(tree, "<test>", lines)
    assert len(hits) >= 1
    assert hits[0].is_suspicious


# ── CWE-400: ReDoS ────────────────────────────────────────────────────────

def test_cwe400_flags_variable_pattern():
    src = """
        import re

        def match_input(pattern, text):
            return re.match(pattern, text)
    """
    tree, lines = _parse(src)
    hits = find_cwe400_redos(tree, "<test>", lines)
    assert len(hits) >= 1


def test_cwe400_ignores_literal_pattern():
    src = """
        import re

        def validate(text):
            return re.match(r'^[a-z]+$', text)
    """
    tree, lines = _parse(src)
    hits = find_cwe400_redos(tree, "<test>", lines)
    assert hits == []


# ── CWE-78: Command Injection ─────────────────────────────────────────────

def test_cwe78_flags_os_system_with_concat():
    src = """
        import os

        def run_cmd(user_input):
            os.system("echo " + user_input)
    """
    tree, lines = _parse(src)
    hits = find_cwe78_command_injection(tree, "<test>", lines)
    assert len(hits) >= 1
    assert hits[0].is_suspicious


# ── CWE registry ──────────────────────────────────────────────────────────

def test_cwe_heuristics_registry_has_all_four_cwes():
    assert "CWE-89" in CWE_HEURISTICS
    assert "CWE-22" in CWE_HEURISTICS
    assert "CWE-400" in CWE_HEURISTICS
    assert "CWE-78" in CWE_HEURISTICS
