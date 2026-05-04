# tests/unit/test_intake_agent.py
"""
Unit tests for VulnerabilityIntakeAgent.
All external HTTP calls are replaced with MagicMock objects.
"""
import pytest
from unittest.mock import MagicMock

from agents.vulnerability_intake.intake_agent import VulnerabilityIntakeAgent
from agents.vulnerability_intake.models import Severity


# ── Mock data ──────────────────────────────────────────────────────────────

MOCK_NVD = {
    "cve_id": "CVE-2022-42969",
    "severity": "HIGH",
    "cvss_score": 7.5,
    "affected_package": "py",
    "affected_versions": ["<1.11.0"],
    "fixed_version": "1.11.0",
    "cwe_ids": ["CWE-400"],
    "description": "ReDoS vulnerability in py library.",
    "published": "2022-10-16T00:00:00",
}

MOCK_OSV = {
    "osv_id": "PYSEC-2022-301",
    "aliases": ["CVE-2022-42969"],
    "summary": "ReDoS in py.",
    "affected_versions": [">=1.0.0"],
    "fixed_version": "1.11.0",
    "references": ["https://github.com/pytest-dev/py/issues/287"],
}


def _agent(nvd=MOCK_NVD, osv=MOCK_OSV) -> VulnerabilityIntakeAgent:
    """Return a pre-wired agent with mocked HTTP clients."""
    agent = VulnerabilityIntakeAgent()
    agent.nvd = MagicMock()
    agent.osv = MagicMock()
    agent.nvd.fetch_cve.return_value = nvd
    agent.osv.fetch_by_cve.return_value = osv
    return agent


# ── Tests ──────────────────────────────────────────────────────────────────

def test_returns_correct_severity_and_score():
    ctx = _agent().run("CVE-2022-42969", package="py")
    assert ctx.cve_id == "CVE-2022-42969"
    assert ctx.severity == Severity.HIGH
    assert ctx.cvss_score == 7.5


def test_fixed_version_from_osv_takes_priority():
    """OSV fixed_version should be preferred over NVD when both present."""
    nvd = {**MOCK_NVD, "fixed_version": "1.10.0"}   # deliberately different
    osv = {**MOCK_OSV, "fixed_version": "1.11.0"}   # OSV has the real fix
    ctx = _agent(nvd=nvd, osv=osv).run("CVE-2022-42969", package="py")
    assert ctx.fixed_version == "1.11.0"


def test_confidence_high_when_both_sources_agree():
    """Confidence must be >= 0.9 when NVD and OSV report the same fixed_version."""
    ctx = _agent().run("CVE-2022-42969", package="py")
    assert ctx.confidence >= 0.9


def test_remediation_hint_populated_for_cwe400():
    ctx = _agent().run("CVE-2022-42969", package="py")
    assert ctx.remediation_hint is not None
    assert "upgrade" in ctx.remediation_hint.lower()


def test_works_with_osv_unavailable():
    """When OSV returns None the agent must fall back to NVD data."""
    ctx = _agent(osv=None).run("CVE-2022-42969", package="py")
    assert ctx.fixed_version == "1.11.0"   # NVD fixed_version
    assert ctx.confidence < 0.9            # lower confidence without OSV


def test_unknown_severity_maps_to_enum():
    nvd = {**MOCK_NVD, "severity": "BANANA"}
    ctx = _agent(nvd=nvd).run("CVE-2022-42969", package="py")
    assert ctx.severity == Severity.UNKNOWN


def test_nvd_returning_none_raises_value_error():
    """A CVE not found in NVD must raise ValueError with 'not found in NVD'."""
    agent = _agent(nvd=None)
    with pytest.raises(ValueError, match="not found in NVD"):
        agent.run("CVE-9999-99999", package="py")


def test_primary_cwe_property_returns_first_cwe():
    ctx = _agent().run("CVE-2022-42969", package="py")
    assert ctx.primary_cwe == "CWE-400"


def test_is_dependency_update_only_true_for_cwe400_with_fixed_version():
    ctx = _agent().run("CVE-2022-42969", package="py")
    # CWE-400 + fixed_version present → True
    assert ctx.is_dependency_update_only is True