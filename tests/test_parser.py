import json
from pathlib import Path

import pytest

from code_guardian.scanner import parse_output

FIXTURE = Path(__file__).parent / "fixtures" / "trivy_sample.json"


@pytest.fixture
def raw():
    return json.loads(FIXTURE.read_text())


def test_severity_counts(raw):
    parsed = parse_output(raw)
    sc = parsed["severity_counts"]
    assert sc["CRITICAL"] >= 0
    assert sc["HIGH"] >= 0
    total = sum(sc.values())
    assert total == len(parsed["vulnerabilities"])


def test_vulnerability_fields(raw):
    parsed = parse_output(raw)
    assert len(parsed["vulnerabilities"]) > 0
    v = parsed["vulnerabilities"][0]
    assert "id" in v
    assert "package" in v
    assert "severity" in v
    assert "title" in v


def test_package_count(raw):
    parsed = parse_output(raw)
    assert len(parsed["packages"]) > 0


def test_depends_on_present(raw):
    parsed = parse_output(raw)
    pkgs_with_deps = [p for p in parsed["packages"] if p["depends_on"]]
    assert len(pkgs_with_deps) > 0
