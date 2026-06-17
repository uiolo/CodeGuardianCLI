import json
import tempfile
from pathlib import Path

from code_guardian.report import assemble, write


SAMPLE_SCAN = {
    "severity_counts": {"CRITICAL": 1, "HIGH": 3, "MEDIUM": 5, "LOW": 2, "UNKNOWN": 0},
    "vulnerabilities": [
        {"id": "CVE-2024-0001", "package": "lodash", "severity": "CRITICAL", "title": "Prototype Pollution", "installed_version": "4.17.15", "fixed_version": "4.17.21", "url": "https://example.com"}
    ],
    "packages": [],
    "commit": "abc123def456",
}


def test_assemble_keys():
    result = assemble(
        url="https://github.com/OWASP/NodeGoat",
        name="NodeGoat",
        commit="abc123",
        popularity={"stars": 4200, "forks": 1100},
        scan=SAMPLE_SCAN,
        svg_name="NodeGoat.svg",
    )
    assert "repository" in result
    assert "popularity" in result
    assert "severity_counts" in result
    assert "vulnerabilities" in result
    assert "dependency_graph" in result
    assert result["repository"]["name"] == "NodeGoat"
    assert result["repository"]["commit"] == "abc123"
    assert result["popularity"]["stars"] == 4200


def test_assemble_no_popularity():
    result = assemble(
        url="https://gitlab.com/example/repo",
        name="repo",
        commit="def456",
        popularity=None,
        scan=SAMPLE_SCAN,
        svg_name=None,
    )
    assert result["popularity"] == {"stars": 0, "forks": 0}
    assert result["dependency_graph"] is None


def test_write_json():
    result = assemble(
        url="https://github.com/OWASP/NodeGoat",
        name="NodeGoat",
        commit="abc123",
        popularity={"stars": 100, "forks": 50},
        scan=SAMPLE_SCAN,
        svg_name="NodeGoat.svg",
    )
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp)
        path = write(result, out)
        assert path.exists()
        loaded = json.loads(path.read_text())
        assert loaded["repository"]["name"] == "NodeGoat"
        assert loaded["severity_counts"]["CRITICAL"] == 1
