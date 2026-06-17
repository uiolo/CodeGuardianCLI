import json
import subprocess
import tempfile
from pathlib import Path
from typing import Any


def clone_repo(url: str, dest: Path, timeout: int) -> str:
    subprocess.run(
        ["git", "clone", "--depth", "1", url, str(dest)],
        check=True,
        capture_output=True,
        timeout=timeout,
    )
    result = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=dest,
        check=True,
        capture_output=True,
        text=True,
        timeout=10,
    )
    return result.stdout.strip()


def run_trivy(path: Path, timeout: int) -> dict[str, Any]:
    result = subprocess.run(
        [
            "trivy",
            "fs",
            "--scanners",
            "vuln",
            "--format",
            "json",
            "--list-all-pkgs",
            str(path),
        ],
        check=True,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    return json.loads(result.stdout)


def parse_output(raw: dict[str, Any]) -> dict[str, Any]:
    severity_counts: dict[str, int] = {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "UNKNOWN": 0,
    }
    vulnerabilities: list[dict[str, Any]] = []
    packages: list[dict[str, Any]] = []

    for result in raw.get("Results", []):
        for vuln in result.get("Vulnerabilities") or []:
            sev = vuln.get("Severity", "UNKNOWN")
            severity_counts[sev] = severity_counts.get(sev, 0) + 1
            vulnerabilities.append(
                {
                    "id": vuln.get("VulnerabilityID", ""),
                    "package": vuln.get("PkgName", ""),
                    "severity": sev,
                    "title": vuln.get("Title", ""),
                    "installed_version": vuln.get("InstalledVersion", ""),
                    "fixed_version": vuln.get("FixedVersion", ""),
                    "url": vuln.get("PrimaryURL", ""),
                }
            )
        for pkg in result.get("Packages") or []:
            packages.append(
                {
                    "id": pkg.get("ID", ""),
                    "name": pkg.get("Name", ""),
                    "version": pkg.get("Version", ""),
                    "depends_on": pkg.get("DependsOn") or [],
                }
            )

    return {
        "severity_counts": severity_counts,
        "vulnerabilities": vulnerabilities,
        "packages": packages,
    }


def scan_repo(url: str, timeout: int) -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as tmp:
        dest = Path(tmp) / "repo"
        commit = clone_repo(url, dest, timeout)
        raw = run_trivy(dest, timeout)
        parsed = parse_output(raw)
        parsed["commit"] = commit
        return parsed
