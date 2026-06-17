import json
from pathlib import Path
from typing import Any


def assemble(
    url: str,
    name: str,
    commit: str,
    popularity: dict[str, int] | None,
    scan: dict[str, Any],
    svg_name: str | None,
) -> dict[str, Any]:
    return {
        "repository": {"url": url, "name": name, "commit": commit},
        "popularity": popularity or {"stars": 0, "forks": 0},
        "severity_counts": scan["severity_counts"],
        "vulnerabilities": scan["vulnerabilities"],
        "dependency_graph": svg_name,
    }


def write(result: dict[str, Any], output_dir: Path) -> Path:
    name = result["repository"]["name"]
    path = output_dir / f"{name}.json"
    path.write_text(json.dumps(result, indent=2))
    return path
