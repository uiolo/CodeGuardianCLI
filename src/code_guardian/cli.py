import logging
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Annotated, Optional
from urllib.parse import urlparse

import typer

from code_guardian import github, graph, report, scanner

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger(__name__)

app = typer.Typer(help="Scan Git repositories for vulnerabilities using Trivy.")


def _repo_name(url: str) -> str:
    return urlparse(url.rstrip("/")).path.rstrip("/").split("/")[-1].removesuffix(".git")


def _format_count(n: int) -> str:
    if n >= 1000:
        return f"{n / 1000:.1f}k"
    return str(n)


def _process_repo(
    url: str,
    output_dir: Path,
    github_token: str | None,
    timeout: int,
    no_graph: bool,
) -> dict:
    name = _repo_name(url)
    log.info("Scanning %s", url)

    scan = scanner.scan_repo(url, timeout)
    popularity = github.fetch_popularity(url, github_token)

    svg_name = None
    if not no_graph:
        try:
            svg_name = graph.build_graph(name, scan["packages"], scan["vulnerabilities"], output_dir)
        except Exception as e:
            log.warning("Graph generation failed for %s: %s", name, e)

    result = report.assemble(url, name, scan["commit"], popularity, scan, svg_name)
    report.write(result, output_dir)
    return result


@app.command("version")
def version_cmd() -> None:
    """Print the version and exit."""
    print("0.1.0")


@app.command("scan")
def scan(
    repos: Annotated[list[str], typer.Argument(help="Git repository URLs to scan")],
    output_dir: Annotated[Path, typer.Option("--output-dir", "-o", help="Directory for output files")] = Path("./results"),
    jobs: Annotated[int, typer.Option("--jobs", "-j", help="Parallel scan workers")] = 2,
    github_token: Annotated[Optional[str], typer.Option("--github-token", help="GitHub API token for popularity data", envvar="GITHUB_TOKEN")] = None,
    timeout: Annotated[int, typer.Option("--timeout", help="Timeout in seconds per repo")] = 300,
    no_graph: Annotated[bool, typer.Option("--no-graph", help="Skip dependency graph generation")] = False,
) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)

    results: list[dict] = []
    failed = 0

    with ThreadPoolExecutor(max_workers=jobs) as pool:
        futures = {
            pool.submit(_process_repo, url, output_dir, github_token, timeout, no_graph): url
            for url in repos
        }
        for future in as_completed(futures):
            url = futures[future]
            name = _repo_name(url)
            try:
                result = future.result()
                results.append(result)
                log.info("Completed %s", url)
            except Exception as e:
                log.error("Failed to scan %s: %s", url, e)
                failed += 1

    results.sort(key=lambda r: r["repository"]["name"])
    for r in results:
        pop = r["popularity"]
        sc = r["severity_counts"]
        stars = _format_count(pop["stars"])
        forks = _format_count(pop["forks"])
        name = r["repository"]["name"]
        print(
            f"{name:<15} → ★ {stars:<6} forks {forks:<6} "
            f"CRITICAL: {sc.get('CRITICAL', 0):<4} "
            f"HIGH: {sc.get('HIGH', 0):<4} "
            f"MEDIUM: {sc.get('MEDIUM', 0):<4} "
            f"LOW: {sc.get('LOW', 0)}"
        )

    if failed:
        sys.exit(1)
