# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

Code Guardian CLI is a Python tool that scans Git repositories for vulnerabilities using Trivy, generates severity/popularity summaries, and produces JSON reports with Graphviz dependency graphs. This is a take-home assignment for OX Security (Senior Python Engineer role) with a ~3–4 hour scope.

**Key principle:** complete, working, simple beats complex and unfinished.

## Architecture & Code Organization

```
src/code_guardian/
├── __init__.py
├── __main__.py
├── cli.py          # Typer CLI app, ThreadPoolExecutor, exit-code mapping
├── scanner.py      # git clone + trivy run + parse JSON
├── github.py       # GitHub REST API for popularity metrics
├── graph.py        # Graphviz SVG dependency graph generation
└── report.py       # JSON report assembly and writing
```

**Design approach:** Use plain `dict[str, Any]` throughout the pipeline rather than dataclasses. This reduces boilerplate suitable for the task scope.

### Key Modules

- **cli.py**: Typer-based CLI with flags for `--output-dir`, `--jobs`, `--github-token`, `--timeout`, `--no-graph`. Uses `ThreadPoolExecutor(max_workers=jobs)` for parallel repo scanning. Maps exit codes: `0` = all ok, `1` = any failure, `2` = usage error.
- **scanner.py**: Clones repos with `--depth 1`, runs Trivy with `trivy fs --scanners vuln --format json --list-all-pkgs`, parses JSON output into dicts. Captures commit hash via `git rev-parse HEAD`.
- **github.py**: Parses GitHub URLs to extract owner/repo, calls REST API to fetch stargazers and forks counts. Gracefully handles non-GitHub URLs.
- **graph.py**: Extracts packages and `DependsOn` edges from Trivy output. Colors CRITICAL packages red. Falls back to vulnerable-package-only nodes if `DependsOn` is unavailable (ecosystem-dependent). Never produces empty graphs.
- **report.py**: Assembles result dict with repo metadata, popularity, severity counts, vulnerability list, and SVG path. Writes JSON per repo.

## Common Commands

```bash
# Install dependencies for development
pip install -e .

# Show CLI help
code-guardian --help

# Run real end-to-end scan
code-guardian scan https://github.com/OWASP/NodeGoat https://github.com/OWASP/railsgoat \
  --output-dir ./results --jobs 2

# Run tests
pytest tests/

# Run a single test
pytest tests/test_parser.py::test_parse_trivy_output

# Build Docker image
docker build -t code-guardian .

# Run via Docker
docker run --rm -v $(pwd)/results:/results code-guardian \
  https://github.com/OWASP/NodeGoat -o /results
```

## Important Design Decisions

1. **ThreadPoolExecutor over asyncio:** External process I/O bound; ThreadPoolExecutor is simpler to debug and test with subprocess.
2. **Trivy native JSON, not CycloneDX:** One invocation, `DependsOn` field available, no schema quirks.
3. **Shallow clone (`--depth 1`):** Scanning doesn't need history; speeds up clones.
4. **One JSON + one SVG per repo:** Easy to inspect, avoids HTML/CSV scope creep.
5. **`--jobs 2` default:** GitHub unauthenticated rate limit is bottleneck, not CPU.
6. **Trivy DB downloaded at runtime, not baked in:** Keeps image smaller; first run slower but mitigated by mounting cache volume.
7. **Dependency graph fallback:** `DependsOn` coverage varies by ecosystem. Tool falls back to vulnerable-package nodes and documents limitation.

## Reality Check (Step 0)

Before implementation, verify Trivy JSON structure with a real scan:

```bash
git clone --depth 1 https://github.com/OWASP/NodeGoat /tmp/nodegoat
docker run --rm -v /tmp/nodegoat:/scan aquasec/trivy:latest \
  fs --scanners vuln --format json --list-all-pkgs /scan > /tmp/trivy_nodegoat.json
```

**Checklist:**
- Does `Results[].Packages[].DependsOn` exist and have data? (Determines graph implementation approach)
- What fields actually exist on vulnerabilities? (Only use actual fields; don't invent)

Save output as `tests/fixtures/trivy_sample.json`.

## Implementation Phases

1. **Phase 0** (15 min): Reality check on Trivy JSON structure
2. **Phase 1** (30 min): Scaffold `pyproject.toml`, CLI skeleton, Dockerfile
3. **Phase 2** (60 min): Core pipeline—scanner, parser, report writer, CLI orchestration
4. **Phase 3** (30 min): GitHub popularity fetch
5. **Phase 4** (40 min): Graphviz dependency graph (time-boxed; fallback to vulnerable packages if overrun)
6. **Phase 5** (30 min): Unit tests for parser and report generation
7. **Phase 6** (40 min): README documenting design decisions and trade-offs

## Result JSON Schema

```json
{
  "repository": { "url": "...", "name": "NodeGoat", "commit": "abc123" },
  "popularity": { "stars": 4200, "forks": 1100 },
  "severity_counts": { "CRITICAL": 2, "HIGH": 10, "MEDIUM": 20, "LOW": 5, "UNKNOWN": 0 },
  "vulnerabilities": [
    { "id": "CVE-...", "package": "...", "severity": "HIGH", "title": "..." }
  ],
  "dependency_graph": "NodeGoat.svg"
}
```

Include only fields confirmed in Trivy output; omit optional fields like `scanned_at`, `errors`, `critical_packages` unless implementation time allows.

## Stdout Summary Format

```
NodeGoat    → 4.2k  forks 1.1k  CRITICAL: 2  HIGH: 14  MEDIUM: 31  LOW: 5
railsgoat   → 1.9k  forks 500   CRITICAL: 0  HIGH: 8   MEDIUM: 12  LOW: 2
```

One line per repo, compact. Full vulnerability data goes to JSON only.

## Dependencies

- **typer:** CLI framework
- **httpx:** GitHub REST API client
- **graphviz:** SVG generation
- **pytest:** Testing (dev)

## Testing Strategy

- `test_parser.py`: Parse fixture; assert severity counts and package counts
- `test_report.py`: Assemble known input; assert result JSON has required keys
- No GitHub mocking tests (not worth the time for this scope)
- E2E verification: scan real repos, verify exit codes, check output files exist

## Verification Checklist

- [ ] `pip install -e .` and `code-guardian --help` work
- [ ] Real end-to-end scan against NodeGoat and railsgoat completes
- [ ] Exit code 1 on broken URL, other repos still complete
- [ ] Docker build and run successful
- [ ] `pytest tests/` passes
- [ ] Output JSON files and SVGs written to output directory
