# Code Guardian CLI

Scans Git repositories for vulnerabilities using Trivy, prints a severity summary per repo, and writes a JSON report + SVG dependency graph per repo.

## Docker

Build:

```bash
docker build -t code-guardian .
```

Run (first time downloads the Trivy DB, takes ~30s extra):

```bash
docker run --rm \
  -v $(pwd)/results:/results \
  code-guardian \
    https://github.com/OWASP/NodeGoat \
    https://github.com/OWASP/railsgoat \
    --output-dir /results
```

Run with cached Trivy DB (faster on repeated runs):

```bash
docker run --rm \
  -v $(pwd)/results:/results \
  -v $(pwd)/.trivy-cache:/home/guardian/.cache/trivy \
  code-guardian \
    https://github.com/OWASP/NodeGoat \
    https://github.com/OWASP/railsgoat \
    --output-dir /results
```

GitHub token is optional. Without it the GitHub API still works for public repos but is rate-limited to 60 requests/hour. Pass `-e GITHUB_TOKEN=ghp_...` if needed.

## Local development

Requires Python 3.11+, Trivy, and optionally Graphviz (`dot`) for SVG generation.

```bash
python3 -m venv .venv
source .venv/bin/activate

pip install -e ".[dev]"
pytest tests/
```

## Usage

```
code-guardian scan REPO_URL [REPO_URL ...]
  --output-dir  -o  output directory        [default: ./results]
  --jobs        -j  parallel workers        [default: 2]
  --github-token    GitHub token (or GITHUB_TOKEN env var)
  --timeout         seconds per repo        [default: 300]
  --no-graph        skip SVG generation
```

Exit codes: 0 = all ok, 1 = any repo failed, 2 = usage error.

## Example output

```
NodeGoat        → ★ 2.1k   forks 2.6k   CRITICAL: 10   HIGH: 39   MEDIUM: 17   LOW: 10
railsgoat       → ★ 1.9k   forks 500    CRITICAL: 0    HIGH: 8    MEDIUM: 12   LOW: 2
```

Each repo produces `<name>.json` (full results) and `<name>.svg` (dependency graph, CRITICAL in red).

## Design decisions

**ThreadPoolExecutor over asyncio** — the bottleneck is subprocess I/O (git clone, trivy), not Python concurrency. ThreadPoolExecutor is simpler to debug and test.

**`trivy fs --format json --list-all-pkgs`** — gives dependency relationships in a single request

**Shallow clone (`--depth 1`)** — vulnerability scanning doesn't need history.

**`--jobs 2` default** — GitHub unauthenticated rate limit (60/hr) is the bottleneck, not CPU.

**Trivy DB at runtime, not baked into image** — keeps image smaller. Mount `.trivy-cache` to persist it across runs.

**`dict[str, Any]` instead of dataclasses** — less boilerplate for a project of this scope.

**Dependency graph shows vulnerable packages + direct parents only** — the full transitive graph for a real project is unreadable. Showing what directly depends on each vulnerable package is more actionable.

**Graph fallback** — if DependsOn is missing (ecosystem-dependent; npm lockfiles populate it), the graph falls back to showing nodes for each vulnerable package. Never produces an empty graph.
