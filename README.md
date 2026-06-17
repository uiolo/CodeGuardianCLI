# Code Guardian CLI

Scans Git repositories for vulnerabilities using Trivy and generates per-repo JSON reports with Graphviz dependency graphs.

## Quick Start (Docker)

### Step 1 — Build the image

```bash
docker build -t code-guardian .
```

### Step 2 — Scan repositories

```bash
mkdir -p results

docker run --rm \
  -v $(pwd)/results:/results \
  code-guardian \
    https://github.com/OWASP/NodeGoat \
    https://github.com/OWASP/railsgoat \
    --output-dir /results
```

Results land in `./results/` as `<name>.json` and `<name>.svg`.

> **GitHub token:** omitting it works fine for public repos. GitHub allows 60 unauthenticated API requests/hour. Add `-e GITHUB_TOKEN=ghp_...` only if you hit rate limits or are scanning private repos.

### Step 2 (cached) — Speed up repeated runs

Mount a local directory to persist the Trivy vulnerability DB between runs:

```bash
mkdir -p results .trivy-cache

docker run --rm \
  -v $(pwd)/results:/results \
  -v $(pwd)/.trivy-cache:/home/guardian/.cache/trivy \
  code-guardian \
    https://github.com/OWASP/NodeGoat \
    https://github.com/OWASP/railsgoat \
    --output-dir /results
```

## Local Development

Requires Python 3.11+, [Trivy](https://trivy.dev/latest/getting-started/installation/), and [Graphviz](https://graphviz.org/download/) (`dot` on PATH).

```bash
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate

pip install -e ".[dev]"

code-guardian --help
code-guardian scan https://github.com/OWASP/NodeGoat --output-dir ./results

pytest tests/
pytest tests/test_parser.py::test_severity_counts   # run a single test
```

## Usage

```
code-guardian scan REPO_URL [REPO_URL ...]
  --output-dir  -o  Directory for output files  [default: ./results]
  --jobs        -j  Parallel scan workers       [default: 2]
  --github-token    GitHub API token (or set GITHUB_TOKEN env var)
  --timeout         Timeout in seconds per repo [default: 300]
  --no-graph        Skip dependency graph generation
```

**Exit codes:** `0` = all repos ok · `1` = any repo failed · `2` = usage error

## Example Output

```
NodeGoat        → ★ 2.1k   forks 2.6k   CRITICAL: 10   HIGH: 39   MEDIUM: 17   LOW: 10
railsgoat       → ★ 1.9k   forks 500    CRITICAL: 0    HIGH: 8    MEDIUM: 12   LOW: 2
```

Full vulnerability detail goes to `<name>.json`. Dependency graph goes to `<name>.svg`.

## Output Files

Each scanned repo produces two files in `--output-dir`:

- **`<name>.json`** — repo metadata, popularity, severity counts, full vulnerability list, SVG reference
- **`<name>.svg`** — dependency graph: vulnerable packages and their direct dependents, CRITICAL packages in red, HIGH in orange

## Design Decisions

| Decision | Choice | Rationale |
|----------|--------|-----------|
| Concurrency | `ThreadPoolExecutor` | External process I/O bound; simpler to debug and test than asyncio |
| Trivy output format | Native JSON (`--list-all-pkgs`) | `DependsOn` field available; one invocation; no schema translation |
| Clone depth | `--depth 1` | History is irrelevant to vulnerability scanning; faster clones |
| `--jobs` default | 2 | GitHub unauthenticated rate limit (60 req/hr) is the bottleneck, not CPU |
| Trivy DB | Downloaded at runtime | Keeps image smaller; mount `.trivy-cache` volume for repeated runs |
| Data model | `dict[str, Any]` | Avoids dataclass boilerplate for a task of this scope |
| Dependency graph scope | Vulnerable packages + direct parents only | Full transitive graph for real projects (e.g. NodeGoat: 380 packages) produces an unreadable SVG; focusing on the blast radius of each vulnerability is more actionable |
| Graph fallback | Standalone vulnerable-package nodes | `DependsOn` coverage is ecosystem-dependent; npm/yarn lockfiles populate it, others may not — never produce an empty graph |

### Dependency Graph Notes

Trivy's `DependsOn` coverage is ecosystem-dependent. For npm/yarn projects with lockfiles, full edge data is available. For ecosystems where `DependsOn` is absent, the graph falls back to showing only vulnerable packages as labeled nodes.
