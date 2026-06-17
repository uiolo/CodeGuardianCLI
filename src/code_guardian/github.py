import re
from typing import Any

import httpx

_GITHUB_RE = re.compile(r"https?://github\.com/([^/]+)/([^/]+?)(?:\.git)?$")


def fetch_popularity(url: str, token: str | None = None) -> dict[str, int] | None:
    m = _GITHUB_RE.match(url.rstrip("/"))
    if not m:
        return None

    owner, repo = m.group(1), m.group(2)
    headers = {"Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"

    try:
        r = httpx.get(
            f"https://api.github.com/repos/{owner}/{repo}",
            headers=headers,
            timeout=15,
        )
        r.raise_for_status()
        data = r.json()
        return {
            "stars": data.get("stargazers_count", 0),
            "forks": data.get("forks_count", 0),
        }
    except httpx.HTTPError:
        return None
