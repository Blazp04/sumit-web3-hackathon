"""Read-only proxy to the public GitHub API, for the /launch wizard.

The browser asks `/api/github/<path>` instead of api.github.com, so the token stays on the server
and the whole team shares its 5,000 requests an hour instead of 60 per network. With no
`GITHUB_TOKEN` it still works, unauthenticated. Only the four lookups the wizard makes are allowed
(a repository, its branches, a tree, a commit), answers are cached for ten minutes, and the rate
limit headers are passed through so the page can say when a limit resets.
"""

from __future__ import annotations

import os
import re
import threading
import time

import httpx
from fastapi import FastAPI, HTTPException, Response

API = "https://api.github.com"
TTL_S = 600
NAME = r"[A-Za-z0-9_.-]+"
REF = r"[A-Za-z0-9_./%-]+"
ALLOWED = [
    re.compile(rf"^repos/{NAME}/{NAME}$"),
    re.compile(rf"^repos/{NAME}/{NAME}/branches$"),
    re.compile(rf"^repos/{NAME}/{NAME}/git/trees/{REF}$"),
    re.compile(rf"^repos/{NAME}/{NAME}/commits/{REF}$"),
]
PASS_HEADERS = ("x-ratelimit-remaining", "x-ratelimit-reset", "x-ratelimit-limit")
QUERY = {"per_page", "recursive"}

_cache: dict[str, tuple[float, int, bytes, dict]] = {}
_lock = threading.Lock()


def mount(app: FastAPI) -> None:
    client = httpx.Client(timeout=15, headers={"Accept": "application/vnd.github+json", "User-Agent": "breachzero"})

    @app.get("/api/github/{path:path}")
    def github(path: str, per_page: str | None = None, recursive: str | None = None):
        if ".." in path or not any(p.match(path) for p in ALLOWED):
            raise HTTPException(404, "not a lookup this proxy makes")
        params = {k: v for k, v in (("per_page", per_page), ("recursive", recursive)) if v is not None and k in QUERY}
        key = path + "?" + "&".join(f"{k}={v}" for k, v in sorted(params.items()))
        now = time.time()
        with _lock:
            hit = _cache.get(key)
        if hit and now - hit[0] < TTL_S:
            _, status, body, headers = hit
            return Response(body, status_code=status, media_type="application/json", headers=headers)

        token = os.environ.get("GITHUB_TOKEN", "").strip()
        auth = {"Authorization": f"Bearer {token}"} if token else {}
        try:
            r = client.get(f"{API}/{path}", params=params, headers=auth)
        except httpx.HTTPError as e:
            raise HTTPException(502, f"GitHub could not be reached: {type(e).__name__}") from e
        headers = {h: r.headers[h] for h in PASS_HEADERS if h in r.headers}
        if r.status_code in (200, 404):
            with _lock:
                _cache[key] = (now, r.status_code, r.content, headers)
        return Response(r.content, status_code=r.status_code, media_type="application/json", headers=headers)
