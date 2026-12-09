/**
 * Confirms a public GitHub repo before an audit is requested: that it exists, its default branch,
 * and how many Solidity files it has (outside dependencies). Goes through the server's GitHub proxy
 * (`/api/github/*`); it can still be rate limited, so callers must never block on it.
 */
import { useEffect, useState } from "react";

export type RepoCheck =
  | { state: "idle" }
  | { state: "checking" }
  | {
      state: "found"; fullName: string; description: string | null; branch: string; solFiles: number | null;
      defaultBranch: string; stars: number; language: string | null; pushedAt: string | null;
      /** Folders (two levels deep at most) that hold Solidity files, with how many each holds. */
      solDirs: SolDir[];
    }
  | { state: "missing" }
  | { state: "unknown"; /** When GitHub's hourly limit for this network resets, if that is why. */ resetAt?: number }; // rate limited, offline, or GitHub failed

/** "org/repo" from "org/repo", "github.com/org/repo" or a full URL; null if it isn't one. */
export function parseRepo(input: string): string | null {
  const m = input.trim().replace(/\.git$/, "").replace(/\/$/, "").match(/^(?:https?:\/\/)?(?:www\.)?(?:github\.com\/)?([\w.-]+)\/([\w.-]+)$/);
  return m ? `${m[1]}/${m[2]}` : null;
}

/* ------------------------------------------------------------------ the GitHub API, cached */
/**
 * GitHub allows 60 unauthenticated requests an hour per network (5,000 with the server's token).
 * Answers are kept in this browser for half an hour, so going back and forth in the wizard, or reloading, costs nothing.
 */
const TTL = 30 * 60 * 1000;
type Got = { status: number; data: any; resetAt?: number };

class RateLimited extends Error {
  constructor(public resetAt: number) { super("GitHub rate limit"); }
}

async function gh(path: string, signal: AbortSignal): Promise<Got> {
  const key = `bz-gh:${path}`;
  try {
    const hit = JSON.parse(localStorage.getItem(key) ?? "null") as { at: number; status: number; data: any } | null;
    if (hit && Date.now() - hit.at < TTL) return { status: hit.status, data: hit.data };
  } catch { /* storage unavailable or a bad entry: ask GitHub */ }
  // Through the server (src/breachzero/server/github.py): it holds the token and caches the answers.
  const r = await fetch(`/api/github/${path}`, { signal, headers: { Accept: "application/json" } });
  if ((r.status === 403 || r.status === 429) && r.headers.get("x-ratelimit-remaining") === "0")
    throw new RateLimited(Number(r.headers.get("x-ratelimit-reset") ?? 0) * 1000);
  const data = r.ok ? await r.json() : null;
  if (r.ok || r.status === 404) {
    try { localStorage.setItem(key, JSON.stringify({ at: Date.now(), status: r.status, data })); } catch { /* full: fine */ }
  }
  return { status: r.status, data };
}

export type SolDir = { path: string; count: number };

/** Every folder one or two levels deep that has Solidity files under it, by path. */
function dirsOf(paths: string[]): SolDir[] {
  const counts = new Map<string, number>();
  for (const p of paths) {
    const parts = p.split("/").slice(0, -1);
    for (let d = 1; d <= Math.min(2, parts.length); d++) {
      const dir = parts.slice(0, d).join("/");
      counts.set(dir, (counts.get(dir) ?? 0) + 1);
    }
  }
  return [...counts].map(([path, count]) => ({ path, count })).sort((a, b) => a.path.localeCompare(b.path));
}

const IGNORED = /(^|\/)(lib|node_modules|dependencies)\//;

async function check(repo: string, branch: string | null, signal: AbortSignal): Promise<RepoCheck> {
  let r: Got;
  try {
    r = await gh(`repos/${repo}`, signal);
  } catch (e) {
    if (e instanceof RateLimited) return { state: "unknown", resetAt: e.resetAt };
    throw e;
  }
  if (r.status === 404) return { state: "missing" };
  if (r.status !== 200) return { state: "unknown" };
  const info = r.data;
  const ref = branch || info.default_branch;
  const meta = { defaultBranch: info.default_branch as string, stars: info.stargazers_count ?? 0, language: info.language ?? null, pushedAt: info.pushed_at ?? null };
  let solFiles: number | null = null;
  let solDirs: SolDir[] = [];
  try {
    const t = await gh(`repos/${repo}/git/trees/${encodeURIComponent(ref)}?recursive=1`, signal);
    if (t.status === 404) return { state: "found", fullName: info.full_name, description: info.description, branch: ref, solFiles: -1, solDirs, ...meta };
    if (t.status === 200) {
      const tree = t.data;
      const sol = (tree.tree as { path: string; type: string }[]).filter((e) => e.type === "blob" && e.path.endsWith(".sol") && !IGNORED.test(e.path)).map((e) => e.path);
      solFiles = sol.length;
      solDirs = dirsOf(sol);
    }
  } catch (e) {
    if ((e as Error).name === "AbortError") throw e;
  }
  return { state: "found", fullName: info.full_name, description: info.description, branch: ref, solFiles, solDirs, ...meta };
}

/**
 * Looks the repo up once the input has settled. `branch` empty means the default branch.
 * solFiles is -1 when the branch does not exist, null when it could not be counted.
 */
export function useRepoCheck(input: string, branch: string): RepoCheck {
  const repo = parseRepo(input);
  const [result, setResult] = useState<RepoCheck>({ state: "idle" });
  useEffect(() => {
    if (!repo) {
      setResult({ state: "idle" });
      return;
    }
    const ctl = new AbortController();
    const t = setTimeout(() => {
      setResult({ state: "checking" });
      check(repo, branch.trim() || null, ctl.signal)
        .then(setResult)
        .catch((e) => (e as Error).name !== "AbortError" && setResult({ state: "unknown" }));
    }, 450);
    return () => {
      clearTimeout(t);
      ctl.abort();
    };
  }, [repo, branch]);
  return result;
}

export type Commit = { sha: string; message: string; author: string | null; date: string | null };

/**
 * The branches of a repo (default first, then by name) and the latest commit on `branch`: the
 * exact code an audit request pins. Empty while loading or when GitHub cannot be reached.
 */
export function useRepoBranches(fullName: string | null, branch: string | null) {
  const [branches, setBranches] = useState<string[]>([]);
  const [commit, setCommit] = useState<Commit | null>(null);
  const [commitLoading, setCommitLoading] = useState(false);

  useEffect(() => {
    setBranches([]);
    if (!fullName) return;
    const ctl = new AbortController();
    gh(`repos/${fullName}/branches?per_page=100`, ctl.signal)
      .then((r) => setBranches(r.status === 200 ? (r.data as { name: string }[]).map((b) => b.name) : []))
      .catch(() => {});
    return () => ctl.abort();
  }, [fullName]);

  useEffect(() => {
    setCommit(null);
    if (!fullName || !branch) return;
    const ctl = new AbortController();
    setCommitLoading(true);
    gh(`repos/${fullName}/commits/${encodeURIComponent(branch)}`, ctl.signal)
      .then((r) => (r.status === 200 ? r.data : null))
      .then((c) => c && setCommit({ sha: c.sha, message: String(c.commit?.message ?? "").split("\n")[0], author: c.author?.login ?? c.commit?.author?.name ?? null, date: c.commit?.author?.date ?? null }))
      .catch(() => {})
      .finally(() => !ctl.signal.aborted && setCommitLoading(false));
    return () => ctl.abort();
  }, [fullName, branch]);

  return { branches, commit, commitLoading };
}
