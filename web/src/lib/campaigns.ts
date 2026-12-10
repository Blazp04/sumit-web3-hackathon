/**
 * Audit requests and community funding campaigns.
 *
 * FRONT-END MOCK: everything lives in localStorage until the back end exists. Keep every read and
 * write going through this module so it can be swapped for API calls (`/api/campaigns`) without
 * touching the pages. Changes made in one tab show up live in the others (the "storage" event).
 *
 * Pricing is not decided yet: `goalUsd` is a placeholder the requester can change.
 */
import { useEffect, useSyncExternalStore } from "react";
import { randomHex } from "./publicWallet";

export type Source =
  | { kind: "github"; repo: string; branch: string }
  | { kind: "files"; files: { name: string; lines: number }[] }
  | { kind: "address"; chain: string; address: string };

export type Funding = "self" | "community";

export type Donation = { from: string; amountUsd: number; at: number; tx: string };

export type Campaign = {
  id: string;
  createdAt: number;
  owner: string;
  projectName: string;
  source: Source;
  brief: string;
  focus: string[];
  funding: Funding;
  /** Where to send the quote: email or Telegram, optional. */
  contact: string;
  /** Placeholder target until pricing exists. */
  goalUsd: number;
  endsAt: number | null;
  donations: Donation[];
};

export const FOCUS_AREAS = [
  "Access control",
  "Reentrancy",
  "Token accounting",
  "Oracle / price manipulation",
  "Upgradeability",
  "Governance",
  "Signatures & replay",
  "Gas / DoS",
] as const;

export const DEFAULT_GOAL_USD = 2500;

const KEY = "bz-campaigns";
const listeners = new Set<() => void>();
let cache: Record<string, Campaign> = read();

function read(): Record<string, Campaign> {
  try {
    return JSON.parse(localStorage.getItem(KEY) ?? "{}");
  } catch {
    return {};
  }
}

function write(next: Record<string, Campaign>) {
  cache = next;
  try {
    localStorage.setItem(KEY, JSON.stringify(next));
  } catch {
    /* storage full or blocked: keep it in memory */
  }
  listeners.forEach((l) => l());
}

if (typeof window !== "undefined") {
  window.addEventListener("storage", (e) => {
    if (e.key !== KEY) return;
    cache = read();
    listeners.forEach((l) => l());
  });
}

function newId(): string {
  return Math.random().toString(36).slice(2, 6) + Date.now().toString(36).slice(-4);
}

export type NewCampaign = Omit<Campaign, "id" | "createdAt" | "donations">;

export function createCampaign(input: NewCampaign): Campaign {
  const c: Campaign = { ...input, id: newId(), createdAt: Date.now(), donations: [] };
  write({ ...cache, [c.id]: c });
  return c;
}

/**
 * Donate to a campaign. Mocked: waits like a wallet signature + confirmation would and records a
 * made-up transaction hash. Replace with a real transfer (USDC/ETH to the escrow contract) later.
 */
export async function donate(id: string, from: string, amountUsd: number): Promise<Donation> {
  await new Promise((r) => setTimeout(r, 1400));
  const c = cache[id] ?? (id === DEMO_ID ? demoCampaign() : null);
  if (!c) throw new Error("This campaign no longer exists.");
  const d: Donation = { from, amountUsd, at: Date.now(), tx: randomHex(32) };
  write({ ...cache, [id]: { ...c, donations: [d, ...c.donations] } });
  return d;
}

export function raised(c: Campaign): number {
  return c.donations.reduce((s, d) => s + d.amountUsd, 0);
}

export function useCampaign(id: string | undefined): Campaign | null {
  // The demo campaign is created on first visit so /c/demo always shows something.
  useEffect(() => {
    if (id === DEMO_ID && !cache[DEMO_ID]) write({ ...cache, [DEMO_ID]: demoCampaign() });
  }, [id]);
  return useSyncExternalStore(
    (l) => {
      listeners.add(l);
      return () => listeners.delete(l);
    },
    () => (id ? cache[id] ?? null : null),
  );
}

export function campaignUrl(id: string): string {
  return `${window.location.origin}/c/${id}`;
}

export function sourceLabel(s: Source): string {
  if (s.kind === "github") return s.repo.replace(/^https?:\/\/(www\.)?github\.com\//, "") + (s.branch ? ` @ ${s.branch}` : "");
  if (s.kind === "files") return `${s.files.length} Solidity file${s.files.length === 1 ? "" : "s"}`;
  return `${s.address} (${s.chain})`;
}

/* ------------------------------------------------------------------ demo data */
export const DEMO_ID = "demo";

function demoCampaign(): Campaign {
  const now = Date.now();
  const amounts = [250, 5, 5, 100, 25, 5, 50, 5, 500, 25, 5, 100, 5, 5, 25];
  return {
    id: DEMO_ID,
    createdAt: now - 6 * 86400_000,
    owner: "0x9f3c1b7e4a2d8c05e6f1a3b9d7c2e4f6a8b0c1d2",
    projectName: "CommunityVault",
    source: { kind: "github", repo: "https://github.com/example-dao/community-vault", branch: "main" },
    brief:
      "Shared treasury for our DAO: members deposit ETH, withdraw their share, and governance can sweep idle funds into a yield strategy. We just added the sweep function and an emergency pause, and nobody outside the core team has looked at it yet.",
    focus: ["Reentrancy", "Access control", "Token accounting"],
    funding: "community",
    contact: "",
    goalUsd: DEFAULT_GOAL_USD,
    endsAt: now + 9 * 86400_000,
    donations: amounts.map((a, i) => ({ from: randomHex(20), amountUsd: a, at: now - (i + 1) * 3.7 * 3600_000, tx: randomHex(32) })),
  };
}
