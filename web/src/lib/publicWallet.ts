/**
 * Wallet connection for the public pages (onboarding wizard, campaign page).
 *
 * Uses the browser wallet directly through EIP-1193 (`window.ethereum`: MetaMask, Rabby, Coinbase…),
 * so there is no wallet SDK dependency yet. When no browser wallet is installed, a "demo wallet"
 * with a random address stands in, so the flow can be shown and tested end to end.
 *
 * The connection is shared by every component through a tiny external store and kept for the
 * browser session.
 */
import { useSyncExternalStore } from "react";

type Eip1193 = {
  request(args: { method: string; params?: unknown[] }): Promise<unknown>;
  on?(event: string, fn: (...args: any[]) => void): void;
  removeListener?(event: string, fn: (...args: any[]) => void): void;
};

/** The injected wallet, if any. Read locally: the marketplace wallet (lib/wallet.tsx) declares its own global type. */
const eth = (): Eip1193 | undefined => (window as unknown as { ethereum?: Eip1193 }).ethereum;

export type WalletKind = "injected" | "demo";
export type WalletState = { address: string | null; kind: WalletKind | null; connecting: boolean; error: string | null };

const KEY = "bz-wallet";
let state: WalletState = load();
const listeners = new Set<() => void>();

function load(): WalletState {
  try {
    const raw = sessionStorage.getItem(KEY);
    if (raw) {
      const s = JSON.parse(raw) as { address: string; kind: WalletKind };
      return { address: s.address, kind: s.kind, connecting: false, error: null };
    }
  } catch {
    /* ignore */
  }
  return { address: null, kind: null, connecting: false, error: null };
}

function set(next: Partial<WalletState>) {
  state = { ...state, ...next };
  try {
    if (state.address && state.kind) sessionStorage.setItem(KEY, JSON.stringify({ address: state.address, kind: state.kind }));
    else sessionStorage.removeItem(KEY);
  } catch {
    /* private mode */
  }
  listeners.forEach((l) => l());
}

export function hasBrowserWallet(): boolean {
  return typeof window !== "undefined" && !!eth();
}

export function randomHex(bytes: number): string {
  const a = new Uint8Array(bytes);
  crypto.getRandomValues(a);
  return "0x" + Array.from(a, (b) => b.toString(16).padStart(2, "0")).join("");
}

export async function connect(kind: WalletKind): Promise<string | null> {
  set({ connecting: true, error: null });
  try {
    if (kind === "injected") {
      const provider = eth();
      if (!provider) throw new Error("No browser wallet found. Install MetaMask or use the demo wallet.");
      const accounts = (await provider.request({ method: "eth_requestAccounts" })) as string[];
      if (!accounts?.length) throw new Error("The wallet returned no account.");
      set({ address: accounts[0], kind, connecting: false });
      return accounts[0];
    }
    const address = randomHex(20);
    set({ address, kind, connecting: false });
    return address;
  } catch (e: any) {
    const msg = e?.code === 4001 ? "The connection request was rejected in the wallet." : e?.message ?? String(e);
    set({ connecting: false, error: msg });
    return null;
  }
}

export function disconnect() {
  set({ address: null, kind: null, error: null });
}

// Follow account switches in the browser wallet.
if (typeof window !== "undefined" && eth()?.on) {
  eth()!.on!("accountsChanged", (accounts: string[]) => {
    if (state.kind !== "injected") return;
    if (accounts?.length) set({ address: accounts[0] });
    else disconnect();
  });
}

export function useWallet(): WalletState {
  return useSyncExternalStore(
    (l) => {
      listeners.add(l);
      return () => listeners.delete(l);
    },
    () => state,
  );
}

export function shortAddress(a: string): string {
  return a.length > 12 ? `${a.slice(0, 6)}…${a.slice(-4)}` : a;
}

/** A deterministic colour pair for an address: used for the little identicon dots. */
export function addressHue(a: string): number {
  let h = 0;
  for (let i = 2; i < a.length; i++) h = (h * 31 + a.charCodeAt(i)) % 360;
  return h;
}
