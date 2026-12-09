/**
 * Wallet, sign-in and marketplace configuration for the whole app.
 *
 * `WalletRoot` loads `/api/market/config` and `/api/auth/me` and hands three things to the tree:
 *
 *   useMarket()  the marketplace configuration (chain, escrow, tokens, fixtures), or why it is missing
 *   useAuth()    who is signed in and the roles the server reports for them
 *   useWallet()  the connected wallet and the few things views do with it (send, read, sign)
 *
 * The wallet libraries (wagmi, RainbowKit) need the chain from the configuration before they can
 * start, so they live in `walletRuntime.tsx`, a separate chunk that mounts beside the app once the
 * configuration is in. Nothing here imports them: without a chain, or if that chunk fails, the
 * rest of the app keeps working and `useWallet()` simply reports "unavailable".
 */
import { Component, Suspense, createContext, lazy, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import type { Abi } from "viem";
import { api } from "./api";
import { useDemoMode } from "./mode";
import { errorText, type AuthMe, type ChainConfig, type MarketConfig, type TokenInfo, type TypedDataPayload } from "./market";

const Runtime = lazy(() => import("./walletRuntime"));

/* ------------------------------------------------------------------ marketplace configuration */
export interface MarketState {
  config: MarketConfig | null;
  chain: ChainConfig | null;
  loading: boolean;
  error: string | null;
  reload: () => void;
}

const MarketCtx = createContext<MarketState>({ config: null, chain: null, loading: true, error: null, reload: () => {} });

export function useMarket(): MarketState {
  return useContext(MarketCtx);
}

function useMarketLoader(): MarketState {
  const [config, setConfig] = useState<MarketConfig | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const alive = useRef(true);
  // The fixtures in the configuration are the demo's: fetch it again when Demo mode flips.
  const { demo } = useDemoMode();

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const c = await api.get<MarketConfig>("/api/market/config");
      if (!alive.current) return;
      setConfig(c);
      setError(null);
    } catch (e) {
      if (alive.current) setError(errorText(e));
    } finally {
      if (alive.current) setLoading(false);
    }
  }, []);

  useEffect(() => {
    alive.current = true;
    load();
    return () => {
      alive.current = false;
    };
  }, [load, demo]);

  return useMemo(() => ({ config, chain: config?.chain ?? null, loading, error, reload: load }), [config, loading, error, load]);
}

/* ------------------------------------------------------------------ sign-in */
export interface AuthState {
  /** What `/api/auth/me` last answered. Roles are the server's; nothing here computes them. */
  me: AuthMe | null;
  loading: boolean;
  /** The last sign-in failure, in the server's words. */
  error: string | null;
  signedIn: boolean;
  address: string | null;
  roles: string[];
  refresh: () => Promise<AuthMe | null>;
  signOut: () => Promise<void>;
  setError: (message: string | null) => void;
}

const ANONYMOUS: AuthMe = { authenticated: false, address: null, roles: [] };

const AuthCtx = createContext<AuthState>({
  me: null,
  loading: true,
  error: null,
  signedIn: false,
  address: null,
  roles: [],
  refresh: async () => null,
  signOut: async () => {},
  setError: () => {},
});

export function useAuth(): AuthState {
  return useContext(AuthCtx);
}

function useAuthLoader(): AuthState {
  const [me, setMe] = useState<AuthMe | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    let next: AuthMe | null = null;
    try {
      next = await api.get<AuthMe>("/api/auth/me");
    } catch {
      /* API not reachable: nobody is signed in as far as this page can tell */
    }
    const value = next ?? ANONYMOUS;
    // Keep the same object while nothing changed, so views do not re-render on every poll.
    setMe((prev) => (prev && JSON.stringify(prev) === JSON.stringify(value) ? prev : value));
    setLoading(false);
    return next;
  }, []);

  // RainbowKit asks for a sign-out on every wallet disconnect, signed in or not: only a real session is ended on the server.
  const session = useRef(false);
  session.current = !!me?.authenticated;
  const signOut = useCallback(async () => {
    if (!session.current) return;
    try {
      await api.post("/api/auth/logout");
    } catch {
      /* the session cookie is gone or the API is down; the next refresh says which */
    }
    await refresh();
  }, [refresh]);

  useEffect(() => {
    refresh();
  }, [refresh]);

  // Roles can change on the server (a controller gets verified, a donation is indexed).
  const signedIn = !!me?.authenticated;
  useEffect(() => {
    if (!signedIn) return;
    const id = window.setInterval(refresh, 20000);
    const onVisible = () => document.visibilityState === "visible" && refresh();
    document.addEventListener("visibilitychange", onVisible);
    return () => {
      window.clearInterval(id);
      document.removeEventListener("visibilitychange", onVisible);
    };
  }, [signedIn, refresh]);

  return useMemo(
    () => ({ me, loading, error, signedIn, address: me?.address ?? null, roles: me?.roles ?? [], refresh, signOut, setError }),
    [me, loading, error, signedIn, refresh, signOut],
  );
}

/* ------------------------------------------------------------------ wallet */
export interface ContractCall {
  address: string;
  abi: Abi;
  functionName: string;
  args?: readonly unknown[];
  /** Native value sent with the call, in wei. */
  value?: bigint;
}

export interface WalletApi {
  /** `loading` until the configuration and the wallet libraries are in; `unavailable` when there is no chain. */
  status: "loading" | "unavailable" | "ready";
  reason: string | null;
  /** The connected wallet account, if any. */
  address: string | null;
  /** The chain the wallet is on. */
  chainId: number | null;
  wrongChain: boolean;
  connectorName: string | null;
  /** Open the connect dialog (or its sign-in step when a wallet is connected but not signed in). */
  openConnect: () => void;
  /** Simulate a contract call, send it from the connected wallet and wait for the receipt. Returns the transaction hash. */
  send: (call: ContractCall) => Promise<string>;
  read: <T = unknown>(call: Omit<ContractCall, "value">) => Promise<T>;
  /** Balance of the connected wallet in `token`'s smallest unit. */
  balanceOf: (token: TokenInfo) => Promise<bigint>;
  signMessage: (message: string) => Promise<string>;
  signTypedData: (typed: TypedDataPayload) => Promise<string>;
}

const notReady = async (): Promise<never> => {
  throw new Error("No wallet is available.");
};

const OFFLINE: WalletApi = {
  status: "unavailable",
  reason: null,
  address: null,
  chainId: null,
  wrongChain: false,
  connectorName: null,
  openConnect: () => {},
  send: notReady,
  read: notReady,
  balanceOf: notReady,
  signMessage: notReady,
  signTypedData: notReady,
};

const WalletCtx = createContext<WalletApi>(OFFLINE);

export function useWallet(): WalletApi {
  return useContext(WalletCtx);
}

/** The live part of `WalletApi`, published by the wallet runtime once it is mounted. */
export type WalletBridge = Omit<WalletApi, "status" | "reason">;

/** Plumbing between this module and the wallet runtime chunk. */
export interface RuntimeLink {
  publish: (bridge: WalletBridge | null) => void;
  /** Where the Shell wants the wallet button drawn. */
  slot: HTMLElement | null;
  setSlot: (el: HTMLElement | null) => void;
}

export const RuntimeCtx = createContext<RuntimeLink>({ publish: () => {}, slot: null, setSlot: () => {} });

/** Marks the place for the wallet button. The wallet runtime renders RainbowKit's ConnectButton into it. */
export function WalletSlot({ className }: { className?: string }) {
  const { setSlot } = useContext(RuntimeCtx);
  return <div ref={setSlot} className={className} />;
}

class Boundary extends Component<{ onError: (message: string) => void; children: ReactNode }, { failed: boolean }> {
  state = { failed: false };
  static getDerivedStateFromError() {
    return { failed: true };
  }
  componentDidCatch(error: unknown) {
    this.props.onError(errorText(error));
  }
  render() {
    return this.state.failed ? null : this.props.children;
  }
}

const SUPPORTED_CHAINS = [31337, 84532];

export function WalletRoot({ children }: { children: ReactNode }) {
  const market = useMarketLoader();
  const auth = useAuthLoader();
  const [bridge, setBridge] = useState<WalletBridge | null>(null);
  const [slot, setSlot] = useState<HTMLElement | null>(null);
  const [crash, setCrash] = useState<string | null>(null);

  // The runtime is rebuilt only when the chain it talks to actually changes, not on every reload of the configuration.
  const chain = market.chain;
  const key = chain ? `${chain.chain_id}|${chain.rpc_url ?? ""}|${chain.escrow}|${JSON.stringify(chain.dev_accounts ?? null)}` : "";
  // eslint-disable-next-line react-hooks/exhaustive-deps
  const runtimeChain = useMemo(() => chain, [key]);
  const supported = !!runtimeChain && SUPPORTED_CHAINS.includes(runtimeChain.chain_id);

  const link = useMemo<RuntimeLink>(() => ({ publish: setBridge, slot, setSlot }), [slot]);

  const wallet = useMemo<WalletApi>(() => {
    if (bridge && supported && !crash) return { ...bridge, status: "ready", reason: null };
    if (crash) return { ...OFFLINE, reason: `The wallet could not start: ${crash}` };
    if (market.loading && !market.config) return { ...OFFLINE, status: "loading" };
    if (market.error && !market.config) return { ...OFFLINE, reason: `The marketplace configuration could not be loaded: ${market.error}` };
    if (!runtimeChain) return { ...OFFLINE, reason: "The chain is not available: start the local node and deploy the contracts." };
    if (!supported) return { ...OFFLINE, reason: `Chain ${runtimeChain.chain_id} is not supported by this app.` };
    return { ...OFFLINE, status: "loading" };
  }, [bridge, supported, crash, market.loading, market.config, market.error, runtimeChain]);

  return (
    <MarketCtx.Provider value={market}>
      <AuthCtx.Provider value={auth}>
        <RuntimeCtx.Provider value={link}>
          <WalletCtx.Provider value={wallet}>{children}</WalletCtx.Provider>
          {supported && runtimeChain && !crash && (
            <Boundary key={key} onError={setCrash}>
              <Suspense fallback={null}>
                <Runtime chain={runtimeChain} />
              </Suspense>
            </Boundary>
          )}
        </RuntimeCtx.Provider>
      </AuthCtx.Provider>
    </MarketCtx.Provider>
  );
}
