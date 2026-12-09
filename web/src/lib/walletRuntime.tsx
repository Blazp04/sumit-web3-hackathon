/**
 * The wallet runtime: wagmi and RainbowKit, started from the chain in `/api/market/config`.
 *
 * Loaded as its own chunk by `wallet.tsx` and mounted beside the app, not around it, so the app
 * never waits for it. It talks back through `RuntimeCtx`: it publishes the wallet bridge that
 * `useWallet()` returns, and draws RainbowKit's ConnectButton into the slot the Shell marked.
 *
 * Sign-in is Sign-In with Ethereum against `/api/auth/*`. The session lives in an HttpOnly cookie
 * and always follows the wallet: a session whose address is not the connected account is ended.
 *
 * Local development wallets: a local chain lists its unlocked node accounts in `dev_accounts`.
 * Each becomes a wallet built on wagmi's `mock` connector, which forwards `personal_sign`,
 * `eth_signTypedData_v4` and `eth_sendTransaction` to the node. There are no private keys here.
 */
import "@rainbow-me/rainbowkit/styles.css";
import {
  ConnectButton,
  RainbowKitAuthenticationProvider,
  RainbowKitProvider,
  connectorsForWallets,
  createAuthenticationAdapter,
  lightTheme,
  useConnectModal,
  type AuthenticationStatus,
  type Theme,
  type Wallet,
} from "@rainbow-me/rainbowkit";
import { coinbaseWallet, injectedWallet, metaMaskWallet, walletConnectWallet } from "@rainbow-me/rainbowkit/wallets";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { memo, useContext, useEffect, useMemo, useRef } from "react";
import { createPortal } from "react-dom";
import { erc20Abi, type Address, type Chain } from "viem";
import { createSiweMessage } from "viem/siwe";
import { WagmiProvider, createConfig, createConnector, http, useAccount, type Config } from "wagmi";
import {
  getAccount,
  getBalance,
  readContract,
  signMessage,
  signTypedData,
  simulateContract,
  switchChain,
  waitForTransactionReceipt,
  writeContract,
} from "wagmi/actions";
import { baseSepolia, foundry } from "wagmi/chains";
import { mock } from "wagmi/connectors";
import { WalletButton, type WalletButtonKind } from "../market/WalletButton";
import { api } from "./api";
import { errorText, sameAddress, type ChainConfig, type TokenInfo, type TypedDataPayload } from "./market";
import { RuntimeCtx, useAuth, type ContractCall, type WalletBridge } from "./wallet";

/* ------------------------------------------------------------------ local development wallets */
const DEV_WALLET_KEY = "bz.dev-wallet";

function rememberedDevWallet(): string | null {
  try {
    return window.localStorage.getItem(DEV_WALLET_KEY);
  } catch {
    return null;
  }
}

function rememberDevWallet(id: string | null) {
  try {
    if (id) window.localStorage.setItem(DEV_WALLET_KEY, id);
    else window.localStorage.removeItem(DEV_WALLET_KEY);
  } catch {
    /* private mode: the wallet simply does not reconnect after a reload */
  }
}

/** A theme token's value, for the places that cannot take a CSS variable (an SVG data URI). */
function token(name: string, fallback: string): string {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim() || fallback;
}

function roleLabel(role: string): string {
  const spaced = role.replace(/([a-z])([A-Z])/g, "$1 $2");
  return spaced.charAt(0).toUpperCase() + spaced.slice(1);
}

function devIcon(label: string): string {
  const initials = label.split(" ").map((w) => w[0]).join("").slice(0, 2).toUpperCase();
  const svg =
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 56 56"><rect width="56" height="56" fill="${token("--color-ink", "black")}"/>` +
    `<text x="28" y="35" text-anchor="middle" font-family="ui-monospace,Menlo,monospace" font-size="20" font-weight="700" fill="${token("--color-brand", "white")}">${initials}</text></svg>`;
  return `data:image/svg+xml,${encodeURIComponent(svg)}`;
}

/**
 * One unlocked account of the local node as a RainbowKit wallet. The id and name are unique per
 * role: several `mock` connectors would otherwise all be called "mock" and collide.
 */
function devWallet(role: string, address: Address): () => Wallet {
  const id = `dev-${role}`;
  const label = roleLabel(role);
  const name = `${label} (local)`;
  return () => ({
    id,
    name,
    shortName: label,
    iconUrl: devIcon(label),
    iconBackground: "var(--color-ink)",
    installed: true,
    createConnector: (details) =>
      createConnector((config) => {
        const base = mock({ accounts: [address] })(config);
        return {
          ...base,
          id,
          name,
          // The node account is always there, so this wallet can come back after a reload:
          // it is "authorized" when it was the one in use.
          connect: (async (parameters) => {
            const result = await base.connect(parameters);
            rememberDevWallet(id);
            return result;
          }) as typeof base.connect,
          async disconnect() {
            await base.disconnect();
            if (rememberedDevWallet() === id) rememberDevWallet(null);
          },
          async isAuthorized() {
            return rememberedDevWallet() === id;
          },
          ...details,
        };
      }),
  });
}

/* ------------------------------------------------------------------ wagmi + RainbowKit setup */
interface Built {
  config: Config;
  chain: Chain;
  queryClient: QueryClient;
  theme: Theme;
  bridge: Pick<WalletBridge, "send" | "read" | "balanceOf" | "signMessage" | "signTypedData">;
}

function chainOf(cfg: ChainConfig): Chain {
  if (cfg.chain_id === foundry.id) {
    const url = cfg.rpc_url || foundry.rpcUrls.default.http[0];
    return { ...foundry, name: "Local chain", rpcUrls: { default: { http: [url] } } };
  }
  return baseSepolia;
}

/** RainbowKit's light theme with every visible colour and the font taken from the app's tokens. */
function appTheme(): Theme {
  const base = lightTheme({
    accentColor: "var(--color-brand)",
    accentColorForeground: "var(--color-on-brand)",
    borderRadius: "medium",
    fontStack: "system",
    overlayBlur: "none",
  });
  return {
    ...base,
    fonts: { body: "var(--font-sans)" },
    colors: {
      ...base.colors,
      actionButtonBorder: "var(--color-line)",
      actionButtonBorderMobile: "var(--color-line)",
      actionButtonSecondaryBackground: "var(--color-sunken)",
      closeButton: "var(--color-muted)",
      closeButtonBackground: "var(--color-sunken)",
      connectButtonBackground: "var(--color-surface)",
      connectButtonBackgroundError: "var(--color-bad)",
      connectButtonInnerBackground: "var(--color-sunken)",
      connectButtonText: "var(--color-ink)",
      connectButtonTextError: "var(--color-on-status)",
      connectionIndicator: "var(--color-ok)",
      downloadBottomCardBackground: "var(--color-surface)",
      downloadTopCardBackground: "var(--color-sunken)",
      error: "var(--color-bad)",
      generalBorder: "var(--color-line)",
      generalBorderDim: "var(--color-line)",
      menuItemBackground: "var(--color-sunken)",
      modalBackdrop: "color-mix(in srgb, var(--color-ink) 25%, transparent)",
      modalBackground: "var(--color-surface)",
      modalBorder: "var(--color-line)",
      modalText: "var(--color-ink)",
      modalTextDim: "var(--color-faint)",
      modalTextSecondary: "var(--color-muted)",
      profileAction: "var(--color-surface)",
      profileActionHover: "var(--color-sunken)",
      profileForeground: "var(--color-sunken)",
      selectedOptionBorder: "var(--color-ink)",
      standby: "var(--color-warn)",
    },
  };
}

function build(cfg: ChainConfig): Built {
  const chain = chainOf(cfg);
  const projectId = (import.meta.env.VITE_WALLETCONNECT_PROJECT_ID as string | undefined)?.trim();

  const groups: Parameters<typeof connectorsForWallets>[0] = [];
  const dev = cfg.local ? Object.entries(cfg.dev_accounts ?? {}) : [];
  if (dev.length) {
    groups.push({ groupName: "Local development accounts", wallets: dev.map(([role, address]) => devWallet(role, address as Address)) });
  }
  // MetaMask, WalletConnect and Coinbase need a WalletConnect project id; without one only the browser's own wallet is offered.
  groups.push({
    groupName: "Wallets",
    wallets: projectId ? [injectedWallet, metaMaskWallet, coinbaseWallet, walletConnectWallet] : [injectedWallet],
  });
  const connectors = connectorsForWallets(groups, { appName: "BreachZero", projectId: projectId || "not-configured" });

  const config = createConfig({
    chains: [chain],
    connectors,
    transports: { [chain.id]: http(chain.rpcUrls.default.http[0]) },
    pollingInterval: cfg.local ? 1000 : 4000,
  });

  function account(): Address {
    const a = getAccount(config);
    if (a.status !== "connected" || !a.address) throw new Error("Connect a wallet first.");
    return a.address;
  }

  async function send(call: ContractCall): Promise<string> {
    const from = account();
    if (getAccount(config).chainId !== chain.id) await switchChain(config, { chainId: chain.id });
    const request = {
      address: call.address as Address,
      abi: call.abi,
      functionName: call.functionName,
      args: call.args ?? [],
      account: from,
      chainId: chain.id,
      ...(call.value !== undefined ? { value: call.value } : {}),
    };
    // A dry run first: a call that would revert fails here with the contract's own error, before the wallet is asked.
    await simulateContract(config, request);
    const hash = await writeContract(config, request);
    const receipt = await waitForTransactionReceipt(config, { hash, chainId: chain.id });
    if (receipt.status !== "success") throw new Error("The transaction was mined but reverted.");
    return hash;
  }

  async function read<T = unknown>(call: Omit<ContractCall, "value">): Promise<T> {
    const result = await readContract(config, {
      address: call.address as Address,
      abi: call.abi,
      functionName: call.functionName,
      args: call.args ?? [],
      chainId: chain.id,
    });
    return result as T;
  }

  async function balanceOf(tokenInfo: TokenInfo): Promise<bigint> {
    const owner = account();
    if (tokenInfo.native) return (await getBalance(config, { address: owner, chainId: chain.id })).value;
    return readContract(config, { address: tokenInfo.address as Address, abi: erc20Abi, functionName: "balanceOf", args: [owner], chainId: chain.id });
  }

  return {
    config,
    chain,
    queryClient: new QueryClient(),
    theme: appTheme(),
    bridge: {
      send,
      read,
      balanceOf,
      signMessage: (message: string) => signMessage(config, { account: account(), message }),
      signTypedData: (typed: TypedDataPayload) =>
        // The payload comes from the backend as plain JSON; viem checks it against its own `types` at run time.
        signTypedData(config, {
          account: account(),
          domain: typed.domain,
          types: typed.types,
          primaryType: typed.primaryType,
          message: typed.message,
        } as Parameters<typeof signTypedData>[1]),
    },
  };
}

// One runtime per chain identity: React may render twice, wagmi should be configured once.
const built = new Map<ChainConfig, Built>();

function runtimeFor(cfg: ChainConfig): Built {
  let b = built.get(cfg);
  if (!b) {
    b = build(cfg);
    built.set(cfg, b);
  }
  return b;
}

/* ------------------------------------------------------------------ components */
/**
 * Props must stay referentially stable: wagmi re-runs its reconnect on every render of
 * WagmiProvider, so everything that changes (session, account) is read below it.
 */
function WalletRuntime({ chain }: { chain: ChainConfig }) {
  const rt = useMemo(() => runtimeFor(chain), [chain]);
  return (
    <WagmiProvider config={rt.config}>
      <QueryClientProvider client={rt.queryClient}>
        <Session rt={rt} />
      </QueryClientProvider>
    </WagmiProvider>
  );
}

export default memo(WalletRuntime);

function Session({ rt }: { rt: Built }) {
  const auth = useAuth();
  const account = useAccount();
  const authRef = useRef(auth);
  authRef.current = auth;

  const adapter = useMemo(
    () =>
      createAuthenticationAdapter<string>({
        getNonce: async () => (await api.get<{ nonce: string }>("/api/auth/nonce")).nonce,
        // The backend rejects a message whose domain is not this page's host, so both come from `location`.
        createMessage: ({ nonce, address, chainId }) =>
          createSiweMessage({
            domain: window.location.host,
            address,
            statement: "Sign in to BreachZero. This does not send a transaction.",
            uri: window.location.origin,
            version: "1",
            chainId,
            nonce,
          }),
        verify: async ({ message, signature }) => {
          try {
            await api.post("/api/auth/verify", { message, signature });
            authRef.current.setError(null);
            await authRef.current.refresh();
            return true;
          } catch (e) {
            authRef.current.setError(errorText(e));
            return false;
          }
        },
        signOut: async () => {
          await authRef.current.signOut();
        },
      }),
    [],
  );

  // The session follows the wallet. `disconnected` here is settled: wagmi starts reconnecting
  // before this component first renders, so a wallet that is coming back reads `reconnecting`.
  const matches = account.status === "connected" && sameAddress(account.address, auth.address);
  const orphan = auth.signedIn && (account.status === "disconnected" || (account.status === "connected" && !matches));
  const ending = useRef(false);
  useEffect(() => {
    if (!orphan || ending.current) return;
    ending.current = true;
    authRef.current.signOut().finally(() => {
      ending.current = false;
    });
  }, [orphan]);

  const status: AuthenticationStatus = auth.loading ? "loading" : auth.signedIn && !orphan ? "authenticated" : "unauthenticated";

  return (
    <RainbowKitAuthenticationProvider adapter={adapter} status={status}>
      <RainbowKitProvider theme={rt.theme} initialChain={rt.chain} modalSize="compact" locale="en" appInfo={{ appName: "BreachZero" }}>
        <Bridge rt={rt} />
      </RainbowKitProvider>
    </RainbowKitAuthenticationProvider>
  );
}

function Bridge({ rt }: { rt: Built }) {
  const auth = useAuth();
  const link = useContext(RuntimeCtx);
  const account = useAccount();
  const { openConnectModal } = useConnectModal();
  const open = useRef(openConnectModal);
  open.current = openConnectModal;

  const connected = account.status === "connected";
  const address = connected ? (account.address ?? null) : null;
  const chainId = connected ? (account.chainId ?? null) : null;
  const connectorName = connected ? (account.connector?.name ?? null) : null;

  const bridge = useMemo<WalletBridge>(
    () => ({
      ...rt.bridge,
      address,
      chainId,
      wrongChain: !!address && chainId !== rt.chain.id,
      connectorName,
      openConnect: () => open.current?.(),
    }),
    [rt, address, chainId, connectorName],
  );

  const { publish, slot } = link;
  useEffect(() => {
    publish(bridge);
  }, [publish, bridge]);
  useEffect(() => () => publish(null), [publish]);

  if (!slot) return null;
  return createPortal(
    <ConnectButton.Custom>
      {({ account: acct, chain, authenticationStatus, mounted, openAccountModal, openChainModal, openConnectModal: openConnect }) => {
        const kind: WalletButtonKind =
          !mounted || authenticationStatus === "loading" ? "loading"
          : !acct || !chain ? "disconnected"
          : chain.unsupported ? "wrong-network"
          : authenticationStatus === "authenticated" ? "signed-in"
          : "sign-in";
        const onClick = kind === "wrong-network" ? openChainModal : kind === "signed-in" ? openAccountModal : openConnect;
        return <WalletButton kind={kind} address={acct?.address} roles={kind === "signed-in" ? auth.roles : []} connector={connectorName} error={auth.error} onClick={onClick} />;
      }}
    </ConnectButton.Custom>,
    slot,
  );
}
