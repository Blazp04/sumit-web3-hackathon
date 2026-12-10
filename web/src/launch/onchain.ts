/**
 * The request flow (/launch, /c/:id) on the marketplace escrow, when a chain is configured.
 *
 *   openCampaign       a community campaign becomes a real escrow request: the draft on the
 *                      backend, `createRequest` from the wallet, then the backend's confirmation
 *   useRequest         a request as the campaign page shows it, re-read every few seconds so
 *                      other people's donations come in
 *   requestToCampaign  the request in the shape the campaign page draws (amounts in token units)
 *   donateOnchain      approve the token if needed, then `donate` on the escrow
 *
 * Without a chain, the pages keep their local demo (lib/campaigns).
 */
import { erc20Abi } from "viem";
import { useCallback, useEffect, useState } from "react";
import { api } from "../lib/api";
import type { Campaign, Source } from "../lib/campaigns";
import { parseAmount, toBig, type ChainConfig, type CreateRequestResponse, type RequestDetail } from "../lib/market";
import { useAuth, useMarket, useWallet as useChainWallet, type WalletApi } from "../lib/wallet";
import { connect as connectLocal, disconnect as disconnectLocal, useWallet as useLocalWallet } from "../lib/publicWallet";
import { openOnChain } from "../market/open";

/** A token amount in whole units, for display (6-decimal stablecoins fit a double exactly enough). */
export function units(x: string | bigint | number | null | undefined, decimals: number): number {
  if (x == null) return 0;
  return Number(toBig(x as string)) / 10 ** decimals;
}

export type CampaignInput = {
  title: string;
  description: string;
  repo: string;
  commit: string;
  target: string;
  goal: number;
  minDonation: number;
  fundingDays: number;
};

/** Open a community campaign on the escrow. Returns the confirmed request. */
export async function openCampaign(wallet: WalletApi, chain: ChainConfig, input: CampaignInput, onStep?: (label: string) => void): Promise<RequestDetail> {
  onStep?.("Saving the request");
  const draft = await api.post<CreateRequestResponse>("/api/market/requests", {
    title: input.title,
    description: input.description,
    repo: input.repo,
    commit: input.commit,
    target: input.target,
    token: "usdc",
    goal: String(input.goal),
    min_donation: String(input.minDonation),
    funding_days: input.fundingDays,
  });
  let detail: RequestDetail | null = null;
  const steps = openOnChain({
    wallet, chain, id: draft.id, escrow: draft.escrow, terms: draft.terms, metadataUri: draft.metadata_uri,
    onDone: (d) => { detail = d; },
  });
  for (const s of steps) {
    onStep?.(s.id === "open" ? "Confirm the transaction in your wallet" : "Confirming on the chain");
    await s.run();
  }
  return detail ?? (await api.get<RequestDetail>(`/api/market/requests/${draft.id}`));
}

/** A request, kept fresh. `missing` when the backend does not know the id (a local campaign, or a typo). */
export function useRequest(id: string | undefined, enabled: boolean) {
  const [detail, setDetail] = useState<RequestDetail | null>(null);
  const [missing, setMissing] = useState(false);
  const [loading, setLoading] = useState(enabled);

  const reload = useCallback(async () => {
    if (!id || !enabled) return;
    try {
      setDetail(await api.get<RequestDetail>(`/api/market/requests/${id}`));
      setMissing(false);
    } catch {
      setMissing(true);
    } finally {
      setLoading(false);
    }
  }, [id, enabled]);

  useEffect(() => {
    if (!enabled) return;
    reload();
    const t = setInterval(reload, 5000);
    return () => clearInterval(t);
  }, [reload, enabled]);

  return { detail, missing, loading, reload };
}

export function requestToCampaign(d: RequestDetail): Campaign {
  const dec = d.token?.decimals ?? 6;
  const isUrl = /^https?:\/\//.test(d.repo);
  const target = d.target && !/^0x0{40}$/i.test(d.target) ? d.target : null;
  const source: Source = isUrl || !target
    ? { kind: "github", repo: d.repo, branch: /^[0-9a-f]{40}$/i.test(d.commit ?? "") ? d.commit!.slice(0, 7) : (d.commit ?? "") }
    : { kind: "address", chain: `chain ${d.target_chain_id ?? d.chain_id}`, address: target };
  return {
    id: d.id,
    createdAt: Date.parse(d.created_at ?? "") || Date.now(),
    owner: d.requester ?? "0x0000000000000000000000000000000000000000",
    projectName: d.title,
    source,
    brief: d.description,
    focus: [],
    funding: "community",
    contact: "",
    goalUsd: units(d.funding.goal, dec),
    endsAt: d.terms?.fundingDeadline ? Number(d.terms.fundingDeadline) * 1000 : null,
    donations: d.donations.map((x) => ({ from: x.from, amountUsd: units(x.amount, dec), at: x.at * 1000, tx: x.tx })),
  };
}

/** Donate `amount` (whole token units) to a request. Resolves with the donation's transaction hash. */
export async function donateOnchain(wallet: WalletApi, chain: ChainConfig, d: RequestDetail, amount: number): Promise<string> {
  const token = d.token;
  if (!token || d.onchain_id == null) throw new Error("This request is not open on the chain yet.");
  if (!wallet.address) throw new Error("Connect a wallet first.");
  const value = parseAmount(String(amount), token.decimals);
  if (value == null) throw new Error("Enter a positive amount.");
  const min = toBig(d.terms?.minDonation);
  if (value < min) throw new Error(`The minimum donation is ${units(min, token.decimals)} ${token.symbol}.`);
  if (!token.native) {
    const allowance = await wallet.read<bigint>({ address: token.address, abi: erc20Abi, functionName: "allowance", args: [wallet.address, d.escrow] });
    if (allowance < value) await wallet.send({ address: token.address, abi: erc20Abi, functionName: "approve", args: [d.escrow, value] });
  }
  return wallet.send({ address: d.escrow, abi: chain.abi, functionName: "donate", args: [BigInt(d.onchain_id), value], ...(token.native ? { value } : {}) });
}

/* ------------------------------------------------------------------ one wallet for both pages */

export type FlowWallet = {
  /** True when the pages work against the escrow: a chain is configured and the wallet runtime is up. */
  onchain: boolean;
  address: string | null;
  kind: "chain" | "injected" | "demo" | null;
  connecting: boolean;
  error: string | null;
  /** On the chain, opening a request needs a signed-in session for this address. */
  signedIn: boolean;
  /** Opens the wallet dialog (on the chain: RainbowKit, which also asks for the sign-in). */
  connect: (kind?: "injected" | "demo") => void;
  /** Null on the chain: the wallet is managed from its own dialog. */
  disconnect: (() => void) | null;
  chain: ChainConfig | null;
  api: WalletApi;
};

export function useFlowWallet(): FlowWallet {
  const market = useMarket();
  const auth = useAuth();
  const chainWallet = useChainWallet();
  const local = useLocalWallet();
  const onchain = !!market.chain && chainWallet.status !== "unavailable";
  if (onchain) {
    const address = chainWallet.address;
    return {
      onchain, address, kind: address ? "chain" : null,
      connecting: chainWallet.status === "loading",
      error: auth.error,
      signedIn: !!address && auth.signedIn && auth.address?.toLowerCase() === address.toLowerCase(),
      connect: () => chainWallet.openConnect(),
      disconnect: null,
      chain: market.chain, api: chainWallet,
    };
  }
  return {
    onchain, address: local.address, kind: local.kind, connecting: local.connecting, error: local.error,
    signedIn: !!local.address,
    connect: (k = "injected") => { connectLocal(k); },
    disconnect: disconnectLocal,
    chain: null, api: chainWallet,
  };
}
