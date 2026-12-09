/**
 * Donating to a request (or sponsoring it): the amount, its checks against the minimum and the
 * wallet balance, and the transactions (approve the token, then donate). The request page draws
 * the form; this keeps the logic.
 */
import { Check, Circle, Loader2, X } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { erc20Abi } from "viem";
import { cx } from "../components/ui";
import { fmtToken, parseAmount, toBig, type ChainConfig, type RequestDetail } from "../lib/market";
import { useAuth, useWallet } from "../lib/wallet";
import { useSteps, type StepDef, type StepStatus } from "./steps";

export function useDonate(d: RequestDetail, chain: ChainConfig, reload: () => void) {
  const wallet = useWallet();
  const auth = useAuth();
  const steps = useSteps();
  const kinds = (["donate", "sponsor"] as const).filter((k) => (d.actions ?? []).some((a) => a.id === k));
  const [kind, setKind] = useState<"donate" | "sponsor">(kinds[0] ?? "donate");
  const [text, setText] = useState("");
  const [balance, setBalance] = useState<bigint | null>(null);
  const token = d.token;
  const oid = d.onchain_id;
  const active = kinds.includes(kind) ? kind : kinds[0];

  // The wallet's balance, re-read when the account changes and after a contribution lands.
  const { status, address, balanceOf } = wallet;
  useEffect(() => {
    let live = true;
    if (status !== "ready" || !address || !token) {
      setBalance(null);
      return;
    }
    balanceOf(token).then((b) => live && setBalance(b)).catch(() => live && setBalance(null));
    return () => {
      live = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [status, address, token?.address, d.funding.collected]);

  const value = token ? parseAmount(text, token.decimals) : null;
  const min = toBig(d.terms?.minDonation);
  const problem =
    !text.trim() ? null
    : value == null ? "Enter a positive amount."
    : value < min ? `The minimum is ${fmtToken(min, token)}.`
    : balance != null && value > balance ? `This wallet holds ${fmtToken(balance, token)}.`
    : null;

  const views = useMemo(
    () => [
      ...(token && !token.native ? [{ id: "approve", label: `Allow the escrow to take the ${token.symbol}` }] : []),
      { id: "send", label: active === "donate" ? "Send the donation" : "Send the sponsor contribution" },
    ],
    [token, active],
  );

  async function submit() {
    if (!token || value == null || oid == null || !address) return;
    const list: StepDef[] = [];
    if (!token.native) {
      list.push({
        id: "approve",
        label: views[0].label,
        run: async () => {
          const allowance = await wallet.read<bigint>({ address: token.address, abi: erc20Abi, functionName: "allowance", args: [address, d.escrow] });
          if (allowance >= value) return "already allowed";
          return wallet.send({ address: token.address, abi: erc20Abi, functionName: "approve", args: [d.escrow, value] });
        },
      });
    }
    list.push({
      id: "send",
      label: views[views.length - 1].label,
      run: () => wallet.send({ address: d.escrow, abi: chain.abi, functionName: active, args: [BigInt(oid), value], ...(token.native ? { value } : {}) }),
    });
    if (await steps.run(list)) {
      setText("");
      reload();
    }
  }

  return {
    /** The server lists donate or sponsor for this viewer and the request is on-chain. */
    available: kinds.length > 0 && oid != null,
    kinds,
    kind: active,
    setKind: (k: "donate" | "sponsor") => {
      if (steps.busy) return;
      setKind(k);
      steps.reset();
    },
    text,
    setText: (v: string) => {
      setText(v);
      if (!steps.busy) steps.reset();
    },
    min,
    balance,
    problem,
    busy: steps.busy,
    error: steps.error,
    states: steps.states,
    views,
    showSteps: steps.busy || Object.keys(steps.states).length > 0,
    signedIn: auth.signedIn,
    signInError: auth.error,
    walletReady: wallet.status === "ready",
    walletReason: wallet.status === "unavailable" ? (wallet.reason ?? "No wallet is available.") : null,
    hasAddress: !!wallet.address,
    connect: wallet.openConnect,
    canSubmit: !steps.busy && value != null && !problem && wallet.status === "ready" && !!address,
    submit,
    buttonLabel: steps.busy ? "Waiting for the wallet" : active === "sponsor" ? "Sponsor" : "Donate",
  };
}

export type Donate = ReturnType<typeof useDonate>;

/** The transactions of a donation, ticked off as they land. */
export function DonateSteps({ f, className }: { f: Donate; className?: string }) {
  if (!f.showSteps) return null;
  return (
    <ol className={cx("space-y-1.5", className)}>
      {f.views.map((s) => {
        const st: StepStatus = f.states[s.id]?.status ?? "pending";
        return (
          <li key={s.id} className="flex items-center gap-2.5 text-[12.5px]">
            <span
              className={cx(
                "flex size-[18px] shrink-0 items-center justify-center rounded-full",
                st === "done" && "bg-ink text-on-ink",
                st === "failed" && "bg-bad text-on-status",
                st === "pending" && "text-faint",
              )}
            >
              {st === "done" ? <Check size={11} strokeWidth={3} /> : st === "failed" ? <X size={11} strokeWidth={3} /> : st === "running" ? <Loader2 size={15} className="animate-spin" /> : <Circle size={13} />}
            </span>
            <span className={cx(st === "pending" && "text-muted", st === "running" && "font-semibold")}>{s.label}</span>
          </li>
        );
      })}
    </ol>
  );
}
