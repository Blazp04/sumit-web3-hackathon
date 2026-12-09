import { Wallet } from "lucide-react";
import { cx } from "../components/ui";
import { shortAddr } from "../lib/format";

export type WalletButtonKind = "loading" | "disconnected" | "wrong-network" | "sign-in" | "signed-in";

const DOT: Record<WalletButtonKind, string> = {
  loading: "bg-side-muted",
  disconnected: "bg-side-muted",
  "wrong-network": "bg-bad",
  "sign-in": "bg-warn",
  "signed-in": "bg-ok",
};

/**
 * The wallet control in the navigation rail, drawn from RainbowKit's ConnectButton state.
 * On the narrow rail it is an icon with a status dot; from `lg` up it shows the account and its roles.
 */
export function WalletButton({ kind, address, roles, connector, error, onClick }: {
  kind: WalletButtonKind;
  address?: string;
  /** Roles as the server reported them for the signed-in address. */
  roles: string[];
  connector?: string | null;
  error?: string | null;
  onClick: () => void;
}) {
  if (kind === "loading") return <span className="skeleton block h-9 opacity-40" />;

  const line =
    kind === "disconnected" ? "Connect wallet"
    : kind === "wrong-network" ? "Wrong network"
    : shortAddr(address);
  const sub =
    kind === "wrong-network" ? "Switch to the app's chain"
    : kind === "sign-in" ? "Sign in to continue"
    : kind === "signed-in" ? (roles.length ? roles.join(", ") : "Signed in")
    : null;
  const title = [line, sub, connector, error].filter(Boolean).join(" · ");

  return (
    <div>
      <button
        type="button" onClick={onClick} aria-label={title} title={title}
        className={cx(
          "relative flex w-full items-center justify-center gap-2.5 rounded-[8px] border border-side-line text-left text-side-ink transition-colors hover:bg-side-active lg:justify-start lg:px-2.5",
          sub ? "h-9 lg:h-[46px]" : "h-9",
        )}
      >
        <span className="relative flex shrink-0">
          <Wallet size={16} strokeWidth={1.75} />
          <span className={cx("absolute -top-1 -right-1 size-[7px] rounded-full ring-2 ring-side", DOT[kind])} />
        </span>
        <span className="hidden min-w-0 flex-1 lg:block">
          <span className={cx("block truncate text-[12.5px] leading-tight font-semibold", kind !== "disconnected" && kind !== "wrong-network" && "font-mono font-medium")}>{line}</span>
          {sub && <span className={cx("block truncate text-[11.5px] leading-tight", kind === "signed-in" ? "text-side-muted" : kind === "wrong-network" ? "text-bad" : "text-warn")}>{sub}</span>}
        </span>
      </button>
      {error && kind !== "signed-in" && <p className="mt-1.5 hidden text-[11.5px] leading-snug text-bad lg:block">{error}</p>}
    </div>
  );
}
