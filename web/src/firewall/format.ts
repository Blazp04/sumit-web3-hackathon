/** How the firewall's numbers are written out: ETH from wei, spans of chain time, error names. */
import type { DecodedError } from "./types";

const WEI = 10n ** 18n;

/** A wei string as a BigInt; anything unreadable counts as zero. */
export function wei(v: string | number | bigint | null | undefined): bigint {
  if (typeof v === "bigint") return v;
  try {
    return BigInt(v ?? 0);
  } catch {
    return 0n;
  }
}

const grouped = (n: bigint) => n.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ",");

/**
 * Wei as ETH: `220`, `0.995`, `48.8729`. Rounded half up to `decimals` places with integer
 * arithmetic, so 18-digit amounts never pass through a float.
 */
export function ethNumber(v: string | number | bigint | null | undefined, decimals = 4): string {
  const n = wei(v);
  const neg = n < 0n;
  const abs = neg ? -n : n;
  const unit = 10n ** BigInt(18 - decimals);
  const rounded = (abs + unit / 2n) / unit;
  if (rounded === 0n) return abs === 0n ? "0" : `${neg ? "−" : ""}<${(1 / 10 ** decimals).toFixed(decimals)}`;
  const scale = 10n ** BigInt(decimals);
  const frac = (rounded % scale).toString().padStart(decimals, "0").replace(/0+$/, "");
  return `${neg ? "−" : ""}${grouped(rounded / scale)}${frac ? `.${frac}` : ""}`;
}

export const eth = (v: string | number | bigint | null | undefined, decimals = 4) => `${ethNumber(v, decimals)} ETH`;

/** A signed change: `+1.1 ETH`, `−220 ETH`, `0 ETH`. */
export function ethDelta(v: string | bigint): string {
  const n = wei(v);
  return `${n > 0n ? "+" : ""}${eth(n)}`;
}

/** The exact amount for a tooltip: every digit, no rounding. */
export function ethExact(v: string | number | bigint | null | undefined): string {
  const n = wei(v);
  const abs = n < 0n ? -n : n;
  const frac = (abs % WEI).toString().padStart(18, "0").replace(/0+$/, "");
  return `${n < 0n ? "-" : ""}${abs / WEI}${frac ? `.${frac}` : ""} ETH (${n} wei)`;
}

/** Share of a cap in use, 0 to 1, for a meter. Number is fine here: it is a ratio, not an amount. */
export function share(used: string, cap: string): number {
  const c = wei(cap);
  if (c <= 0n) return 0;
  const basisPoints = (wei(used) * 10_000n) / c;
  return Math.max(0, Math.min(1, Number(basisPoints) / 10_000));
}

/** A length of time in words a reader can say: `45 s`, `15 min`, `1 h`, `6 h`, `1 h 30 min`. */
export function span(seconds: number): string {
  const s = Math.max(0, Math.round(seconds));
  if (s < 90) return `${s} s`;
  const m = Math.round(s / 60);
  if (m < 60) return `${m} min`;
  const h = Math.floor(m / 60);
  if (h < 48) return m % 60 ? `${h} h ${m % 60} min` : `${h} h`;
  return `${Math.round(h / 24)} d`;
}

export const gas = (n: number | null | undefined) => (n == null ? "–" : n.toLocaleString("en-US"));

/** Basis points as a percentage: 2000 is `20%`. */
export const bps = (n: number) => `${n / 100}%`;

/**
 * The name to put in front of an audience. An invariant violation carries the invariant that
 * broke, which is the part worth reading: `InvariantViolated: solvency`.
 */
export function errorTitle(e: DecodedError | null | undefined, fallback?: string | null): string {
  if (!e) return fallback ?? "an unnamed error";
  if (e.name === "InvariantViolated" && typeof e.args?.id === "string") return `${e.name}: ${e.args.id}`;
  return e.name;
}

/** The same for an error that arrives as text, such as `InvariantViolated(id=solvency)`. */
export function errorTitleFromText(text: string | null | undefined, name?: string | null): string {
  const t = text ?? name ?? "";
  const invariant = /^InvariantViolated\(id=([^)]+)\)/.exec(t);
  if (invariant) return `InvariantViolated: ${invariant[1]}`;
  return name ?? t.replace(/\(.*$/, "");
}

export function argText(v: unknown): string {
  if (v === null || v === undefined) return "";
  return typeof v === "object" ? JSON.stringify(v) : String(v);
}

/** A reason code as words: `privileged_untrusted_caller` reads `privileged untrusted caller`. */
export const codeText = (code: string) => code.replace(/_/g, " ");
