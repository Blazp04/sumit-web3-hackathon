/** A small round avatar coloured from a wallet address. */
import { addressHue } from "../lib/publicWallet";

export function AddressDot({ address, size = 18 }: { address: string; size?: number }) {
  const h = addressHue(address);
  return (
    <span
      className="inline-block shrink-0 rounded-full"
      style={{ width: size, height: size, background: `conic-gradient(from ${h}deg, hsl(${h} 85% 60%), hsl(${(h + 120) % 360} 80% 45%), hsl(${(h + 240) % 360} 85% 60%), hsl(${h} 85% 60%))` }}
    />
  );
}
