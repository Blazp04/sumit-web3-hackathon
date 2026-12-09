/** Opening a saved draft on the escrow: the wallet transaction, then the backend's confirmation. */
import { api } from "../lib/api";
import { termsArg, type ChainConfig, type RequestDetail, type Terms } from "../lib/market";
import type { WalletApi } from "../lib/wallet";
import type { StepDef } from "./steps";

export const OPEN_STEPS = [
  { id: "open", label: "Open the request on-chain (wallet transaction)" },
  { id: "confirm", label: "Confirm it with the backend" },
];

/**
 * `createRequest(terms, metadataURI)` on the escrow, then `POST /requests/{id}/confirm` with the
 * transaction. The ABI is the escrow's own, from the marketplace configuration.
 */
export function openOnChain(args: {
  wallet: WalletApi;
  chain: ChainConfig;
  id: string;
  escrow: string;
  terms: Terms;
  metadataUri: string;
  onDone?: (detail: RequestDetail) => void;
}): StepDef[] {
  let tx = "";
  return [
    {
      id: "open",
      label: OPEN_STEPS[0].label,
      run: async () => {
        tx = await args.wallet.send({ address: args.escrow, abi: args.chain.abi, functionName: "createRequest", args: [termsArg(args.terms), args.metadataUri] });
        return tx;
      },
    },
    {
      id: "confirm",
      label: OPEN_STEPS[1].label,
      run: async () => {
        const detail = await api.post<RequestDetail>(`/api/market/requests/${args.id}/confirm`, { tx });
        args.onDone?.(detail);
      },
    },
  ];
}
