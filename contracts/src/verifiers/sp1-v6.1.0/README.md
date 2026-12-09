# SP1 Groth16 verifier, circuit version v6.1.0 (vendored)

Unmodified copies of the official Succinct verifier contracts, taken from
`succinctlabs/sp1-contracts` (`contracts/src/v6.1.0/`, branch `main`, fetched 2026-11-28, MIT):

- `Groth16Verifier.sol`: verbatim.
- `SP1VerifierGroth16.sol`: verbatim except for the import path of `ISP1Verifier.sol`.
- `../../interfaces/ISP1Verifier.sol`: verbatim.

Compatibility with the prover used in `zk/` (SP1 SDK 6.10.0) was checked two ways:

- `sp1-prover 6.10.0` ships `SP1_CIRCUIT_VERSION = v6.1.0`.
- `sha256(sp1-verifier-6.10.0/vk-artifacts/groth16_vk.bin)` equals `VERIFIER_HASH()`
  (`0x4388a21c…e696`), and the crate's `VK_ROOT_BYTES` equals `VK_ROOT()` (`0x002f850e…5352`).

Do not edit these files. A new SP1 circuit version needs a new directory and a new escrow.
