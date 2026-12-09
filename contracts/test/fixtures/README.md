# Test fixtures

`groth16-proof.json` (not committed by default) is a real SP1 Groth16 proof artifact produced by
`scripts/local/groth16-fixture.sh` on hardware that can prove. When it is present,
`test/Groth16Fixture.t.sol` verifies it on the vendored `SP1VerifierGroth16` and runs the full
`submitFinding` flow against it. When it is absent that test is skipped, and says so.

The mock-proof fixtures shared with the Rust tests live in `zk/fixtures/`.
