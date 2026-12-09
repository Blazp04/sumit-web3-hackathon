"""The BreachZero contract firewall.

Five layers, ordered from least to most dependent on BreachZero being online:

1. `spec`, `instrument`, `generate`: the audit turns into a guard spec (function classes,
   thresholds, invariants) and replays the audit's exploits against the guarded contract.
2. `contracts/src/firewall/BreachZeroGuard.sol`: checks the protected contract runs on itself in the
   same transaction. Nothing in this package is needed for them to work.
3. `screener`: simulates a call on a fork and signs an attestation for calls at or above a value
   threshold and for privileged functions.
4. `verdicts`: watches holds the contract opened and approves or cancels them in a later
   transaction. If it never answers, anyone can finalize the hold after its delay.
5. `guardian`: turns monitor alerts into a bounded, rate-limited pause of one scope.

Everything here is subtractive: these services can block or delay a call. None of them can move
funds, and the contract enforces that, not this code.
"""
