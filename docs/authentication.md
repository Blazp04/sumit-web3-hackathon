# Authentication and roles

This document covers how a user is identified and what they are allowed to do: the Sign-In with
Ethereum (EIP-4361) flow with request and response examples, nonces, the session cookie, the
domain and origin checks, where contract wallets (EIP-1271) are supported, the six roles and how
each is derived on the server, and the `BREACHZERO_REQUIRE_AUTH` switch for the operator console.
The code is `src/breachzero/marketplace/auth.py` and `permissions.py`; the routes are in
`marketplace/api.py`.

There are no passwords and no accounts to create. The wallet address is the identity. The session
only says *who* is calling; what that address may do is worked out on every request from the
escrow and from verification records.

## The sign-in flow

```
browser                                 backend
  │  GET  /api/auth/nonce                  │   stores the nonce (10 minutes, single use)
  │◀──────── {"nonce": "..."} ─────────────│
  │  wallet signs the EIP-4361 message     │
  │  POST /api/auth/verify {message, signature}
  │                                        │   checks origin, domain, URI, chain, age, nonce, signature
  │◀─ Set-Cookie: bz_session=...  ─────────│   stores sha256(token), not the token
  │  GET  /api/auth/me   (cookie)          │
  │◀──────── address and roles ────────────│
```

**1. Nonce.**

```bash
curl -s http://127.0.0.1:8787/api/auth/nonce
```

```json
{ "nonce": "lEWe3yz6M8g" }
```

**2. Message.** The client builds the standard EIP-4361 text and has the wallet sign it
(`personal_sign`). The domain and the URI must be the site the request is sent to:

```
127.0.0.1:8787 wants you to sign in with your Ethereum account:
0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65

Sign in to BreachZero.

URI: http://127.0.0.1:8787
Version: 1
Chain ID: 31337
Nonce: lEWe3yz6M8g
Issued At: 2026-11-28T15:41:57Z
```

**3. Verify.**

```bash
curl -s -c cookies.txt -H 'content-type: application/json' \
  -d '{"message": "127.0.0.1:8787 wants you to sign in ...", "signature": "0x..."}' \
  http://127.0.0.1:8787/api/auth/verify
```

```json
{ "authenticated": true, "address": "0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65",
  "chain_id": 31337, "roles": [] }
```

with the response header

```
set-cookie: bz_session=<token>; HttpOnly; Max-Age=604800; Path=/; SameSite=lax
```

**4. Who am I.**

```bash
curl -s -b cookies.txt http://127.0.0.1:8787/api/auth/me
```

```json
{ "authenticated": true, "address": "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
  "chain_id": 31337, "roles": ["operator"] }
```

Without a valid session the same route answers `200` with
`{"authenticated": false, "address": null, "roles": []}`.

**5. Sign out.** `POST /api/auth/logout` revokes the session on the server, deletes the cookie
and returns `{"authenticated": false}`. A copy of the old token no longer works.

### Signing in from a shell

On the local development chain the accounts come from Anvil's public mnemonic
([local-blockchain.md](local-blockchain.md#accounts)), so the whole flow can be scripted. This
signs in as account 4, the requester:

```bash
API=http://127.0.0.1:8787
ADDR=0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65
NONCE=$(curl -s $API/api/auth/nonce | jq -r .nonce)
MSG=$(printf '127.0.0.1:8787 wants you to sign in with your Ethereum account:\n%s\n\nSign in to BreachZero.\n\nURI: http://127.0.0.1:8787\nVersion: 1\nChain ID: 31337\nNonce: %s\nIssued At: %s' \
      "$ADDR" "$NONCE" "$(date -u +%Y-%m-%dT%H:%M:%SZ)")
SIG=$(cast wallet sign --mnemonic "test test test test test test test test test test test junk" \
      --mnemonic-index 4 "$MSG")
jq -n --arg m "$MSG" --arg s "$SIG" '{message: $m, signature: $s}' \
  | curl -s -c cookies.txt -H 'content-type: application/json' -d @- $API/api/auth/verify
```

Later calls pass `-b cookies.txt`. The domain in the message is the `Host` the request is sent
to, port included; through the Vite dev server it would be `127.0.0.1:5174`. This works without
configuration because the host is a loopback address.

## What `verify` checks

In this order. The first failure ends the attempt.

| # | Check | Failure |
|---|---|---|
| 1 | The request is same-origin (see [origin check](#origin-check)) | `403` cross-site request refused |
| 2 | The text parses as an EIP-4361 message | `400` |
| 3 | The site has a list of accepted domains, and the message's domain is on it ([domain check](#domain-and-origin-checks)) | `503` "sign-in is not configured for this address: set BREACHZERO_SIWE_DOMAINS ..." when the list is empty; `401` "this message was issued for X, not for this site" otherwise |
| 4 | The message's URI belongs to that domain | `401` |
| 5 | The chain id is in `BREACHZERO_CHAINS` | `401` "chain N is not served by this backend" |
| 6 | Issued at most 15 minutes ago, and not more than 5 minutes in the future | `401` "the message is too old; sign in again" |
| 7 | The nonce was issued by this server, has not expired and has not been used | `401` "the nonce is unknown, expired or already used" |
| 8 | The signature is the address's: recovered for an externally owned account, EIP-1271 for a contract wallet | `401` |

Errors are returned as `{"detail": "..."}`. The message's statement text is not checked.

## Nonces

A nonce is random, stored in `market_nonces`, valid for 10 minutes and good for one attempt. It
is burned in step 7, before the signature is looked at, with one atomic update. A signed message
therefore cannot be replayed, a nonce the server never issued is refused, and a failed attempt
cannot be retried with another signature on the same nonce.

## Session and cookie

| Property | Value |
|---|---|
| Token | 32 random bytes, URL-safe encoded; opaque |
| Stored server-side | only its SHA-256, in `market_sessions`, so a database leak does not yield usable sessions |
| Lifetime | `BREACHZERO_SESSION_TTL` seconds, default `604800` (7 days) |
| Cookie | `bz_session`; `HttpOnly`; `SameSite=Lax`; `Path=/`; `Max-Age` equal to the lifetime |
| `Secure` | set when `BREACHZERO_ENV` is `production`, or `BREACHZERO_COOKIE_SECURE=true`; off for plain-http development |
| Revocation | logout marks the session revoked; expired sessions are deleted when a new one is created |

`HttpOnly` keeps the token away from page scripts. `SameSite=Lax` keeps the cookie off
cross-site POSTs.

## Domain and origin checks

**Domain.** A SIWE message names the site it was signed for, and that name is what the user's
wallet showed them. The backend accepts a message only for its own site, so a signature phished
on another site is useless here.

What "its own site" is must not come from the request. A `Host` header is chosen by whoever
sends the request: a phishing page could have a visitor sign a message that truthfully names the
phishing domain and then replay it here with a matching `Host`. So the list of accepted domains
is configuration.

| Variable | Default | Meaning |
|---|---|---|
| `BREACHZERO_SIWE_DOMAINS` | unset | comma-separated domains (with port, if any) a message may be issued for. Unset, only a loopback host is accepted (`127.0.0.1:8787`, `localhost:5174`), taken from the request's `Host`; with `BREACHZERO_ENV=production` nothing is accepted until the variable is set |

A deployment under a public name therefore has to set `BREACHZERO_SIWE_DOMAINS`; until it does,
sign-in answers `503` and says so. A developer's machine needs nothing.

### Origin check

`/api/auth/verify` and every signed-in route that changes state compare the `Origin` header with
`Host`. A browser sends `Origin` on cross-site POSTs, so a page on another site cannot use a
visitor's session. A request without `Origin` is allowed: it comes from a non-browser client,
which cannot carry someone else's cookie.

| Variable | Default | Meaning |
|---|---|---|
| `BREACHZERO_ALLOWED_ORIGINS` | empty | comma-separated extra origins (`https://app.example.org`) or hosts accepted besides the request's own `Host` |

In development the Vite server proxies `/api` without changing `Host`, so origin and host agree
and the host is a loopback one: neither variable is needed. Behind a reverse proxy that rewrites
`Host` or drops its port, set `BREACHZERO_ALLOWED_ORIGINS` to the site's public origin as well.

## Contract wallets (EIP-1271)

| Where | Support |
|---|---|
| Sign-in | when the message's chain is the deployment's chain, the verification library is given that chain's RPC and checks a contract wallet's signature with `isValidSignature` |
| Controller verification | method `eip1271`: the wallet at the controller address must accept the challenge signature ([marketplace.md](marketplace.md#controller-verification)) |
| Pact approval | if the EIP-712 signature does not recover to the session's address, the backend asks the wallet at that address through `isValidSignature` before refusing |

A contract wallet on a chain the backend has no RPC for cannot sign in.

## Roles

A role is a fact about an address, established on the server. Nothing reads a role from a
request body, a header or a cookie.

| Role | The address is | Source |
|---|---|---|
| `operator` | the `OPERATOR` of an escrow in the manifest, or listed in `BREACHZERO_OPERATORS` | escrow immutable, environment |
| `arbiter` | the `ARBITER` of an escrow, or listed in `BREACHZERO_ARBITERS` | escrow immutable, environment |
| `requester` | the account that created the request | the escrow's `requester` (the session address while the request is still a draft) |
| `controller` | the request's verified project controller | the escrow's `controller`, which the operator sets only after verification passed |
| `donor` | the sender of a donation to the request | `Donated` events in the index |
| `sponsor` | a sponsor of the request or the opener of its matching pool | `Sponsored`, `MatchingOpened` events |

`operator` and `arbiter` are global; the other four are per request. An address can hold several.
`BREACHZERO_OPERATORS` and `BREACHZERO_ARBITERS` are comma-separated address lists, empty by
default; they add to the escrow's own values.

`/api/auth/me` lists every role the address holds anywhere, for the account menu. A request's
page carries the caller's roles on that request, with what they contributed according to the
escrow:

```json
"viewer": { "address": "0x976EA74026E726554dB657fA54763abd0C3a0aa9", "roles": ["donor"],
            "contribution": { "contributed": "600000000", "matched": "0", "refund": "0",
                              "refund_claimed": false },
            "is_draft_owner": false }
```

### What each role may do

Every service method re-checks the role when the action is attempted. The `actions` list on a
request page is advisory.

| Action | Allowed for |
|---|---|
| Read public pages, verify a published finding or artifact | anyone, signed in or not |
| Create a request draft; request a controller challenge and submit own evidence; trigger `finalize` and `withdraw-rewards` | any signed-in address |
| Confirm the on-chain creation of a draft | its requester |
| Attest a controller (`operator_attested`); start an audit; add a finding; run the agent; attest a finding; settle; move the local clock | operator |
| Prepare and confirm the pact; verify deployments; publish (`disclose`); read private findings, reports and job streams | controller of that request, or operator |
| Sign the pact; set model consent; review a fix; report a deployment; approve disclosure of a finding | controller of that request only |

Donors, sponsors and arbiters get no additional API rights: they act on the escrow with their own
wallets. A missing session is `401` ("sign in with your wallet first"), a missing role `403`.
Private views answer `403` with "the private report is available to the verified project
controller only" to everyone else, donors and the requester included.

## The operator console: `BREACHZERO_REQUIRE_AUTH`

The pre-existing console (audit runs, monitoring, system status) was built for loopback use and
has no access control of its own; `breachzero serve` binds `127.0.0.1` by default. On a
deployment that also serves the public marketplace, set:

```bash
BREACHZERO_REQUIRE_AUTH=true      # default: off
```

A middleware then requires an operator's wallet session for every `/api/` path except
`/api/health`, `/api/auth/`, `/api/market/`, `/api/docs` and `/api/openapi.json`. The marketplace
routes stay outside it because they authorize every call themselves.

| Caller | `/api/runs`, `/api/monitor/*`, `/api/system`, run streams |
|---|---|
| No session | `401` `{"detail": "sign in with an operator wallet"}` |
| Signed in, not an operator | `403` `{"detail": "this area is for BreachZero operators"}` |
| Operator | served |

## Limitations

- A session is bound to its cookie only: there is no device or address binding beyond it, no
  refresh, and no list of active sessions for a user to revoke.
- Nonce issuance and sign-in attempts are not rate limited.
- The same-origin check trusts the absence of an `Origin` header. It protects browser users; it
  is not an API key scheme for scripts.
- Contract wallets can sign in only on the chain the backend has an RPC for.
- Behaviour here is covered by `tests/test_auth.py` (no chain) and the sign-in steps of
  `tests/test_market_e2e.py`; EIP-1271 paths are not exercised by a test.
