"""EIP-3668 (CCIP Read) for attestations: the gateway a lookup contract points at, and a client.

`AttestationLookup.lookup(guard, account, data, value)` always reverts with `OffchainLookup`. A
wallet library that implements EIP-3668 takes the URLs from that error, asks one of them for the
answer and hands it to the contract's callback, which checks it and returns calldata that is ready
to send to the guard. So a front end needs one `eth_call` and no BreachZero SDK. This module is
the off-chain half of that:

- `CcipGateway` answers a CCIP Read request. The request's `data` is an ABI-encoded call of
  `attest(chainId, guard, account, data, value)`; the gateway puts exactly that question to the
  screener (or to a quorum coordinator: anything with the screener's `screen`) and returns
  `{"data": abi.encode(attestation, signatures)}`. It adds no decision of its own and holds no
  key, so it shares the screener's rate limits and its decision log.
- `add_routes` mounts it on a FastAPI app as the two forms the EIP defines: GET with `{sender}`
  and `{data}` in the path, POST with both in a JSON body.
- `resolve` is a client that does the three steps by hand, as the EIP's "client lookup protocol"
  lists them. `resolve_with_web3` lets web3.py's own EIP-3668 code do them.

Errors, as the EIP wants them: a 4xx status ends the lookup for the client, a 5xx sends it to the
next URL, and a JSON error body carries `message`. So a malformed request is 400, a request from
a lookup contract this gateway does not serve is 404, a declined call is 403 (asking another
gateway about the same call is pointless), a rate limit is 429, and a gateway that cannot decide
right now (screener switched off, no simulation, too few nodes) is 503.

What the `sender` of a request is, and is not. It is the lookup contract that raised the error.
It is not the user and it authorizes nothing: the attestation names the account, the guard and the
exact calldata, and the guard checks all of it again. The optional sender list only keeps the
gateway from serving lookup contracts nobody configured.

A call that reaches the guard through another contract. The guard sees that contract as the
account, so that is the `account` to ask for, with the call data the contract really sends. The
demo router appends the user's address to its vault call so that one user's attestation does not
serve another (`DemoRouter.withdrawCallData(user, amount)`): an attestation over the bare
`withdraw(amount)` matches no call the router makes. The lookup's callback is of no use there
(it returns `attestedCall`, which is for an account that calls the guard itself); the gateway's
answer is: it decodes to the attestation and the signatures the router stages
(`DemoRouter.withdrawAttested`).

web3.py and a gateway on this machine. web3.py (7.x, checked on 7.16.0) follows `OffchainLookup`
on every `eth_call` by default (`provider.global_ccip_read_enabled`). It skips `http://` URLs
unless `provider.ccip_read_allow_http` is set, and it refuses, with no switch, any URL whose host
resolves to a loopback or private address. A development gateway is exactly that, so against one
web3's client fails with `MultipleFailedRequests` as installed. `resolve_with_web3(...,
loopback=True)` therefore replaces that one host check for the duration of the call, only on the
local sandbox and only for loopback hosts, and says so; everything else is web3's code.
"""

from __future__ import annotations

import contextlib
import socket
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Iterator
from urllib.parse import urlparse

import anyio
import httpx
from eth_abi import decode as abi_decode
from eth_abi import encode as abi_encode
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from web3 import Web3

from breachzero.firewall import abi as A
from breachzero.firewall import keys as K
from breachzero.firewall.attestation import to_bytes
from breachzero.firewall.screener import MAX_CALLDATA_BYTES, SERVICE_CODES, ScreenerOffline
from breachzero.policy import PolicyViolation, is_loopback_url

GATEWAY_PATH = "/api/firewall/ccip"
OFFCHAIN_LOOKUP_SELECTOR = "556f1830"      # OffchainLookup(address,string[],bytes,bytes4,bytes), from the EIP
# An ABI-encoded `attest` call around the largest calldata the screener takes, as hex with its prefix.
MAX_REQUEST_CHARS = 2 * (MAX_CALLDATA_BYTES + 1024) + 2
_CORS = {"Access-Control-Allow-Origin": "*"}   # a browser wallet calls the gateway from the dapp's origin
_web3_patch = threading.Lock()


# ------------------------------------------------------------------ the request and the response
def _function(name: str, contract: str = "IAttestationGateway") -> dict:
    return next(i for i in A.abi(contract, "AttestationLookup") if i.get("type") == "function" and i.get("name") == name)


def _selector(item: dict) -> bytes:
    return bytes(Web3.keccak(text=A._signature(item)))[:4]


@dataclass(frozen=True)
class AttestRequest:
    """The question inside a CCIP Read request: the arguments of `IAttestationGateway.attest`."""

    chain_id: int
    guard: str
    account: str
    data: bytes
    value: int


def encode_request(chain_id: int, guard: str, account: str, data: bytes | str, value: int = 0) -> bytes:
    """What `AttestationLookup.lookup` puts into `callData`. Types and order are the ABI's."""
    item = _function("attest")
    args = {"chainId": int(chain_id), "guard": Web3.to_checksum_address(guard),
            "account": Web3.to_checksum_address(account), "data": to_bytes(data), "value": int(value)}
    return _selector(item) + abi_encode([A._canonical(i) for i in item["inputs"]], [args[i["name"]] for i in item["inputs"]])


def decode_request(data: bytes | str) -> AttestRequest:
    """The `attest` call in a request's `data`. ValueError for anything else."""
    try:
        raw = to_bytes(data)
    except ValueError:
        raise ValueError("data must be 0x-prefixed hex") from None
    item = _function("attest")
    if raw[:4] != _selector(item):
        raise ValueError(f"data is not a call of {A._signature(item)}")
    try:
        values = abi_decode([A._canonical(i) for i in item["inputs"]], raw[4:])
    except Exception:
        raise ValueError(f"data does not decode as the arguments of {A._signature(item)}") from None
    args = dict(zip((i["name"] for i in item["inputs"]), values))
    return AttestRequest(chain_id=int(args["chainId"]), guard=Web3.to_checksum_address(args["guard"]),
                         account=Web3.to_checksum_address(args["account"]), data=bytes(args["data"]),
                         value=int(args["value"]))


def encode_response(attestation: tuple, signatures: bytes) -> bytes:
    """`abi.encode(attestation, signatures)`: the two return values of `attest`, typed by the ABI."""
    return abi_encode([A._canonical(o) for o in _function("attest")["outputs"]], [tuple(attestation), bytes(signatures)])


# ------------------------------------------------------------------ the gateway
class GatewayError(Exception):
    """An answer that is not an attestation. `status` is the HTTP status the EIP expects for it."""

    def __init__(self, status: int, message: str, code: str, **extra: Any):
        super().__init__(message)
        self.status, self.message, self.code, self.extra = status, message, code, extra

    def body(self) -> dict:
        # `message` is the EIP's field, `detail` the one every other route of this API uses.
        return {"message": self.message, "detail": self.message, "code": self.code, **self.extra}


class CcipGateway:
    """Answers CCIP Read requests for attestations by asking `screen`.

    `screen` is `Screener.screen` or `QuorumCoordinator.screen`: `(guard, sender, data, value, *,
    client=None) -> Decision`. `senders` are the lookup contracts served; empty serves any.
    """

    def __init__(self, screen: Callable[..., Any], chain_id: int, *, senders: Iterable[str] = (), log_size: int = 200):
        self.screen = screen
        self.chain_id = int(chain_id)
        self.senders: set[str] = {Web3.to_checksum_address(s).lower() for s in senders}
        self._log: deque[dict] = deque(maxlen=log_size)

    def serve_sender(self, address: str) -> None:
        self.senders.add(Web3.to_checksum_address(address).lower())

    def requests(self, limit: int = 50) -> list[dict]:
        """What was asked and how it was answered, newest first: `{t, via, sender, status, code}`.
        The decisions themselves are in the screener's own log."""
        return list(self._log)[::-1][:max(0, limit)]

    def answer(self, sender: Any, data: Any, *, client: str | None = None, via: str | None = None) -> dict:
        """The EIP-3668 success body `{"data": "0x..."}` for one request, or GatewayError.

        `client` is passed to the screener as its second rate-limit key; `via` ("GET" or "POST")
        is only recorded.
        """
        entry = {"t": round(time.time(), 3), "via": via, "sender": sender if isinstance(sender, str) else None,
                 "status": 200, "code": "ok"}
        self._log.append(entry)
        try:
            return self._answer(sender, data, client)
        except GatewayError as e:
            entry.update(status=e.status, code=e.code)
            raise

    def _answer(self, sender: Any, data: Any, client: str | None) -> dict:
        if not isinstance(sender, str) or not Web3.is_address(sender):
            raise GatewayError(400, "sender must be the address of the lookup contract, 0x-prefixed", "bad_request")
        if self.senders and sender.lower() not in self.senders:
            raise GatewayError(404, f"this gateway does not answer lookups of {sender}", "unknown_sender")
        if not isinstance(data, str) or len(data) > MAX_REQUEST_CHARS:
            raise GatewayError(400, "data must be the 0x-prefixed callData of the lookup, at most "
                                    f"{MAX_REQUEST_CHARS} characters", "bad_request")
        try:
            request = decode_request(data)
        except ValueError as e:
            raise GatewayError(400, str(e), "bad_request") from None
        if request.chain_id != self.chain_id:
            raise GatewayError(400, f"the request is for chain {request.chain_id}; this gateway serves chain "
                                    f"{self.chain_id}", "wrong_chain")
        try:
            decision = self.screen(request.guard, request.account, request.data, request.value, client=client)
        except ScreenerOffline as e:
            raise GatewayError(503, str(e), "screener_offline", route="hold") from None
        except ValueError as e:      # an unknown guard, or calldata the screener does not take
            raise GatewayError(400, str(e), "bad_request") from None
        if not decision.approved:
            raise self._declined(decision)
        attestation, signatures = decision.stage_args()
        return {"data": "0x" + encode_response(attestation, signatures).hex()}

    @staticmethod
    def _declined(decision: Any) -> GatewayError:
        reasons = [{"code": r.code, "detail": r.detail} for r in decision.reasons]
        codes = [r["code"] for r in reasons]
        extra = {"decision": "decline", "id": decision.id, "route": decision.route, "reasons": reasons}
        if "rate_limited" in codes:
            return GatewayError(429, next(r["detail"] for r in reasons if r["code"] == "rate_limited"), "rate_limited",
                                **extra)
        if any(code in SERVICE_CODES for code in codes):
            # Not a verdict on the call: this gateway could not decide. Another one may.
            return GatewayError(503, "no attestation can be issued right now: " + "; ".join(
                r["detail"] for r in reasons if r["code"] in SERVICE_CODES), "unavailable", **extra)
        blocking = [c for c in dict.fromkeys(codes)]
        hint = " The hold path is open for this call." if decision.route == "hold" else ""
        return GatewayError(403, f"the call was screened and no attestation was issued ({', '.join(blocking)}).{hint}",
                            "declined", **extra)


def add_routes(app: FastAPI, gateway: Callable[[], CcipGateway], path: str = GATEWAY_PATH) -> None:
    """Mount the gateway on a FastAPI app: `GET {path}/{sender}/{data}.json` and `POST {path}`.

    `gateway()` returns the gateway to ask, or raises GatewayError when there is none right now
    (no deployment attached). The URL templates to give a lookup contract are `url_templates`.
    """
    async def respond(request: Request, sender: Any, data: Any) -> JSONResponse:
        client = request.client.host if request.client else None
        try:
            # A screening forks the chain and takes a fraction of a second: never on the event loop.
            body = await anyio.to_thread.run_sync(
                lambda: gateway().answer(sender, data, client=client, via=request.method))
        except GatewayError as e:
            return JSONResponse(e.body(), status_code=e.status, headers=_CORS)
        return JSONResponse(body, headers=_CORS)

    @app.get(path + "/{sender}/{data}.json")
    async def ccip_get(sender: str, data: str, request: Request):
        return await respond(request, sender, data)

    @app.post(path)
    async def ccip_post(request: Request):
        try:
            body = await request.json()
        except Exception:
            body = None
        if not isinstance(body, dict):
            error = GatewayError(400, "send a JSON object with sender and data", "bad_request")
            return JSONResponse(error.body(), status_code=400, headers=_CORS)
        return await respond(request, body.get("sender"), body.get("data"))

    @app.options(path)
    @app.options(path + "/{sender}/{data}.json")
    async def ccip_preflight():
        # A POST with a JSON body from another origin is preflighted by the browser.
        return Response(status_code=204, headers={**_CORS, "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
                                                  "Access-Control-Allow-Headers": "Content-Type",
                                                  "Access-Control-Max-Age": "600"})


def url_templates(base_url: str, path: str = GATEWAY_PATH, *, get: bool = True) -> list[str]:
    """The URL templates of a gateway at `base_url` for `AttestationLookup`: GET first, then POST.

    A client asks the first URL and treats a 4xx as final, so the order matters. GET carries the
    whole request in the URL, twice its size in hex: fine for an ordinary call (the URL for a
    withdrawal is about 0.7 kB), but servers and proxies cap the length of a request line, often
    at 8 kB, and answer a longer one with a 4xx that ends the lookup. For a protocol whose guarded
    calls carry more than a few kB of calldata pass `get=False`: the POST URL alone.
    """
    root = base_url.rstrip("/") + path
    return [root + "/{sender}/{data}.json", root] if get else [root]


def gateway_app(gateway: CcipGateway, path: str = GATEWAY_PATH) -> FastAPI:
    """A FastAPI app that is only the gateway: for a demonstration, or a gateway run on its own."""
    app = FastAPI(title="BreachZero attestation gateway (EIP-3668)", docs_url=None, redoc_url=None, openapi_url=None)
    add_routes(app, lambda: gateway, path)
    return app


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@contextlib.contextmanager
def serve(app: Any, host: str = "127.0.0.1", port: int | None = None, *, lifespan: str = "off",
          start_timeout: float = 15.0) -> Iterator[str]:
    """Run an ASGI app on a real socket in a background thread; yields its base URL.

    CCIP Read is an HTTP request made by a client library, so a demonstration and a test need a
    listening port, not an in-process test client. The server is stopped and its thread joined
    when the block ends. `lifespan="off"` leaves the app's own start-up and shutdown hooks to
    whoever owns the app.
    """
    import uvicorn

    port = port or _free_port()
    server = uvicorn.Server(uvicorn.Config(app, host=host, port=port, log_level="warning", lifespan=lifespan))
    thread = threading.Thread(target=server.run, name=f"ccip-gateway-{port}", daemon=True)
    thread.start()
    deadline = time.monotonic() + start_timeout
    while not server.started:
        if not thread.is_alive() or time.monotonic() > deadline:
            server.should_exit = True
            raise RuntimeError(f"the gateway did not start on {host}:{port}")
        time.sleep(0.02)
    try:
        yield f"http://{host}:{port}"
    finally:
        server.should_exit = True
        thread.join(timeout=10)


# ------------------------------------------------------------------ the client, step by step
class LookupFailed(RuntimeError):
    """The lookup did not end in calldata. `status` is the gateway's HTTP status when it answered,
    `body` its JSON error body, `revert` the decoded error when the contract refused."""

    def __init__(self, message: str, *, status: int | None = None, body: dict | None = None,
                 revert: dict | None = None, url: str | None = None):
        super().__init__(message)
        self.status, self.body, self.revert, self.url = status, body, revert, url


@dataclass(frozen=True)
class OffchainLookup:
    """The arguments of the EIP's error, as a contract raised it."""

    sender: str
    urls: list[str]
    call_data: bytes
    callback: bytes          # four-byte selector
    extra_data: bytes


@dataclass
class Resolved:
    """Where a lookup ended: `calldata` is sent to `guard` from `account` with `value`."""

    calldata: str
    guard: str
    account: str
    value: int
    lookup: OffchainLookup
    url: str = ""
    method: str = ""
    status: int = 0
    tried: list[dict] = field(default_factory=list)   # every URL that was asked, in order


def _lookup_contract(w3: Web3, address: str):
    return w3.eth.contract(address=Web3.to_checksum_address(address), abi=A.abi("AttestationLookup"))


def _raw_call(w3: Web3, to: str, data: str) -> tuple[bytes | None, bytes | None]:
    """`eth_call` without any client-side handling: (return data, revert data), one of them None."""
    res = w3.provider.make_request("eth_call", [{"to": Web3.to_checksum_address(to), "data": data}, "latest"])
    if "error" not in res:
        return to_bytes(res["result"]), None
    payload = res["error"].get("data") if isinstance(res["error"], dict) else None
    if isinstance(payload, dict):            # some nodes nest it one level down
        payload = payload.get("data") or payload.get("result")
    if not isinstance(payload, str) or not payload.startswith("0x"):
        raise LookupFailed(f"the node refused the call: {res['error']}")
    return None, to_bytes(payload)


def decode_offchain_lookup(revert_data: bytes | str) -> OffchainLookup:
    """The EIP-3668 error out of raw revert data. ValueError when it is another error."""
    raw = to_bytes(revert_data)
    if raw[:4].hex() != OFFCHAIN_LOOKUP_SELECTOR:
        raise ValueError("the revert data is not OffchainLookup")
    item = next(i for i in A.abi("AttestationLookup") if i.get("type") == "error" and i.get("name") == "OffchainLookup")
    values = dict(zip((i["name"] for i in item["inputs"]), abi_decode([A._canonical(i) for i in item["inputs"]], raw[4:])))
    return OffchainLookup(sender=Web3.to_checksum_address(values["sender"]), urls=list(values["urls"]),
                          call_data=bytes(values["callData"]), callback=bytes(values["callbackFunction"]),
                          extra_data=bytes(values["extraData"]))


def read_lookup(w3: Web3, lookup: str, guard: str, account: str, data: bytes | str, value: int = 0) -> OffchainLookup:
    """Step 1: call `lookup(...)` and take the `OffchainLookup` it reverts with."""
    contract = _lookup_contract(w3, lookup)
    call = contract.encode_abi("lookup", [Web3.to_checksum_address(guard), Web3.to_checksum_address(account),
                                          to_bytes(data), int(value)])
    result, revert = _raw_call(w3, contract.address, call)
    if revert is None:
        raise LookupFailed("lookup returned instead of reverting with OffchainLookup")
    try:
        found = decode_offchain_lookup(revert)
    except ValueError:
        err = A.decode_error(revert)
        raise LookupFailed(f"lookup reverted with {A.describe_error(err)}", revert=err) from None
    if found.sender.lower() != contract.address.lower():
        # The EIP: an error raised by a contract further down the call must not be followed.
        raise LookupFailed(f"OffchainLookup names {found.sender} as sender, not the contract that was called")
    return found


def fetch(found: OffchainLookup, *, timeout: float = 15.0, http: httpx.Client | None = None,
          tried: list[dict] | None = None) -> tuple[bytes, dict]:
    """Step 2: ask the gateways in order. Returns the response bytes and how they were obtained.

    A template with `{data}` is fetched with GET, any other gets a POST with `{data, sender}`. A
    4xx answer ends the lookup, a 5xx or a failed connection moves on to the next URL. Plain
    `http://` is only followed to a loopback host (a development gateway).
    """
    sender, data = found.sender.lower(), "0x" + found.call_data.hex()
    log = tried if tried is not None else []
    client = http or httpx.Client(timeout=timeout, follow_redirects=False)
    try:
        for template in found.urls:
            url = template.replace("{sender}", sender).replace("{data}", data)
            scheme = urlparse(url).scheme.lower()
            entry: dict[str, Any] = {"url": template, "method": "GET" if "{data}" in template else "POST"}
            log.append(entry)
            if scheme != "https" and not (scheme == "http" and is_loopback_url(url)):
                entry["skipped"] = "not https"
                continue
            try:
                response = client.get(url) if "{data}" in template else client.post(url, json={"data": data, "sender": sender})
            except (httpx.HTTPError, httpx.InvalidURL) as e:   # unreachable, or a URL too long to even build
                entry["error"] = type(e).__name__
                continue
            entry["status"] = response.status_code
            if 400 <= response.status_code < 500:
                body = _json(response)
                raise LookupFailed(f"the gateway refused with {response.status_code}: "
                                   f"{(body or {}).get('message') or 'no message'}", status=response.status_code,
                                   body=body, url=template)
            if not 200 <= response.status_code < 300:
                continue
            body = _json(response)
            if not isinstance(body, dict) or not isinstance(body.get("data"), str):
                raise LookupFailed("the gateway's answer has no `data` field", status=response.status_code, url=template)
            try:
                return to_bytes(body["data"]), entry
            except ValueError:
                raise LookupFailed("the gateway's `data` is not hex", status=response.status_code, url=template) from None
        raise LookupFailed("no gateway URL answered" if found.urls else "the lookup names no gateway URL")
    finally:
        if http is None:
            client.close()


def _json(response: httpx.Response) -> dict | None:
    # The EIP: a body that is not JSON must not be parsed as JSON.
    if "application/json" not in response.headers.get("content-type", ""):
        return None
    try:
        body = response.json()
    except ValueError:
        return None
    return body if isinstance(body, dict) else None


def callback(w3: Web3, found: OffchainLookup, response: bytes) -> bytes:
    """Step 3: hand the gateway's answer to the callback named in the error; returns its `bytes`."""
    call = "0x" + (found.callback + abi_encode(["bytes", "bytes"], [response, found.extra_data])).hex()
    result, revert = _raw_call(w3, found.sender, call)
    if revert is not None:
        err = A.decode_error(revert)
        raise LookupFailed(f"the callback refused the gateway's answer: {A.describe_error(err)}", revert=err)
    try:
        return bytes(abi_decode(["bytes"], result)[0])
    except Exception:
        raise LookupFailed("the callback did not return bytes") from None


def resolve(w3: Web3, lookup: str, guard: str, account: str, data: bytes | str, value: int = 0, *,
            timeout: float = 15.0) -> Resolved:
    """The whole lookup by hand: `lookup` reverts, a gateway answers, the callback returns calldata.

    Nothing is sent: the result's `calldata` is what `account` sends to `guard` with `value`.
    Raises LookupFailed with the gateway's status and message, or the contract's error, when the
    lookup does not end in calldata. One round only: this lookup contract never asks twice.
    """
    found = read_lookup(w3, lookup, guard, account, data, value)
    tried: list[dict] = []
    try:
        response, how = fetch(found, timeout=timeout, tried=tried)
    except LookupFailed as e:
        e.tried = tried                       # type: ignore[attr-defined]
        raise
    out = callback(w3, found, response)
    return Resolved(calldata="0x" + out.hex(), guard=Web3.to_checksum_address(guard),
                    account=Web3.to_checksum_address(account), value=int(value), lookup=found,
                    url=how["url"], method=how["method"], status=int(how.get("status", 0)), tried=tried)


# ------------------------------------------------------------------ the client, by web3.py
@contextlib.contextmanager
def _loopback_gateways_allowed(rpc_url: str, chain_id: int) -> Iterator[None]:
    """Let web3.py's CCIP Read client reach a gateway on this machine, for the length of one call.

    web3.py's host check has no switch (it guards against a contract steering the client at an
    internal address). Here the contract and the gateway are both ours and both local, so on the
    sandbox, and nowhere else, the check is swapped for one that passes loopback hosts and hands
    every other host to web3's own. The swap is process-wide while it lasts, hence the lock.
    """
    if not K.is_sandbox(rpc_url, chain_id):
        raise PolicyViolation("web3's gateway host check is only lifted on the local sandbox")
    import web3.utils.exception_handling as handling

    original = handling.validate_ccip_url_host

    def loopback_or_original(url: str) -> None:
        if not is_loopback_url(url):
            original(url)

    with _web3_patch:
        handling.validate_ccip_url_host = loopback_or_original
        try:
            yield
        finally:
            handling.validate_ccip_url_host = original


def resolve_with_web3(rpc_url: str, lookup: str, guard: str, account: str, data: bytes | str, value: int = 0, *,
                      allow_http: bool = False, loopback: bool = False) -> str:
    """The same lookup done by web3.py's own EIP-3668 client: one `eth_call`, calldata back.

    `allow_http` sets the provider's `ccip_read_allow_http` (web3 skips `http://` URLs otherwise).
    `loopback` lifts web3's refusal of loopback gateway hosts for this call, on the local sandbox
    only. Without them a development gateway is unreachable for web3 and the call raises
    `web3.exceptions.MultipleFailedRequests`. A 4xx answer of the gateway raises
    `requests.HTTPError`, a callback that refuses raises a `ContractLogicError`.
    """
    w3 = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": 30}))
    w3.provider.ccip_read_allow_http = bool(allow_http)     # on the instance; the class default stays False
    call = _lookup_contract(w3, lookup).functions.lookup(
        Web3.to_checksum_address(guard), Web3.to_checksum_address(account), to_bytes(data), int(value))
    scope = _loopback_gateways_allowed(rpc_url, int(w3.eth.chain_id)) if loopback else contextlib.nullcontext()
    with scope:
        out = call.call(ccip_read_enabled=True)
    return "0x" + bytes(out).hex()


def web3_client_facts() -> dict:
    """What the installed web3.py does with CCIP Read, read from the library itself."""
    import web3
    from web3.providers.base import BaseProvider

    try:
        from web3.utils.ccip_url_validation import BLOCKED_IP_NETWORKS as blocked
    except ImportError:          # an older web3 without the host check
        blocked = []
    return {"web3_version": web3.__version__,
            "enabled_by_default": bool(getattr(BaseProvider, "global_ccip_read_enabled", False)),
            "allow_http_by_default": bool(getattr(BaseProvider, "ccip_read_allow_http", True)),
            "max_redirects": int(getattr(BaseProvider, "ccip_read_max_redirects", 0)),
            "blocked_networks": [str(n) for n in blocked]}
