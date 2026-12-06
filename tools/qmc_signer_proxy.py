#!/usr/bin/env python3
"""Local Zero-ECC Signer Proxy for unmodified Foundry, Hardhat, Remix, Web3.py, and Viem.

Runs on 127.0.0.1:<port>, keeps PQC secret keys strictly local, proxies reads to QMC's
JSON-RPC endpoint, and translates eth_sendTransaction into signed EIP-2718 Type 0x71
Post-Quantum envelopes before broadcasting via eth_sendRawTransaction.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

try:
    from sdk.qmc_evm_envelope import ALGO_TO_SUITE_ID, sign_pqc_evm_tx  # noqa: E402
except ImportError:
    from quantum_blockchain.evm.envelope import ALGO_TO_SUITE_ID, sign_pqc_evm_tx  # noqa: E402


def _rpc_post(rpc_url: str, payload: Any, timeout: float = 20.0) -> Any:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        rpc_url,
        data=data,
        headers={
            "Content-Type": "application/json",
            "User-Agent": "qmc-signer-proxy/1.0",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _parse_int(v: Any, default: int = 0) -> int:
    if v is None or v == "":
        return default
    if isinstance(v, int):
        return v
    s = str(v).strip().lower()
    if s.startswith("0x"):
        return int(s, 16) if len(s) > 2 else default
    return int(s)


def _parse_bytes(v: Any) -> bytes:
    if not v or v == "0x":
        return b""
    s = str(v).strip().lower().removeprefix("0x")
    if len(s) % 2 == 1:
        s = "0" + s
    return bytes.fromhex(s)


def _normalize_tx_or_receipt(obj: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize Type 0x71/0x70 to 0x0 for Foundry/Alloy local JSON-RPC clients."""
    t = str(obj.get("type") or "").lower()
    if t in ("0x71", "0x70"):
        obj = dict(obj)
        obj["qmcType"] = t
        obj["type"] = "0x0"
    return obj


def _normalize_eth_compat(method: str, res: Any) -> Any:
    if not isinstance(res, dict) or "result" not in res:
        return res
    val = res["result"]
    if method in ("eth_getTransactionReceipt", "eth_getTransactionByHash") and isinstance(val, dict):
        res = dict(res)
        res["result"] = _normalize_tx_or_receipt(val)
    elif method == "eth_getBlockReceipts" and isinstance(val, list):
        res = dict(res)
        res["result"] = [_normalize_tx_or_receipt(x) if isinstance(x, dict) else x for x in val]
    elif method in ("eth_getBlockByNumber", "eth_getBlockByHash") and isinstance(val, dict):
        blk = dict(val)
        if not blk.get("mixHash"):
            blk["mixHash"] = "0x" + ("0" * 64)
        if isinstance(blk.get("transactions"), list):
            blk["transactions"] = [
                _normalize_tx_or_receipt(tx) if isinstance(tx, dict) else tx
                for tx in blk["transactions"]
            ]
        res = dict(res)
        res["result"] = blk
    return res


class SignerState:
    def __init__(self, rpc_url: str, wallets: List[Dict[str, str]]) -> None:
        self.rpc_url = rpc_url
        self.wallets: Dict[str, Dict[str, str]] = {}
        self.order: List[str] = []
        for w in wallets:
            addr = "0x" + str(w["address"]).strip().lower().removeprefix("0x")
            self.wallets[addr] = w
            self.order.append(addr)

    def _remote(self, method: str, params: List[Any]) -> Any:
        res = _rpc_post(
            self.rpc_url,
            {"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
        )
        if "error" in res:
            raise RuntimeError(res["error"].get("message", str(res["error"])))
        return res.get("result")

    def handle_single(self, item: Dict[str, Any]) -> Dict[str, Any]:
        req_id = item.get("id")
        method = str(item.get("method", "")).strip()
        params = item.get("params", []) or []
        if not isinstance(params, list):
            params = [params]

        try:
            if method == "eth_accounts":
                return {"jsonrpc": "2.0", "id": req_id, "result": list(self.order)}

            if method == "eth_sendTransaction":
                tx_obj = dict(params[0] or {}) if params else {}
                from_addr = tx_obj.get("from")
                if from_addr:
                    from_norm = "0x" + str(from_addr).strip().lower().removeprefix("0x")
                elif self.order:
                    from_norm = self.order[0]
                else:
                    raise RuntimeError("No local QMC wallet loaded")

                wallet = self.wallets.get(from_norm)
                if not wallet:
                    raise RuntimeError(f"Unknown local account {from_norm}")

                chain_id = _parse_int(self._remote("eth_chainId", []))
                if tx_obj.get("nonce") is not None:
                    nonce = _parse_int(tx_obj["nonce"])
                else:
                    nonce = _parse_int(self._remote("eth_getTransactionCount", [from_norm, "pending"]))

                if tx_obj.get("gasPrice") is not None:
                    gas_price_wei = _parse_int(tx_obj["gasPrice"])
                elif tx_obj.get("maxFeePerGas") is not None:
                    gas_price_wei = _parse_int(tx_obj["maxFeePerGas"])
                else:
                    gas_price_wei = _parse_int(self._remote("eth_gasPrice", []), 1_000_000_000)

                data_bytes = _parse_bytes(tx_obj.get("data") or tx_obj.get("input"))
                value_wei = _parse_int(tx_obj.get("value"), 0)
                to_addr = tx_obj.get("to") or ""

                if tx_obj.get("gas") is not None:
                    gas_limit = _parse_int(tx_obj["gas"])
                else:
                    est_call = {
                        "from": from_norm,
                        "data": "0x" + data_bytes.hex(),
                        "value": hex(value_wei),
                    }
                    if to_addr:
                        est_call["to"] = to_addr
                    gas_limit = _parse_int(self._remote("eth_estimateGas", [est_call]), 200_000)

                algo = str(wallet.get("algorithm") or "dilithium").strip().lower()
                if algo not in ALGO_TO_SUITE_ID:
                    algo = "dilithium"

                raw_bytes = sign_pqc_evm_tx(
                    chain_id=chain_id,
                    nonce=nonce,
                    gas_price_wei=gas_price_wei,
                    gas_limit=gas_limit,
                    to_address=to_addr,
                    value_wei=value_wei,
                    data=data_bytes,
                    algorithm=algo,
                    public_key_b64=wallet["public_key"],
                    secret_key_b64=wallet["secret_key"],
                )
                tx_hash = self._remote("eth_sendRawTransaction", ["0x" + raw_bytes.hex()])
                return {"jsonrpc": "2.0", "id": req_id, "result": tx_hash}

            res = _rpc_post(self.rpc_url, item)
            return _normalize_eth_compat(method, res)
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32000, "message": str(exc)},
            }


def make_handler(state: SignerState):
    class ProxyHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _cors(self) -> None:
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
            self.send_header("Access-Control-Allow-Methods", "POST, OPTIONS")

        def do_OPTIONS(self) -> None:
            self.send_response(204)
            self._cors()
            self.end_headers()

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0") or 0)
            body = self.rfile.read(length)
            try:
                payload = json.loads(body.decode("utf-8"))
            except Exception:
                resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
                raw = json.dumps(resp).encode("utf-8")
                self.send_response(400)
                self._cors()
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(raw)
                return

            if isinstance(payload, list):
                out = [state.handle_single(x) if isinstance(x, dict) else {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}} for x in payload]
            elif isinstance(payload, dict):
                out = state.handle_single(payload)
            else:
                out = {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}

            raw = json.dumps(out).encode("utf-8")
            self.send_response(200)
            self._cors()
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    return ProxyHandler


def start_proxy_server(rpc_url: str, wallets: List[Dict[str, str]], host: str = "127.0.0.1", port: int = 8545) -> ThreadingHTTPServer:
    state = SignerState(rpc_url=rpc_url, wallets=wallets)
    server = ThreadingHTTPServer((host, port), make_handler(state))
    return server


def main() -> None:
    parser = argparse.ArgumentParser(description="QMC Zero-ECC Post-Quantum JSON-RPC Signer Proxy")
    parser.add_argument("--rpc", default="https://wead.live/rpc-testnet", help="Upstream QMC JSON-RPC URL")
    parser.add_argument("--wallet", action="append", default=[], help="Path to local QMC wallet JSON (repeatable)")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8545)
    args = parser.parse_args()

    wallets = [json.loads(Path(p).read_text(encoding="utf-8")) for p in args.wallet]
    if not wallets:
        raise SystemExit("Pass at least one --wallet <path.json>")
    srv = start_proxy_server(args.rpc, wallets, host=args.host, port=args.port)
    print(f"[QMC-SIGNER-PROXY] listening on http://{args.host}:{srv.server_address[1]} -> {args.rpc} ({len(wallets)} PQC account(s))", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
