#!/usr/bin/env python3
"""Crypto-agile QMC voter. Signs proposals over HTTP /vote or WSS/WS P2P (FIPS 204 ML-DSA + FIPS 205 SLH-DSA).

Optional QCHAIN_P2P_BOOTSTRAP connects as a WebSocket client to wss://wead.live/p2p (mainnet)
or wss://wead.live/p2p-testnet (testnet). Supports --init-key --suite <suite> --out <path>
to generate a new validator wallet locally.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import sys
import threading
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
os.chdir(ROOT)
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

env_path = ROOT / ".env"
if env_path.exists():
    for line in env_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, _, v = line.partition("=")
        k, v = k.strip(), v.strip().strip('"').strip("'")
        if k and k not in os.environ:
            os.environ[k] = v


def _cli_init_key() -> bool:
    if "--init-key" not in sys.argv:
        return False
    parser = argparse.ArgumentParser(description="QMC Voter Key Generator")
    parser.add_argument("--init-key", action="store_true")
    parser.add_argument("--suite", default="dual-s", help="dilithium | ml-dsa-65 | ml-dsa-87 | slh-dsa-128s | slh-dsa | dual-s | dual")
    parser.add_argument("--out", default="voter_wallet.json", help="Output path for generated wallet JSON")
    args = parser.parse_args()

    from quantum_blockchain.wallet import create_wallet

    wallet = create_wallet(algorithm=args.suite)
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(wallet, indent=2), encoding="utf-8")
    try:
        os.chmod(out_path, 0o600)
    except Exception:
        pass
    print(json.dumps({
        "success": True,
        "wallet_file": str(out_path.resolve()),
        "address": wallet["address"],
        "algorithm": wallet["algorithm"],
        "provider": wallet["provider"],
        "public_key_preview": wallet["public_key"][:48] + "...",
    }, indent=2))
    return True


if __name__ == "__main__" and _cli_init_key():
    sys.exit(0)

os.environ.setdefault("QCHAIN_ID", "7771")
os.environ.setdefault("QCHAIN_NETWORK_NAME", "mainnet")
os.environ.setdefault("QCHAIN_PRODUCER_ENABLED", "0")
os.environ.setdefault("QCHAIN_ENABLE_P2P", "0")

P2P_BOOTSTRAP = os.environ.get("QCHAIN_P2P_BOOTSTRAP", "").strip()
VERIFY_HEAD_URL = os.environ.get("QCHAIN_VERIFY_HEAD_URL", "").strip()
if not VERIFY_HEAD_URL:
    os.environ.setdefault("QCHAIN_DB", str(ROOT / "quantum_chain_mainnet.db"))

from flask import Flask, jsonify, request  # noqa: E402

from quantum_blockchain.config import load_chain_config  # noqa: E402
from quantum_blockchain.p2p.auth import build_handshake_payload  # noqa: E402
from quantum_blockchain.p2p.protocol import Message, MessageType  # noqa: E402
from quantum_blockchain.wallet import sign_transaction  # noqa: E402

db = None
if not VERIFY_HEAD_URL:
    from quantum_blockchain import db as _db  # noqa: E402

    db = _db

WALLET_FILE = os.environ.get("QCHAIN_VOTER_WALLET_FILE", "").strip()
if not WALLET_FILE:
    raise SystemExit("QCHAIN_VOTER_WALLET_FILE is required (or run with --init-key --suite dual-s --out voter_wallet.json)")
wallet_path = Path(WALLET_FILE)
if not wallet_path.is_absolute():
    wallet_path = ROOT / wallet_path
if not wallet_path.exists():
    raise SystemExit(f"voter wallet missing: {wallet_path}")

with wallet_path.open("r", encoding="utf-8") as handle:
    WALLET = json.load(handle)
ADDRESS = str(WALLET["address"])
PUBLIC_KEY = str(WALLET["public_key"])
SECRET_KEY = str(WALLET["secret_key"])
WALLET_ALGO = str(WALLET.get("algorithm", "") or "").strip().lower()

db.init_db() if db is not None else None
CFG = load_chain_config()
app = Flask(__name__)
NODE_ID = hashlib.sha256(f"voter:{ADDRESS}:{time.time()}".encode("utf-8")).hexdigest()[:24]


def _chain_head():
    if db is not None:
        latest = db.get_latest_block()
        if latest is not None:
            return int(latest.height), str(latest.hash).lower()
    if not VERIFY_HEAD_URL:
        return -1, ""
    try:
        with urllib.request.urlopen(VERIFY_HEAD_URL, timeout=8) as resp:
            data = json.loads(resp.read().decode("utf-8") or "{}")
        block = data.get("block") if isinstance(data, dict) else None
        if not isinstance(block, dict):
            block = data if isinstance(data, dict) else {}
        return int(block.get("height", -1) or -1), str(block.get("hash", "")).strip().lower()
    except Exception:
        return -1, ""


def _build_vote(payload: dict):
    block_hash = str(payload.get("hash", "")).strip().lower()
    height = int(payload.get("height", -1) or -1)
    previous_hash = str(payload.get("previous_hash", "")).strip().lower()
    chain_id = int(payload.get("chain_id", 0) or 0)
    if chain_id and chain_id != int(CFG.chain_id):
        return None, "chain_id mismatch"
    if len(block_hash) != 64 or any(ch not in "0123456789abcdef" for ch in block_hash):
        return None, "invalid hash"
    head_h, head_hash = _chain_head()
    if head_h < 0 or not head_hash:
        return None, "no local head"
    if height != head_h + 1:
        return None, "height is not latest+1"
    if previous_hash != head_hash:
        return None, "previous_hash mismatch"
    signature = sign_transaction(block_hash, SECRET_KEY, algorithm=WALLET_ALGO or None)
    return {
        "address": ADDRESS,
        "public_key": PUBLIC_KEY,
        "signature": signature,
        "algorithm": WALLET_ALGO or "dilithium",
    }, ""


@app.get("/health")
def health():
    height, _ = _chain_head()
    return jsonify(
        {
            "ok": True,
            "address": ADDRESS,
            "algorithm": WALLET_ALGO or "dilithium",
            "chain_id": CFG.chain_id,
            "height": height,
            "p2p_bootstrap": P2P_BOOTSTRAP or None,
            "handshake": WALLET_ALGO or "dilithium",
        }
    )


@app.post("/vote")
def vote():
    payload = request.get_json(silent=True) or {}
    built, err = _build_vote(payload)
    if built is None:
        code = 400 if err in ("chain_id mismatch", "invalid hash") else 409
        return jsonify({"ok": False, "error": err}), code
    return jsonify({"ok": True, "vote": built})


async def _p2p_forever(url: str) -> None:
    import websockets

    while True:
        try:
            async with websockets.connect(url, open_timeout=8) as ws:
                await ws.send(
                    Message(
                        type=MessageType.HANDSHAKE,
                        node_id=NODE_ID,
                        payload=build_handshake_payload(
                            chain_id=int(CFG.chain_id),
                            node_id=NODE_ID,
                            height=_chain_head()[0],
                            role="voter",
                            address=ADDRESS,
                            public_key=PUBLIC_KEY,
                            secret_key=SECRET_KEY,
                            algorithm=WALLET_ALGO,
                        ),
                    ).to_json()
                )
                print(f"[QCHAIN] p2p voter connected {url} ({WALLET_ALGO or 'dilithium'})")
                async for raw in ws:
                    try:
                        msg = Message.from_json(raw)
                    except Exception:
                        continue
                    if msg.type != MessageType.PROPOSE_BLOCK:
                        continue
                    built, err = _build_vote(msg.payload or {})
                    if built is None:
                        print(f"[QCHAIN] p2p vote skipped: {err}")
                        continue
                    block_hash = str((msg.payload or {}).get("hash", "")).strip().lower()
                    await ws.send(
                        Message(
                            type=MessageType.BLOCK_VOTE,
                            node_id=NODE_ID,
                            payload={"hash": block_hash, "vote": built},
                        ).to_json()
                    )
        except Exception as exc:
            print(f"[QCHAIN] p2p voter reconnect: {exc}")
            await asyncio.sleep(3)


def _start_p2p_client() -> None:
    if not P2P_BOOTSTRAP:
        return

    def _run() -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        loop.run_until_complete(_p2p_forever(P2P_BOOTSTRAP))

    threading.Thread(target=_run, daemon=True, name="qchain-p2p-voter").start()


if __name__ == "__main__":
    _start_p2p_client()
    host = os.environ.get("QCHAIN_VOTER_HOST", "127.0.0.1")
    port = int(os.environ.get("QCHAIN_VOTER_PORT", "9911"))
    app.run(host=host, port=port, threaded=True)
