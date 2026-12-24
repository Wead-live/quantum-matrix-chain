#!/usr/bin/env python3
"""Minimal post-quantum quorum voter node (HTTP + P2P) for Quantum Matrix Chain.

Supports all 7 QMC PQC suites (ML-DSA-44/65/87, SLH-DSA-128s/128f, DUAL-PQC)
and verifies block hash integrity, deterministic spectral/extraction binds,
and QSM header ML-DSA-44 signature before signing any vote.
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
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

env_file = ROOT / ".env"
if env_file.exists():
    for raw in env_file.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip().strip('"').strip("'")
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

os.environ.setdefault("QCHAIN_ID", "7773")
os.environ.setdefault("QCHAIN_NETWORK_NAME", "mainnet")
os.environ.setdefault("QCHAIN_PRODUCER_ENABLED", "0")
os.environ.setdefault("QCHAIN_ENABLE_P2P", "0")
# One check is a tiny calculation. With a thread per core, voters checking at the same moment slow each other from 0.04 s to over 2 s.
os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")

P2P_BOOTSTRAP = os.environ.get("QCHAIN_P2P_BOOTSTRAP", "").strip()
VERIFY_HEAD_URL = os.environ.get("QCHAIN_VERIFY_HEAD_URL", "").strip()
REQUIRE_PROPOSAL_SEALS = os.environ.get("QCHAIN_VOTER_REQUIRE_SEALS", "1") != "0"
REQUIRE_PROPOSAL_TXS = os.environ.get("QCHAIN_VOTER_REQUIRE_TXS", "1") != "0"
PINNED_VALIDATORS = sorted({
    a.strip().lower().removeprefix("0x")
    for a in os.environ.get("QCHAIN_VALIDATOR_SET", "").split(",")
    if a.strip()
})


def _derive_validators_url(verify_head_url: str) -> str:
    explicit = os.environ.get("QCHAIN_VALIDATORS_URL", "").strip()
    if explicit:
        return explicit
    if not verify_head_url:
        return ""
    if "/block/latest" in verify_head_url:
        return verify_head_url.replace("/block/latest", "/validators")
    parts = urllib.parse.urlsplit(verify_head_url)
    if parts.scheme and parts.netloc:
        return f"{parts.scheme}://{parts.netloc}/api/qchain/validators"
    return ""


VALIDATORS_URL = _derive_validators_url(VERIFY_HEAD_URL)
_VAL_CACHE_LOCK = threading.Lock()
_VAL_CACHE = {"addrs": [], "pks": {}, "ts": 0.0}
_VAL_CACHE_TTL = 15.0
_VAL_CACHE_MAX_STALE = 120.0
if not VERIFY_HEAD_URL:
    os.environ.setdefault("QCHAIN_DB", str(ROOT / "quantum_chain_mainnet_7773.db"))

from flask import Flask, jsonify, request  # noqa: E402

from quantum_blockchain.config import load_chain_config  # noqa: E402
from quantum_blockchain.consensus import verify_quantum_proof  # noqa: E402
from quantum_blockchain.models import Transaction, compute_block_hash, compute_merkle_root, compute_tx_id  # noqa: E402
from quantum_blockchain.p2p.auth import HS_VERSION, build_handshake_payload  # noqa: E402
from quantum_blockchain.p2p.protocol import Message, MessageType  # noqa: E402
from quantum_blockchain.wallet import (  # noqa: E402
    address_from_public_key,
    sign_transaction,
    verify_transaction_signature,
)

try:
    from quantum_blockchain.evm.envelope import decode_pqc_evm_tx, verify_pqc_evm_tx  # noqa: E402
except ImportError:
    # This voter's install has no EVM package. It still checks that EVM transactions
    # match the block's merkle root, and /health reports verifies_evm_signatures=false.
    decode_pqc_evm_tx = verify_pqc_evm_tx = None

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


def _extract_qsm_digest(block_obj) -> str:
    if block_obj is None:
        return ""
    proof = block_obj.get("quantum_proof") if isinstance(block_obj, dict) else getattr(block_obj, "quantum_proof", None)
    if not isinstance(proof, dict):
        return ""
    qsm = proof.get("qsm_header")
    if not isinstance(qsm, dict):
        return ""
    return str(qsm.get("digest") or "").strip().lower()


def _chain_head_info():
    if db is not None:
        latest = db.get_latest_block()
        if latest is not None:
            # Genesis has no QSM header; its successor points at the genesis hash instead.
            return int(latest.height), str(latest.hash).lower(), _extract_qsm_digest(latest) or str(latest.hash).lower()
    if not VERIFY_HEAD_URL:
        return -1, "", ""
    try:
        with urllib.request.urlopen(VERIFY_HEAD_URL, timeout=8) as resp:
            data = json.loads(resp.read().decode("utf-8") or "{}")
        block = data.get("block") if isinstance(data, dict) else None
        if not isinstance(block, dict):
            block = data if isinstance(data, dict) else {}
        return (
            -1 if block.get("height") is None else int(block["height"]),  # genesis is height 0, not a missing block
            str(block.get("hash", "")).strip().lower(),
            _extract_qsm_digest(block) or str(block.get("hash", "")).strip().lower(),
        )
    except Exception:
        return -1, "", ""


def _chain_head():
    h, bh, _ = _chain_head_info()
    return h, bh


def _validator_set_source() -> str:
    if PINNED_VALIDATORS:
        return "pinned_env"
    if db is not None:
        return "local_db"
    if VALIDATORS_URL:
        return "validators_url"
    return "unconfigured"


def _authoritative_validators(force_refresh: bool = False):
    """Return authoritative (addresses, pk_by_addr, source).

    Priority:
      1. QCHAIN_VALIDATOR_SET (locally pinned operator allowlist — zero trust in proposer API)
      2. Local QCHAIN_DB (db.get_validators())
      3. Remote QCHAIN_VALIDATORS_URL / derived /validators endpoint
    Never falls back to proposal-supplied qsm_header.validators.
    """
    if PINNED_VALIDATORS:
        return list(PINNED_VALIDATORS), {}, "pinned_env"
    if db is not None:
        try:
            vals = db.get_validators()
            addrs = []
            pks = {}
            for v in vals:
                addr = str(getattr(v, "address", "") or "").strip().lower().removeprefix("0x")
                if not addr:
                    continue
                addrs.append(addr)
                pk = str(getattr(v, "public_key", "") or "").strip()
                if pk:
                    pks[addr] = pk
            return sorted(set(addrs)), pks, "local_db"
        except Exception:
            return [], {}, "local_db_error"
    if not VALIDATORS_URL:
        return [], {}, "unconfigured"

    now = time.time()
    with _VAL_CACHE_LOCK:
        cached_addrs = list(_VAL_CACHE["addrs"])
        cached_pks = dict(_VAL_CACHE["pks"])
        cached_ts = float(_VAL_CACHE["ts"])
    if not force_refresh and cached_addrs and (now - cached_ts) < _VAL_CACHE_TTL:
        return cached_addrs, cached_pks, "validators_url"
    if force_refresh and cached_addrs and (now - cached_ts) < 2.0:
        return cached_addrs, cached_pks, "validators_url"

    try:
        req = urllib.request.Request(VALIDATORS_URL, headers={"User-Agent": "qmc-voter/2"})
        with urllib.request.urlopen(req, timeout=8) as resp:
            data = json.loads(resp.read().decode("utf-8") or "{}")
        raw_vals = data.get("validators") if isinstance(data, dict) else None
        if not isinstance(raw_vals, list):
            raw_vals = []
        addrs = []
        pks = {}
        for item in raw_vals:
            if isinstance(item, str):
                addr = item.strip().lower().removeprefix("0x")
                if addr:
                    addrs.append(addr)
                continue
            if not isinstance(item, dict):
                continue
            if item.get("is_validator") is False:
                continue
            stake = item.get("stake")
            if isinstance(stake, dict) and stake.get("status") not in (None, "", "active"):
                continue
            addr = str(item.get("address") or "").strip().lower().removeprefix("0x")
            if not addr:
                continue
            addrs.append(addr)
            pk = str(item.get("public_key") or "").strip()
            if pk:
                pks[addr] = pk
        addrs = sorted(set(addrs))
        if addrs:
            with _VAL_CACHE_LOCK:
                _VAL_CACHE["addrs"] = addrs
                _VAL_CACHE["pks"] = pks
                _VAL_CACHE["ts"] = time.time()
            return addrs, pks, "validators_url"
    except Exception:
        pass

    if cached_addrs and (time.time() - cached_ts) < _VAL_CACHE_MAX_STALE:
        return cached_addrs, cached_pks, "validators_url_cached"
    return [], {}, "validators_url_error"


def _verify_proposal_integrity(payload: dict, height: int, block_hash: str, previous_hash: str, prev_qsm_digest: str):
    """Verify block hash recomputation, deterministic spectral/extraction binds, and QSM header signature."""
    seed = str(payload.get("quantum_seed") or "").strip()
    proof = payload.get("quantum_proof")
    if not seed or not isinstance(proof, dict):
        if REQUIRE_PROPOSAL_SEALS:
            return False, "proposal missing quantum_seed or quantum_proof"
        return True, "seals optional"

    ok_proof, msg_proof = verify_quantum_proof(seed, proof, height=height)
    if not ok_proof:
        return False, f"quantum_proof invalid: {msg_proof}"

    if "timestamp" in payload and "merkle_root" in payload and "validator" in payload:
        try:
            expected_hash = compute_block_hash(
                height=int(height),
                timestamp=float(payload.get("timestamp", 0.0)),
                previous_hash=str(previous_hash),
                merkle_root=str(payload.get("merkle_root") or ""),
                quantum_seed=seed,
                quantum_proof=proof,
                validator=str(payload.get("validator") or ""),
                total_fees=float(payload.get("total_fees", 0.0) or 0.0),
                gas_used=int(payload.get("gas_used", 0) or 0),
                state_root=str(payload.get("state_root") or ""),
            ).lower()
        except Exception as exc:
            return False, f"block hash recompute failed: {exc}"
        if expected_hash != block_hash:
            return False, "proposed block_hash does not match header fields"

    qsm = proof.get("qsm_header")
    if not isinstance(qsm, dict) or not qsm:
        return False, "missing qsm_header"

    proposer_addr = str(payload.get("validator") or "").strip().lower()
    proposer_pk = str(payload.get("validator_public_key") or "").strip()
    if proposer_pk:
        try:
            if address_from_public_key(proposer_pk) != proposer_addr:
                return False, "validator_public_key does not match validator address"
        except Exception:
            return False, "invalid validator_public_key"
    elif REQUIRE_PROPOSAL_SEALS:
        return False, "proposal missing validator_public_key"

    spec = proof.get("spectral") if isinstance(proof.get("spectral"), dict) else {}
    ext = proof.get("extraction") if isinstance(proof.get("extraction"), dict) else {}
    expected_vals, expected_pks, val_source = _authoritative_validators(force_refresh=False)
    if not expected_vals:
        return False, f"authoritative validator set unavailable ({val_source})"
    if not proposer_addr or proposer_addr not in expected_vals:
        if val_source.startswith("validators_url"):
            expected_vals, expected_pks, val_source = _authoritative_validators(force_refresh=True)
        if not proposer_addr or proposer_addr not in expected_vals:
            return False, f"proposer is not in authoritative staked validator set ({val_source})"
    registered_pk = expected_pks.get(proposer_addr)
    if registered_pk and proposer_pk and proposer_pk != registered_pk:
        return False, "proposer validator_public_key does not match staked validator registry"

    from qsm_header import verify_qsm_header_seal

    ok_qsm, msg_qsm = verify_qsm_header_seal(
        qsm,
        height=int(height),
        merkle_root=str(payload.get("merkle_root") or qsm.get("merkle_root") or ""),
        state_root=str(payload.get("state_root") or qsm.get("state_root") or ""),
        previous_digest=str(prev_qsm_digest or ""),
        validators=expected_vals,
        spectral_bind=str(spec.get("qsm_bind") or ""),
        extract_bind=str(ext.get("qsm_bind") or ""),
        chain_id=int(CFG.chain_id),
        public_key=proposer_pk,
    )
    if not ok_qsm:
        return False, f"qsm_header invalid: {msg_qsm}"
    return True, "ok"


def _transaction_error(tx) -> str:
    if int(tx.chain_id) != int(CFG.chain_id):
        return "wrong chain id"
    if tx.tx_type == "evm_tx":
        if decode_pqc_evm_tx is None:
            return ""
        decoded = decode_pqc_evm_tx(bytes.fromhex(tx.raw_envelope))
        if decoded.tx_id != tx.tx_id or decoded.sender != tx.sender:
            return "envelope does not match the transaction"
        ok, msg = verify_pqc_evm_tx(decoded)
        return "" if ok else msg
    expected_id = compute_tx_id(
        tx.sender, tx.recipient, tx.value, tx.data, tx.timestamp, tx.nonce,
        gas_limit=tx.gas_limit, gas_price=tx.gas_price, chain_id=tx.chain_id, tx_type=tx.tx_type,
    )
    if tx.tx_id != expected_id:
        return "hash mismatch"
    if address_from_public_key(tx.public_key) != tx.sender:
        return "sender does not match public key"
    if not verify_transaction_signature(tx.tx_id, tx.signature, tx.public_key):
        return "invalid signature"
    minters = getattr(CFG, "approved_minters", None)
    if tx.tx_type == "mint" and minters is not None and tx.sender not in minters:
        return "mint is not from an approved account"
    if tx.tx_type in ("stake", "register_validator") and not getattr(CFG, "is_approved_validator", lambda _a: True)(tx.sender):
        return "validator is not approved"
    return ""


def _verify_transactions(payload: dict):
    """Check the block's transactions ourselves instead of trusting the proposer."""
    raw = payload.get("transactions")
    count = int(payload.get("tx_count", 0) or 0)
    if raw is None:
        if REQUIRE_PROPOSAL_TXS and count:
            return False, "proposal does not include its transactions"
        return True, "no transactions listed"
    if not isinstance(raw, list) or len(raw) != count:
        return False, "transaction list does not match tx_count"
    seen = set()
    for item in raw:
        try:
            tx = Transaction.from_dict(item)
            error = _transaction_error(tx)
        except Exception as exc:
            return False, f"unreadable transaction: {exc}"
        if tx.tx_id in seen:
            error = "duplicate transaction"
        if error:
            return False, f"transaction {tx.tx_id[:16]}: {error}"
        seen.add(tx.tx_id)
    if compute_merkle_root([str(item.get("tx_id", "")) for item in raw]) != str(payload.get("merkle_root") or ""):
        return False, "transactions do not match merkle_root"
    return True, "ok"


def _build_vote(payload: dict):
    block_hash = str(payload.get("hash", "")).strip().lower()
    height = int(payload.get("height", -1) or -1)
    previous_hash = str(payload.get("previous_hash", "")).strip().lower()
    chain_id = int(payload.get("chain_id", 0) or 0)
    if chain_id and chain_id != int(CFG.chain_id):
        return None, "chain_id mismatch"
    if len(block_hash) != 64 or any(ch not in "0123456789abcdef" for ch in block_hash):
        return None, "invalid hash"
    head_h, head_hash, prev_qsm_digest = _chain_head_info()
    if head_h < 0 or not head_hash:
        return None, "no local head"
    if height != head_h + 1:
        return None, "height is not latest+1"
    if previous_hash != head_hash:
        return None, "previous_hash mismatch"
    ok_prop, prop_err = _verify_proposal_integrity(
        payload,
        height=height,
        block_hash=block_hash,
        previous_hash=previous_hash,
        prev_qsm_digest=prev_qsm_digest,
    )
    if ok_prop:
        ok_prop, prop_err = _verify_transactions(payload)
    if not ok_prop:
        return None, prop_err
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
            "handshake_version": HS_VERSION,
            "verifies_proposal_seals": REQUIRE_PROPOSAL_SEALS,
            "verifies_transactions": REQUIRE_PROPOSAL_TXS,
            "verifies_evm_signatures": decode_pqc_evm_tx is not None,
            "validator_set_source": _validator_set_source(),
            "pinned_validator_count": len(PINNED_VALIDATORS),
            "validators_url": VALIDATORS_URL or None,
            "trusts_proposal_validators": False,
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
            async with websockets.connect(url, open_timeout=8, max_size=16 * 1024 * 1024) as ws:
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
                print(f"[QCHAIN] p2p voter connected {url} ({WALLET_ALGO or 'dilithium'}, hs_v{HS_VERSION})")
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
