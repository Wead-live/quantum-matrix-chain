"""Automated verification suite for Quantum Matrix Chain (QMC)."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from quantum_chain.pqc import (  # noqa: E402
    EXPECTED_PK_BYTES_BY_ALGO,
    EXPECTED_SIG_BYTES_BY_ALGO,
    SUPPORTED_ALGORITHMS,
    generate_keypair,
    sign_message,
    verify_signature,
)
from quantum_blockchain.consensus import generate_quantum_proof, verify_quantum_proof  # noqa: E402
from quantum_blockchain.fees import calculate_fee  # noqa: E402
from quantum_blockchain.models import Block, Transaction  # noqa: E402
from quantum_blockchain.wallet import address_from_public_key, create_wallet  # noqa: E402
from sdk.qmc_evm_envelope import (  # noqa: E402
    ZeroEccViolationError,
    decode_pqc_evm_tx,
    sign_pqc_evm_tx,
    verify_pqc_evm_tx,
)
import qsm_header  # noqa: E402
import riemann_spectral  # noqa: E402
import spectral_epochs  # noqa: E402
import spectral_extract  # noqa: E402


ALL_SEVEN_SUITES = (
    "dilithium",
    "ml-dsa-65",
    "ml-dsa-87",
    "slh-dsa-128s",
    "slh-dsa",
    "dual-s",
    "dual",
)


@pytest.mark.parametrize("suite", ALL_SEVEN_SUITES)
def test_pqc_keygen_sign_verify_all_seven_suites(suite: str) -> None:
    """Every supported suite must keygen, derive 40-hex address, sign, verify, and reject tampering."""
    assert "falcon" not in SUPPORTED_ALGORITHMS
    with pytest.raises(ValueError, match="Unsupported algorithm"):
        generate_keypair("falcon")
    wallet = create_wallet(algorithm=suite)
    assert wallet["algorithm"] == suite
    assert len(wallet["address"]) == 40
    assert address_from_public_key(wallet["public_key"]) == wallet["address"]

    import base64

    pk_bytes = base64.b64decode(wallet["public_key"])
    assert len(pk_bytes) == EXPECTED_PK_BYTES_BY_ALGO[suite]

    msg = f"qmc-test-message-{suite}"
    signed = sign_message(msg, wallet["secret_key"], algorithm=suite)
    sig_bytes = base64.b64decode(signed["signature"])
    assert len(sig_bytes) == EXPECTED_SIG_BYTES_BY_ALGO[suite]

    res = verify_signature(msg, signed["signature"], wallet["public_key"], algorithm=suite)
    assert res["valid"] is True

    bad_msg = verify_signature(msg + "-tampered", signed["signature"], wallet["public_key"], algorithm=suite)
    assert bad_msg["valid"] is False

    other = generate_keypair(algorithm=suite)
    wrong_key = verify_signature(msg, signed["signature"], other["public_key"], algorithm=suite)
    assert wrong_key["valid"] is False


def test_wallet_suite_disambiguation_without_explicit_algorithm() -> None:
    """Ambiguous-length suites (slh-dsa-128s vs slh-dsa; dual-s vs dual) must sign via stored wallet suite or hint and fail closed if unknown."""
    import base64
    from quantum_blockchain.wallet import _HINT_LOCK, _SK_ALGO_HINTS, sign_transaction, verify_transaction_signature

    for suite, expected_sig_len in (
        ("slh-dsa-128s", 7856),
        ("slh-dsa", 17088),
        ("dual-s", 10276),
        ("dual", 19508),
    ):
        w = create_wallet(algorithm=suite)
        msg = f"wallet-dispatch-{suite}"
        # 1. Passing full wallet dict uses stored wallet["algorithm"]
        sig_from_wallet = sign_transaction(msg, w)
        assert len(base64.b64decode(sig_from_wallet)) == expected_sig_len
        assert verify_transaction_signature(msg, sig_from_wallet, w["public_key"]) is True

        # 2. Passing raw secret_key in the same process resolves via registered SHA-256 hint
        sig_from_sk = sign_transaction(msg, w["secret_key"])
        assert len(base64.b64decode(sig_from_sk)) == expected_sig_len
        assert verify_transaction_signature(msg, sig_from_sk, w["public_key"]) is True

    # 3. Unknown/cleared hint for 64-byte or 2624-byte secret key must fail closed rather than mis-signing
    raw_slh_sk = base64.b64encode(b"\x11" * 64).decode("utf-8")
    raw_dual_sk = base64.b64encode(b"\x22" * 2624).decode("utf-8")
    with _HINT_LOCK:
        _SK_ALGO_HINTS.clear()
    with pytest.raises(ValueError, match="Ambiguous"):
        sign_transaction("msg", raw_slh_sk)
    with pytest.raises(ValueError, match="Ambiguous"):
        sign_transaction("msg", raw_dual_sk)


def test_witness_anti_spam_fee_rules() -> None:
    """Witnesses <= 4,000 B pay flat 0.001 QWD; larger witnesses pay 1e-6 QWD per extra byte."""
    import base64

    small_tx = Transaction(
        tx_id="0" * 64,
        sender="a" * 40,
        recipient="b" * 40,
        value=1.0,
        data="",
        timestamp=0.0,
        nonce=0,
        public_key=base64.b64encode(b"\x01" * 1312).decode("utf-8"),
        signature=base64.b64encode(b"\x02" * 2420).decode("utf-8"),
        tx_type="transfer",
        chain_id=7771,
    )
    assert abs(calculate_fee(small_tx) - 0.001) < 1e-9

    slh_tx = Transaction(
        tx_id="0" * 64,
        sender="a" * 40,
        recipient="b" * 40,
        value=1.0,
        data="",
        timestamp=0.0,
        nonce=0,
        public_key=base64.b64encode(b"\x01" * 32).decode("utf-8"),
        signature=base64.b64encode(b"\x02" * 7856).decode("utf-8"),
        tx_type="transfer",
        chain_id=7771,
    )
    # 32 + 7856 = 7888 B -> 3888 excess bytes * 1e-6 = 0.003888 + 0.001 base = 0.004888 QWD
    assert abs(calculate_fee(slh_tx) - 0.004888) < 1e-9


def test_qsm_header_and_synthetic_post_485034_block_verification() -> None:
    """Verify QSM 4x4 header self-check and full post-485034 deterministic spectral + header verification."""
    sc = qsm_header.self_check()
    assert sc["ok"] is True

    wallet = create_wallet(algorithm="dilithium")
    seed = "a1b2c3d4e5f60718293a4b5c6d7e8f90" * 2
    proof = generate_quantum_proof(seed, shots=1000, use_hardware=False)
    proof["qsm_header"] = qsm_header.attach_qsm_header(
        height=500000,
        merkle_root="1" * 64,
        state_root="2" * 64,
        previous_digest="0" * 64,
        validators=[wallet["address"]],
        spectral_bind=proof["spectral"]["qsm_bind"],
        extract_bind=proof["extraction"]["qsm_bind"],
        chain_id=7771,
        secret_key=wallet["secret_key"],
    )

    ok, msg = verify_quantum_proof(seed, proof, height=500000)
    assert ok is True, msg

    blk = Block(
        height=500000,
        previous_hash="0" * 64,
        timestamp=1700000000.0,
        transactions=[],
        validator=wallet["address"],
        quantum_seed=seed,
        quantum_proof=proof,
        merkle_root="1" * 64,
        state_root="2" * 64,
    )
    ok_h, msg_h = qsm_header.verify_qsm_header_on_block(
        blk,
        public_key=wallet["public_key"],
        expected_validators=[wallet["address"]],
        chain_id=7771,
        previous_digest="0" * 64,
    )
    assert ok_h is True, msg_h

    # Tamper proof bind -> verification must fail closed
    tampered = json.loads(json.dumps(proof))
    tampered["spectral"]["qsm_bind"] = "f" * 64
    ok_bad, _ = verify_quantum_proof(seed, tampered, height=500000)
    assert ok_bad is False


def test_provenance_receipt_roundtrip_and_tamper(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """SLH-DSA-128s + GUE provenance receipts must verify cleanly and fail closed on tampering."""
    monkeypatch.setenv("QMC_DATA_DIR", str(tmp_path))
    import importlib
    import quantum_provenance

    importlib.reload(quantum_provenance)
    payload = {"sample": "BRCA1", "score": 0.99}
    receipt = quantum_provenance.build_provenance_receipt("qa-suite", "test-op", payload)
    res = quantum_provenance.verify_provenance_receipt(receipt, payload=payload)
    assert res["valid"] is True

    bad_res = quantum_provenance.verify_provenance_receipt(receipt, payload={"sample": "BRCA2", "score": 0.99})
    assert bad_res["valid"] is False


def test_chain_module_imports_cleanly() -> None:
    """Ensure QuantumChain and VM/Bridge modules all import with zero missing local modules."""
    from quantum_blockchain.chain import QuantumChain  # noqa: F401
    from quantum_blockchain.bridge import BridgeService  # noqa: F401
    from quantum_blockchain.vm import QuantumVM  # noqa: F401


@pytest.mark.parametrize("suite", ["dilithium", "slh-dsa-128s", "dual-s"])
def test_voter_cli_init_key(tmp_path: Path, suite: str) -> None:
    """run_qchain_voter.py --init-key must succeed without missing packages (e.g., requests)."""
    out_file = tmp_path / f"voter_{suite}.json"
    proc = subprocess.run(
        [
            sys.executable,
            str(ROOT / "run_qchain_voter.py"),
            "--init-key",
            "--suite",
            suite,
            "--out",
            str(out_file),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stderr: {proc.stderr}\nstdout: {proc.stdout}"
    data = json.loads(proc.stdout)
    assert data["success"] is True
    assert data["algorithm"] == suite
    assert out_file.is_file()


def test_live_mainnet_block_verification() -> None:
    """Fetch a real Mainnet (7771) block and verify all cryptographic & spectral seals locally."""
    if os.getenv("QMC_LIVE_TEST", "0") != "1":
        pytest.skip("Set QMC_LIVE_TEST=1 to run live mainnet block verification")

    import requests

    latest_resp = requests.get("https://wead.live/api/qchain/block/latest", timeout=15)
    latest_resp.raise_for_status()
    block_dict = latest_resp.json()["block"]
    height = int(block_dict["height"])
    assert height >= 485034

    # Verify spectral + GUE + C_s/K(t) extraction + QSM header presence + epoch labels
    ok, msg = verify_quantum_proof(
        block_dict["quantum_seed"],
        block_dict["quantum_proof"],
        height=height,
    )
    assert ok is True, f"Live block #{height} verify_quantum_proof failed: {msg}"

    # Verify QSM 4x4 header matrix + ML-DSA-44 signature against the validator public key & previous block
    prev_resp = requests.get(f"https://wead.live/api/qchain/block/{height - 1}", timeout=15)
    prev_resp.raise_for_status()
    prev_dict = prev_resp.json()["block"]

    val_resp = requests.get("https://wead.live/api/qchain/validators", timeout=15)
    val_resp.raise_for_status()
    validators = val_resp.json()["validators"]
    val_map = {str(v["address"]).lower(): str(v["public_key"]) for v in validators}

    block_obj = Block(
        height=height,
        previous_hash=block_dict["previous_hash"],
        timestamp=float(block_dict["timestamp"]),
        transactions=[],
        validator=block_dict["validator"],
        quantum_seed=block_dict["quantum_seed"],
        quantum_proof=block_dict["quantum_proof"],
        signature=str(block_dict.get("signature", "")),
        hash=str(block_dict.get("hash", "")),
        gas_used=int(block_dict.get("gas_used", 0)),
        merkle_root=str(block_dict.get("merkle_root", "")),
        state_root=str(block_dict.get("state_root", "")),
    )
    prev_obj = Block(
        height=int(prev_dict["height"]),
        previous_hash=prev_dict["previous_hash"],
        timestamp=float(prev_dict["timestamp"]),
        transactions=[],
        validator=prev_dict["validator"],
        quantum_seed=prev_dict["quantum_seed"],
        quantum_proof=prev_dict["quantum_proof"],
        hash=str(prev_dict.get("hash", "")),
    )

    seal = block_dict["quantum_proof"]["qsm_header"]
    expected_vals = seal.get("validators") or sorted(val_map.keys())
    proposer_pk = val_map[str(block_dict["validator"]).lower()]
    ok_h, msg_h = qsm_header.verify_qsm_header_on_block(
        block_obj,
        public_key=proposer_pk,
        expected_validators=expected_vals,
        chain_id=int(seal.get("chain_id", 7771)),
        previous_digest=qsm_header.previous_digest_from_block(prev_obj),
    )
    assert ok_h is True, f"Live block #{height} QSM header failed: {msg_h}"


@pytest.mark.parametrize("suite", ["dilithium", "slh-dsa-128s", "dual-s"])
def test_type71_evm_envelope_roundtrip_and_zero_ecc_reject(suite: str) -> None:
    """Type 0x71 PQC EVM envelopes verify across PQC suites and reject secp256k1 fail-closed."""
    w = create_wallet(algorithm=suite)
    raw = sign_pqc_evm_tx(
        chain_id=7771,
        nonce=7,
        gas_price_wei=1_000_000_000,
        gas_limit=250_000,
        to_address="0x" + ("11" * 20),
        value_wei=10**18,
        data=b"\x06\x66\x1a\xbd",
        algorithm=suite,
        public_key_b64=w["public_key"],
        secret_key_b64=w["secret_key"],
    )
    assert raw[0] == 0x71
    dec = decode_pqc_evm_tx(raw)
    assert dec.sender == w["address"]
    ok, msg = verify_pqc_evm_tx(dec)
    assert ok is True, msg

    # Tampered last byte must fail verification
    tampered = raw[:-1] + bytes([raw[-1] ^ 0xFF])
    dec_bad = decode_pqc_evm_tx(tampered)
    ok_bad, _ = verify_pqc_evm_tx(dec_bad)
    assert ok_bad is False

    # Classical EIP-1559 (0x02) or legacy secp256k1 envelopes must fail closed
    with pytest.raises(ZeroEccViolationError):
        decode_pqc_evm_tx(b"\x02\xc0")


def test_live_evm_rpc_zero_ecc_enforcement() -> None:
    """Verify live Mainnet (7771) and Testnet (7772) Zero-ECC EVM JSON-RPC endpoints."""
    if os.getenv("QMC_LIVE_TEST", "0") != "1":
        pytest.skip("Set QMC_LIVE_TEST=1 to run live EVM RPC checks")

    import requests

    for url, expected_cid_hex in [
        ("https://wead.live/rpc", "0x1e5b"),
        ("https://wead.live/rpc-testnet", "0x1e5c"),
    ]:
        batch = [
            {"jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": []},
            {"jsonrpc": "2.0", "id": 2, "method": "qmc_getEvmInfo", "params": []},
            {"jsonrpc": "2.0", "id": 3, "method": "eth_sendRawTransaction", "params": ["0x02c0"]},
        ]
        r = requests.post(url, json=batch, timeout=15)
        r.raise_for_status()
        items = r.json()
        assert len(items) == 3
        assert items[0]["result"] == expected_cid_hex
        info = items[1]["result"]
        assert info["evm_active"] is True
        assert info["zero_ecc_strict"] is True
        assert info["ecrecover_disabled"] is True
        assert items[2]["error"]["code"] == -32003


def test_p2p_handshake_v2_replay_and_skew_rejected() -> None:
    """P2P handshake v2 requires fresh timestamp + unique nonce and rejects replays & legacy v1."""
    import time
    from quantum_blockchain.p2p.auth import (
        HS_VERSION,
        build_handshake_payload,
        reset_replay_cache,
        verify_handshake_payload,
    )

    assert HS_VERSION == 2
    reset_replay_cache()
    w = create_wallet(algorithm="dilithium")

    hs = build_handshake_payload(
        chain_id=7771,
        node_id="voter-replay-test",
        height=596900,
        role="voter",
        address=w["address"],
        public_key=w["public_key"],
        secret_key=w["secret_key"],
        algorithm="dilithium",
    )
    ok1, err1, info1 = verify_handshake_payload(hs, "voter-replay-test", 7771)
    assert ok1 is True, err1
    assert info1["hs_version"] == "2"

    # Replaying the exact captured handshake must fail closed
    ok_replay, err_replay, _ = verify_handshake_payload(hs, "voter-replay-test", 7771)
    assert ok_replay is False
    assert "replayed" in err_replay

    # Stale timestamp outside skew window must fail closed
    stale = build_handshake_payload(
        chain_id=7771,
        node_id="voter-replay-test",
        height=596900,
        role="voter",
        address=w["address"],
        public_key=w["public_key"],
        secret_key=w["secret_key"],
        algorithm="dilithium",
        ts=int(time.time()) - 600,
    )
    ok_stale, err_stale, _ = verify_handshake_payload(stale, "voter-replay-test", 7771)
    assert ok_stale is False
    assert "skew" in err_stale

    # Legacy v1 handshake without fresh nonce must fail closed by default
    legacy = dict(hs, hs_version=1)
    ok_legacy, err_legacy, _ = verify_handshake_payload(legacy, "voter-replay-test", 7771)
    assert ok_legacy is False
    assert "v2" in err_legacy


def test_voter_proposal_seal_verification_rejects_tampering(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """run_qchain_voter.py must verify block hash, spectral/extraction binds, and QSM header before signing."""
    import copy
    import importlib.util
    import time
    from quantum_blockchain.consensus import generate_quantum_proof
    from quantum_blockchain.models import compute_block_hash

    proposer = create_wallet(algorithm="dilithium")
    voter = create_wallet(algorithm="slh-dsa-128s")
    wallet_file = tmp_path / "voter.json"
    wallet_file.write_text(json.dumps(voter), encoding="utf-8")

    monkeypatch.setenv("QCHAIN_VOTER_WALLET_FILE", str(wallet_file))
    monkeypatch.setenv("QCHAIN_VERIFY_HEAD_URL", "http://127.0.0.1:1/unused")
    monkeypatch.setenv("QCHAIN_VALIDATOR_SET", f"{proposer['address']},{voter['address']}")
    monkeypatch.setenv("QCHAIN_ID", "7771")
    monkeypatch.setenv("QCHAIN_VOTER_REQUIRE_SEALS", "1")

    spec = importlib.util.spec_from_file_location("qmc_voter_test_mod", str(ROOT / "run_qchain_voter.py"))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    seed = "ab" * 32
    height = 597000
    prev_hash = "11" * 32
    prev_digest = "22" * 32
    merkle_root = "33" * 32
    ts = float(int(time.time()))
    proof = generate_quantum_proof(seed, shots=1000, use_hardware=False)
    proof["qsm_header"] = qsm_header.attach_qsm_header(
        height=height,
        merkle_root=merkle_root,
        state_root="",
        previous_digest=prev_digest,
        validators=[proposer["address"], voter["address"]],
        spectral_bind=str(proof["spectral"]["qsm_bind"]),
        extract_bind=str(proof["extraction"]["qsm_bind"]),
        chain_id=7771,
        secret_key=proposer["secret_key"],
    )
    bhash = compute_block_hash(
        height=height,
        timestamp=ts,
        previous_hash=prev_hash,
        merkle_root=merkle_root,
        quantum_seed=seed,
        quantum_proof=proof,
        validator=proposer["address"],
        total_fees=0.0,
        gas_used=0,
        state_root="",
    )
    proposal = {
        "hash": bhash,
        "height": height,
        "previous_hash": prev_hash,
        "chain_id": 7771,
        "validator": proposer["address"],
        "validator_public_key": proposer["public_key"],
        "timestamp": ts,
        "merkle_root": merkle_root,
        "state_root": "",
        "total_fees": 0.0,
        "gas_used": 0,
        "tx_count": 0,
        "quantum_seed": seed,
        "quantum_proof": proof,
    }

    ok, msg = mod._verify_proposal_integrity(proposal, height, bhash, prev_hash, prev_digest)
    assert ok is True, msg

    # 1. Missing quantum_proof must fail
    no_proof = dict(proposal)
    no_proof.pop("quantum_proof")
    ok_np, _ = mod._verify_proposal_integrity(no_proof, height, bhash, prev_hash, prev_digest)
    assert ok_np is False

    # 2. Tampered spectral bind must fail
    bad_spec = copy.deepcopy(proposal)
    bad_spec["quantum_proof"]["spectral"]["qsm_bind"] = "00" * 32
    ok_bs, _ = mod._verify_proposal_integrity(bad_spec, height, bhash, prev_hash, prev_digest)
    assert ok_bs is False

    # 3. Tampered block hash must fail
    ok_bh, _ = mod._verify_proposal_integrity(proposal, height, "ff" * 32, prev_hash, prev_digest)
    assert ok_bh is False

    # 4. Wrong proposer public key must fail
    bad_pk = copy.deepcopy(proposal)
    bad_pk["validator_public_key"] = voter["public_key"]
    ok_pk, _ = mod._verify_proposal_integrity(bad_pk, height, bhash, prev_hash, prev_digest)
    assert ok_pk is False

    # 5. Spoofed proposer injecting itself into qsm_header.validators must fail (never trust proposal validator list)
    attacker = create_wallet(algorithm="dilithium")
    atk_proof = generate_quantum_proof(seed, shots=1000, use_hardware=False)
    atk_proof["qsm_header"] = qsm_header.attach_qsm_header(
        height=height,
        merkle_root=merkle_root,
        state_root="",
        previous_digest=prev_digest,
        validators=[proposer["address"], voter["address"], attacker["address"]],
        spectral_bind=str(atk_proof["spectral"]["qsm_bind"]),
        extract_bind=str(atk_proof["extraction"]["qsm_bind"]),
        chain_id=7771,
        secret_key=attacker["secret_key"],
    )
    atk_hash = compute_block_hash(
        height=height,
        timestamp=ts,
        previous_hash=prev_hash,
        merkle_root=merkle_root,
        quantum_seed=seed,
        quantum_proof=atk_proof,
        validator=attacker["address"],
        total_fees=0.0,
        gas_used=0,
        state_root="",
    )
    atk_prop = dict(
        proposal,
        hash=atk_hash,
        validator=attacker["address"],
        validator_public_key=attacker["public_key"],
        quantum_proof=atk_proof,
    )
    ok_atk, msg_atk = mod._verify_proposal_integrity(atk_prop, height, atk_hash, prev_hash, prev_digest)
    assert ok_atk is False
    assert "not in authoritative staked validator set" in msg_atk


def test_zero_ecc_reject_messages_name_exact_eip_types() -> None:
    """decode_pqc_evm_tx must name EIP-2930/1559/4844/7702 accurately instead of legacy/0x02."""
    from sdk.qmc_evm_envelope import ZeroEccViolationError, decode_pqc_evm_tx

    cases = [
        (b"\x01\xf8\x00", "EIP-2930 (0x01)"),
        (b"\x02\xf8\x00", "EIP-1559 (0x02)"),
        (b"\x03\xf8\x00", "EIP-4844 (0x03)"),
        (b"\x04\xf8\x00", "EIP-7702 (0x04)"),
        (b"\xf8\x00", "legacy secp256k1"),
    ]
    for raw, expected in cases:
        with pytest.raises(ZeroEccViolationError) as exc_info:
            decode_pqc_evm_tx(raw)
        err = str(exc_info.value)
        assert expected in err, f"Expected {expected!r} in {err!r}"
        assert "legacy/0x" not in err
