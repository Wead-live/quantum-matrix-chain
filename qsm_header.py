"""QSM header bind — Phase C (WEAD_QMC_PHASE_C_QSM_V1).

Canonical 4x4 matrix of one epoch:
  row 0  tx roots (merkle + state)
  row 1  validator set + chain id
  row 2  spectral commitment (GUE bind + extract bind)
  row 3  previous digest + height

One SHA-256 digest of that matrix. Header Dilithium is a single
ML-DSA-44 (FIPS 204) signature over that digest. Votes still sign
the block hash. This module does not change compute_block_hash and
does not retune ML-DSA noise.

Canonical domain-separation labels for QSM 4x4 header digest verification.
"""

from __future__ import annotations

import hashlib
import json
import time
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

PARAMETER_SET = "ML-DSA-44"
FIPS = "FIPS 204"
# v1: comma-joined validator row, str(value or "") field bytes.
# v2 (2 Sep 2026): length-prefixed parts (no join ambiguity), height 0 kept.
# Blocks carry their own "v"; the verifier re-encodes with that version.
SEAL_VERSION = 2
SUPPORTED_SEAL_VERSIONS = (1, 2)

# Canonical domain-separation labels for QSM 4x4 header digest computation.
_L_TX = b"\x01qsm.h.tx.v1"
_L_VAL = b"\x01qsm.h.val.v1"
_L_SP = b"\x01qsm.h.sp.v1"
_L_PR = b"\x01qsm.h.pr.v1"

_PUBLIC_BINDS = (
    "merkle_root",
    "validator_set",
    "spectral_commitment",
    "previous_digest",
)


def _b(value: object) -> bytes:
    return str(value or "").encode("utf-8")


def _canon_validators(validators: Iterable[str]) -> List[str]:
    return sorted({str(item).strip().lower() for item in validators if str(item).strip()})


def _limbs(data: bytes) -> List[int]:
    digest = hashlib.sha256(data).digest()
    return [int.from_bytes(digest[i : i + 8], "big") for i in range(0, 32, 8)]


def _row(label: bytes, *parts: bytes) -> List[int]:
    return _limbs(label + b"\x1f" + b"\x1f".join(parts))


def _b2(value: object) -> bytes:
    """v2 field bytes: None -> empty, but 0 stays "0"."""
    return b"" if value is None else str(value).encode("utf-8")


def _row2(label: bytes, *parts: bytes) -> List[int]:
    """v2 row: every part is length-prefixed, so no separator collision."""
    body = b"".join(len(p).to_bytes(4, "big") + p for p in parts)
    return _limbs(label + b"\x02" + len(parts).to_bytes(2, "big") + body)


def encode_epoch_matrix(
    *,
    height: int,
    merkle_root: str,
    state_root: str,
    previous_digest: str,
    validators: Sequence[str],
    spectral_bind: str,
    extract_bind: str,
    chain_id: int,
    version: int = SEAL_VERSION,
) -> List[List[int]]:
    addrs = _canon_validators(validators)
    if int(version) == 1:
        return [
            _row(_L_TX, _b(merkle_root), _b(state_root)),
            _row(_L_VAL, _b(",".join(addrs)), _b(int(chain_id))),
            _row(_L_SP, _b(spectral_bind), _b(extract_bind)),
            _row(_L_PR, _b(previous_digest), _b(int(height))),
        ]
    if int(version) != 2:
        raise ValueError("unsupported QSM header version")
    return [
        _row2(_L_TX, _b2(merkle_root), _b2(state_root)),
        _row2(_L_VAL, *[_b2(a) for a in addrs], _b2(int(chain_id))),
        _row2(_L_SP, _b2(spectral_bind), _b2(extract_bind)),
        _row2(_L_PR, _b2(previous_digest), _b2(int(height))),
    ]


def compute_qsm_header_digest(matrix: Sequence[Sequence[int]]) -> str:
    raw = json.dumps(matrix, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _require_mldsa44() -> None:
    from quantum_chain import pqc as _pqc

    mod = getattr(_pqc, "_dilithium", None)
    name = str(getattr(mod, "__name__", "") or "")
    if "ml_dsa_44" not in name:
        raise RuntimeError("QSM header requires ML-DSA-44 (FIPS 204); parameter set unchanged")


def attach_qsm_header(
    *,
    height: int,
    merkle_root: str,
    state_root: str,
    previous_digest: str,
    validators: Sequence[str],
    spectral_bind: str,
    extract_bind: str,
    chain_id: int,
    secret_key: str,
    version: int = SEAL_VERSION,
) -> Dict[str, Any]:
    """Build the public seal and sign the digest. secret_key is not stored."""
    _require_mldsa44()
    t0 = time.perf_counter()
    addrs = _canon_validators(validators)
    matrix = encode_epoch_matrix(
        height=int(height),
        merkle_root=str(merkle_root or ""),
        state_root=str(state_root or ""),
        previous_digest=str(previous_digest or ""),
        validators=addrs,
        spectral_bind=str(spectral_bind or ""),
        extract_bind=str(extract_bind or ""),
        chain_id=int(chain_id),
        version=int(version),
    )
    digest = compute_qsm_header_digest(matrix)
    encode_ms = (time.perf_counter() - t0) * 1000.0
    from quantum_blockchain.wallet import sign_transaction

    t1 = time.perf_counter()
    signature = sign_transaction(digest, secret_key)
    sign_ms = (time.perf_counter() - t1) * 1000.0
    return {
        "v": int(version),
        "alg": PARAMETER_SET,
        "fips": FIPS,
        "digest": digest,
        "matrix": matrix,
        "height": int(height),
        "chain_id": int(chain_id),
        "merkle_root": str(merkle_root or ""),
        "state_root": str(state_root or ""),
        "previous_digest": str(previous_digest or ""),
        "validators": addrs,
        "spectral_bind": str(spectral_bind or ""),
        "extract_bind": str(extract_bind or ""),
        "signature": signature,
        "encode_ms": round(encode_ms, 4),
        "sign_ms": round(sign_ms, 4),
    }


def previous_digest_from_block(previous_block: object) -> str:
    if previous_block is None:
        return "0" * 64
    proof = getattr(previous_block, "quantum_proof", None) or {}
    if isinstance(proof, dict):
        seal = proof.get("qsm_header") or {}
        if isinstance(seal, dict):
            digest = str(seal.get("digest") or "").strip()
            if len(digest) == 64:
                return digest
    return str(getattr(previous_block, "hash", "") or "") or ("0" * 64)


def _seal_fields_match(
    seal: Dict[str, Any],
    *,
    height: int,
    merkle_root: str,
    state_root: str,
    previous_digest: str,
    validators: Sequence[str],
    spectral_bind: str,
    extract_bind: str,
    chain_id: int,
) -> Tuple[bool, str]:
    if int(seal.get("v") or 0) not in SUPPORTED_SEAL_VERSIONS:
        return False, "QSM header version mismatch"
    if str(seal.get("alg") or "") != PARAMETER_SET:
        return False, "QSM header algorithm mismatch"
    if str(seal.get("fips") or "") != FIPS:
        return False, "QSM header FIPS mismatch"
    if int(seal.get("height") or -1) != int(height):
        return False, "QSM header height mismatch"
    if int(seal.get("chain_id") or 0) != int(chain_id):
        return False, "QSM header chain id mismatch"
    if str(seal.get("merkle_root") or "") != str(merkle_root or ""):
        return False, "QSM header merkle mismatch"
    if str(seal.get("state_root") or "") != str(state_root or ""):
        return False, "QSM header state-root mismatch"
    if str(seal.get("previous_digest") or "") != str(previous_digest or ""):
        return False, "QSM header previous-digest mismatch"
    if _canon_validators(seal.get("validators") or []) != _canon_validators(validators):
        return False, "QSM header validator-set mismatch"
    if str(seal.get("spectral_bind") or "") != str(spectral_bind or ""):
        return False, "QSM header spectral-bind mismatch"
    if str(seal.get("extract_bind") or "") != str(extract_bind or ""):
        return False, "QSM header extract-bind mismatch"
    return True, "ok"


def verify_qsm_header_seal(
    seal: object,
    *,
    height: int,
    merkle_root: str,
    state_root: str,
    previous_digest: str,
    validators: Sequence[str],
    spectral_bind: str,
    extract_bind: str,
    chain_id: int,
    public_key: str,
) -> Tuple[bool, str]:
    if not isinstance(seal, dict) or not seal:
        return False, "missing QSM header bind"
    ok, msg = _seal_fields_match(
        seal,
        height=height,
        merkle_root=merkle_root,
        state_root=state_root,
        previous_digest=previous_digest,
        validators=validators,
        spectral_bind=spectral_bind,
        extract_bind=extract_bind,
        chain_id=chain_id,
    )
    if not ok:
        return False, msg
    addrs = _canon_validators(validators)
    expected_matrix = encode_epoch_matrix(
        height=int(height),
        merkle_root=str(merkle_root or ""),
        state_root=str(state_root or ""),
        previous_digest=str(previous_digest or ""),
        validators=addrs,
        spectral_bind=str(spectral_bind or ""),
        extract_bind=str(extract_bind or ""),
        chain_id=int(chain_id),
        version=int(seal.get("v") or 0),
    )
    expected_digest = compute_qsm_header_digest(expected_matrix)
    if seal.get("matrix") != expected_matrix:
        return False, "QSM header matrix mismatch"
    if str(seal.get("digest") or "") != expected_digest:
        return False, "QSM header digest mismatch"
    signature = str(seal.get("signature") or "")
    if not signature or not public_key:
        return False, "QSM header signature missing"
    from quantum_blockchain.wallet import verify_transaction_signature

    if not verify_transaction_signature(expected_digest, signature, public_key):
        return False, "QSM header Dilithium invalid"
    return True, "QSM header ML-DSA-44 verified"


def verify_qsm_header_on_block(
    block: object,
    *,
    public_key: str,
    expected_validators: Sequence[str],
    chain_id: int,
    previous_digest: str,
) -> Tuple[bool, str]:
    proof = getattr(block, "quantum_proof", None) or {}
    if not isinstance(proof, dict):
        return False, "missing QSM header bind"
    spectral = proof.get("spectral") if isinstance(proof.get("spectral"), dict) else {}
    extraction = proof.get("extraction") if isinstance(proof.get("extraction"), dict) else {}
    return verify_qsm_header_seal(
        proof.get("qsm_header"),
        height=int(getattr(block, "height", -1)),
        merkle_root=str(getattr(block, "merkle_root", "") or ""),
        state_root=str(getattr(block, "state_root", "") or ""),
        previous_digest=str(previous_digest or ""),
        validators=expected_validators,
        spectral_bind=str(spectral.get("qsm_bind") or ""),
        extract_bind=str(extraction.get("qsm_bind") or ""),
        chain_id=int(chain_id),
        public_key=public_key,
    )


def qsm_header_present(proof: object) -> Tuple[bool, str]:
    if not isinstance(proof, dict):
        return False, "missing QSM header bind"
    seal = proof.get("qsm_header")
    if not isinstance(seal, dict) or not seal:
        return False, "missing QSM header bind"
    if str(seal.get("alg") or "") != PARAMETER_SET:
        return False, "QSM header algorithm mismatch"
    digest = str(seal.get("digest") or "")
    signature = str(seal.get("signature") or "")
    if len(digest) != 64 or not signature:
        return False, "QSM header incomplete"
    return True, "QSM header present"


def public_status(latest: Optional[object] = None) -> Dict[str, Any]:
    """Public honesty block — no domain labels, no keys."""
    out: Dict[str, Any] = {
        "live": True,
        "alg": PARAMETER_SET,
        "fips": FIPS,
        "binds": list(_PUBLIC_BINDS),
        "version": SEAL_VERSION,
        "supported_versions": list(SUPPORTED_SEAL_VERSIONS),
        "note": (
            "Header Dilithium is one ML-DSA-44 over the QSM matrix digest. "
            "Votes still sign the block hash. FIPS 204 parameter set unchanged."
        ),
    }
    if latest is not None:
        proof = getattr(latest, "quantum_proof", None) or {}
        seal = proof.get("qsm_header") if isinstance(proof, dict) else None
        if isinstance(seal, dict):
            out["latest"] = {
                "height": seal.get("height"),
                "digest": seal.get("digest"),
                "encode_ms": seal.get("encode_ms"),
                "sign_ms": seal.get("sign_ms"),
            }
    return out


def benchmark_qsm_header(rounds: int = 8) -> Dict[str, Any]:
    """Throwaway keypair timing. Does not use the producer key."""
    _require_mldsa44()
    from quantum_blockchain.wallet import create_wallet

    wallet = create_wallet()
    sign_ms: List[float] = []
    verify_ms: List[float] = []
    fields = dict(
        height=1,
        merkle_root="ab" * 32,
        state_root="",
        previous_digest="cd" * 32,
        validators=["aa" * 20, "bb" * 20],
        spectral_bind="11" * 32,
        extract_bind="22" * 32,
        chain_id=7771,
    )
    last = None
    for _ in range(max(1, int(rounds))):
        t0 = time.perf_counter()
        last = attach_qsm_header(secret_key=str(wallet["secret_key"]), **fields)
        sign_ms.append((time.perf_counter() - t0) * 1000.0)
        t1 = time.perf_counter()
        ok, _msg = verify_qsm_header_seal(
            last,
            public_key=str(wallet["public_key"]),
            **fields,
        )
        verify_ms.append((time.perf_counter() - t1) * 1000.0)
        if not ok:
            raise RuntimeError("QSM header self-benchmark verify failed")
    return {
        "alg": PARAMETER_SET,
        "fips": FIPS,
        "rounds": len(sign_ms),
        "attach_ms_mean": round(sum(sign_ms) / len(sign_ms), 4),
        "verify_ms_mean": round(sum(verify_ms) / len(verify_ms), 4),
        "digest": last["digest"] if last else "",
    }


def self_check() -> Dict[str, Any]:
    _require_mldsa44()
    from quantum_blockchain.wallet import create_wallet

    wallet = create_wallet()
    fields = dict(
        height=42,
        merkle_root="ee" * 32,
        state_root="00" * 32,
        previous_digest="ff" * 32,
        validators=["57bdc478650195830c4dde0b8bf41844cea6e089", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"],
        spectral_bind="33" * 32,
        extract_bind="44" * 32,
        chain_id=7771,
    )
    seal = attach_qsm_header(secret_key=str(wallet["secret_key"]), **fields)
    ok, msg = verify_qsm_header_seal(
        seal, public_key=str(wallet["public_key"]), **fields
    )
    tampered = dict(seal)
    tampered["digest"] = "00" * 32
    bad_ok, _bad_msg = verify_qsm_header_seal(
        tampered, public_key=str(wallet["public_key"]), **fields
    )
    swapped = dict(fields)
    swapped["merkle_root"] = fields["previous_digest"]
    swap_ok, _ = verify_qsm_header_seal(
        seal, public_key=str(wallet["public_key"]), **swapped
    )
    # Legacy v1 seals (heights 484940..) must still verify.
    seal_v1 = attach_qsm_header(secret_key=str(wallet["secret_key"]), version=1, **fields)
    v1_ok, _ = verify_qsm_header_seal(seal_v1, public_key=str(wallet["public_key"]), **fields)
    # v2 has no validator-join collision: ["a,b"] and ["a","b"] differ.
    base = dict(fields)
    m_joined = encode_epoch_matrix(**{**base, "validators": ["aa" * 20 + "," + "bb" * 20]})
    m_split = encode_epoch_matrix(**{**base, "validators": ["aa" * 20, "bb" * 20]})
    no_collision = m_joined != m_split
    return {
        "ok": (
            bool(ok)
            and (not bad_ok)
            and (not swap_ok)
            and v1_ok
            and no_collision
            and seal.get("alg") == PARAMETER_SET
        ),
        "verify": msg,
        "tamper_rejected": (not bad_ok),
        "field_swap_rejected": (not swap_ok),
        "v1_legacy_verifies": v1_ok,
        "v2_no_join_collision": no_collision,
        "v": seal.get("v"),
        "alg": seal.get("alg"),
        "fips": seal.get("fips"),
        "encode_ms": seal.get("encode_ms"),
        "sign_ms": seal.get("sign_ms"),
        "digest": seal.get("digest"),
    }
