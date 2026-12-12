"""Standalone EIP-2718 Type 0x71 Post-Quantum EVM Transaction Envelope SDK.

Client-side / verifier SDK for signing and validating QMC Zero-ECC EVM transactions
with any of QMC's 7 NIST FIPS 204/205 + Dual-PQC suites. Rejects classical secp256k1
transaction envelopes (0x00 / 0x01 / 0x02) fail-closed.
"""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass
from typing import Dict, Optional, Tuple

import rlp

from quantum_chain.pqc import (
    EXPECTED_PK_BYTES_BY_ALGO,
    EXPECTED_SIG_BYTES_BY_ALGO,
    sign_message,
    verify_signature,
)

EVM_TX_TYPE = 0x71
QWD_WEI = 10**18
_SIG_DOMAIN = b"QMC_EVM_TX_V1"
MIN_BASE_FEE_WEI = 10**15  # 0.001 QWD floor
WITNESS_FREE_BYTES = 4000
WITNESS_FEE_PER_BYTE = 1e-6

SUITE_ID_TO_ALGO: Dict[int, str] = {
    1: "dilithium",      # NIST FIPS 204 ML-DSA-44
    2: "ml-dsa-65",      # NIST FIPS 204 ML-DSA-65
    3: "ml-dsa-87",      # NIST FIPS 204 ML-DSA-87
    4: "slh-dsa-128s",   # NIST FIPS 205 SLH-DSA-SHA2-128s
    5: "slh-dsa",        # NIST FIPS 205 SLH-DSA-SHA2-128f
    6: "dual-s",         # ML-DSA-44 + SLH-DSA-128s
    7: "dual",           # ML-DSA-44 + SLH-DSA-128f
}

ALGO_TO_SUITE_ID: Dict[str, int] = {
    "dilithium": 1,
    "ml-dsa-44": 1,
    "ml_dsa_44": 1,
    "ml-dsa-65": 2,
    "ml_dsa_65": 2,
    "ml-dsa-87": 3,
    "ml_dsa_87": 3,
    "slh-dsa-128s": 4,
    "slh_dsa_128s": 4,
    "slh-dsa-sha2-128s": 4,
    "slh-dsa": 5,
    "slh_dsa": 5,
    "slh-dsa-sha2-128f": 5,
    "dual-s": 6,
    "dual-pqc-s": 6,
    "dual": 7,
    "dual-pqc": 7,
}


class ZeroEccViolationError(ValueError):
    """Raised when a classical secp256k1 or non-PQC transaction is decoded."""


def _int_to_rlp_bytes(n: int) -> bytes:
    if n < 0:
        raise ValueError("negative integer in RLP")
    if n == 0:
        return b""
    return n.to_bytes((n.bit_length() + 7) // 8, "big")


def _rlp_bytes_to_int(b: bytes) -> int:
    if not b:
        return 0
    if len(b) > 1 and b[0] == 0:
        raise ValueError("non-canonical RLP integer leading zero")
    return int.from_bytes(b, "big")


def pqc_evm_witness_fee_wei(pk_len: int, sig_len: int) -> int:
    """Compute witness anti-spam surcharge in wei: 0.001 QWD floor + 1e-6 QWD/B above 4 KB."""
    excess = max(0, int(pk_len) + int(sig_len) - WITNESS_FREE_BYTES)
    surcharge_wei = int(round(excess * WITNESS_FEE_PER_BYTE * 10**6)) * (10**12)
    return max(MIN_BASE_FEE_WEI, MIN_BASE_FEE_WEI + surcharge_wei)


@dataclass
class PqcEvmTx:
    chain_id: int
    nonce: int
    gas_price_wei: int
    gas_limit: int
    to_address: str
    value_wei: int
    data: bytes
    pqc_suite_id: int
    public_key: bytes
    signature: bytes
    raw_bytes: bytes

    @property
    def algorithm(self) -> str:
        return SUITE_ID_TO_ALGO.get(self.pqc_suite_id, "")

    @property
    def sender(self) -> str:
        return hashlib.sha256(self.public_key).hexdigest()[:40]

    @property
    def tx_id(self) -> str:
        return hashlib.sha256(self.raw_bytes).hexdigest()

    @property
    def signing_hash(self) -> bytes:
        return signing_hash_pqc_evm_tx(
            chain_id=self.chain_id,
            nonce=self.nonce,
            gas_price_wei=self.gas_price_wei,
            gas_limit=self.gas_limit,
            to_bytes=bytes.fromhex(self.to_address) if self.to_address else b"",
            value_wei=self.value_wei,
            data=self.data,
            pqc_suite_id=self.pqc_suite_id,
        )

    @property
    def witness_fee_wei(self) -> int:
        return pqc_evm_witness_fee_wei(len(self.public_key), len(self.signature))


def signing_hash_pqc_evm_tx(
    chain_id: int,
    nonce: int,
    gas_price_wei: int,
    gas_limit: int,
    to_bytes: bytes,
    value_wei: int,
    data: bytes,
    pqc_suite_id: int,
) -> bytes:
    """Domain-separated SHA-256 digest over Type 0x71 unsigned fields."""
    unsigned_rlp = rlp.encode(
        [
            _int_to_rlp_bytes(chain_id),
            _int_to_rlp_bytes(nonce),
            _int_to_rlp_bytes(gas_price_wei),
            _int_to_rlp_bytes(gas_limit),
            to_bytes,
            _int_to_rlp_bytes(value_wei),
            data,
            _int_to_rlp_bytes(pqc_suite_id),
        ]
    )
    return hashlib.sha256(_SIG_DOMAIN + bytes([EVM_TX_TYPE]) + unsigned_rlp).digest()


def encode_pqc_evm_tx(
    chain_id: int,
    nonce: int,
    gas_price_wei: int,
    gas_limit: int,
    to_address: Optional[str],
    value_wei: int,
    data: bytes,
    pqc_suite_id: int,
    public_key: bytes,
    signature: bytes,
) -> bytes:
    clean_to = (to_address or "").strip().lower().removeprefix("0x")
    if clean_to:
        if len(clean_to) != 40:
            raise ValueError("to_address must be 20 bytes (40 hex chars)")
        to_bytes = bytes.fromhex(clean_to)
    else:
        to_bytes = b""

    if pqc_suite_id not in SUITE_ID_TO_ALGO:
        raise ValueError(f"Unsupported pqc_suite_id: {pqc_suite_id}")

    payload = rlp.encode(
        [
            _int_to_rlp_bytes(int(chain_id)),
            _int_to_rlp_bytes(int(nonce)),
            _int_to_rlp_bytes(int(gas_price_wei)),
            _int_to_rlp_bytes(int(gas_limit)),
            to_bytes,
            _int_to_rlp_bytes(int(value_wei)),
            bytes(data),
            _int_to_rlp_bytes(int(pqc_suite_id)),
            bytes(public_key),
            bytes(signature),
        ]
    )
    return bytes([EVM_TX_TYPE]) + payload


def sign_pqc_evm_tx(
    chain_id: int,
    nonce: int,
    gas_price_wei: int,
    gas_limit: int,
    to_address: Optional[str],
    value_wei: int,
    data: bytes,
    algorithm: str,
    public_key_b64: str,
    secret_key_b64: str,
) -> bytes:
    """Build and sign a canonical Type 0x71 raw transaction locally."""
    algo_norm = str(algorithm or "dilithium").strip().lower()
    suite_id = ALGO_TO_SUITE_ID.get(algo_norm)
    if not suite_id:
        raise ValueError(f"Unsupported PQC suite: {algorithm}")
    clean_to = (to_address or "").strip().lower().removeprefix("0x")
    to_bytes = bytes.fromhex(clean_to) if clean_to else b""
    sig_hash = signing_hash_pqc_evm_tx(
        chain_id=int(chain_id),
        nonce=int(nonce),
        gas_price_wei=int(gas_price_wei),
        gas_limit=int(gas_limit),
        to_bytes=to_bytes,
        value_wei=int(value_wei),
        data=bytes(data),
        pqc_suite_id=suite_id,
    )
    signed = sign_message(sig_hash.hex(), secret_key_b64, SUITE_ID_TO_ALGO[suite_id])
    pk_bytes = base64.b64decode(public_key_b64.encode("utf-8"))
    sig_bytes = base64.b64decode(str(signed["signature"]).encode("utf-8"))
    return encode_pqc_evm_tx(
        chain_id=int(chain_id),
        nonce=int(nonce),
        gas_price_wei=int(gas_price_wei),
        gas_limit=int(gas_limit),
        to_address=clean_to,
        value_wei=int(value_wei),
        data=bytes(data),
        pqc_suite_id=suite_id,
        public_key=pk_bytes,
        signature=sig_bytes,
    )


_CLASSICAL_TX_TYPES: Dict[int, str] = {
    0x01: "EIP-2930 (0x01)",
    0x02: "EIP-1559 (0x02)",
    0x03: "EIP-4844 (0x03)",
    0x04: "EIP-7702 (0x04)",
}


def _zero_ecc_reject_msg(first_byte: int) -> str:
    if first_byte in _CLASSICAL_TX_TYPES:
        kind = _CLASSICAL_TX_TYPES[first_byte]
    elif first_byte <= 0x7F:
        kind = f"EIP-2718 type 0x{first_byte:02x}"
    else:
        kind = "legacy secp256k1"
    return (
        f"QMC Zero-ECC Policy: classical secp256k1 transaction ({kind}) rejected. "
        "Sign using QMC Type 0x71 PQC envelope via qmc-signer-proxy or window.qmc."
    )


def decode_pqc_evm_tx(raw_bytes: bytes) -> PqcEvmTx:
    """Decode EIP-2718 Type 0x71 envelope; reject classical ECDSA tx types fail-closed."""
    if not raw_bytes:
        raise ZeroEccViolationError("Empty raw transaction")
    first = raw_bytes[0]
    if first != EVM_TX_TYPE:
        raise ZeroEccViolationError(_zero_ecc_reject_msg(first))
    items = rlp.decode(raw_bytes[1:])
    if not isinstance(items, list) or len(items) != 10:
        raise ValueError("Type 0x71 envelope must contain 10 RLP fields")

    chain_id = _rlp_bytes_to_int(bytes(items[0]))
    nonce = _rlp_bytes_to_int(bytes(items[1]))
    gas_price_wei = _rlp_bytes_to_int(bytes(items[2]))
    gas_limit = _rlp_bytes_to_int(bytes(items[3]))
    to_bytes = bytes(items[4])
    if len(to_bytes) not in (0, 20):
        raise ValueError("Invalid 'to' address length")
    to_address = to_bytes.hex() if to_bytes else ""
    value_wei = _rlp_bytes_to_int(bytes(items[5]))
    data = bytes(items[6])
    suite_id = _rlp_bytes_to_int(bytes(items[7]))
    if suite_id not in SUITE_ID_TO_ALGO:
        raise ValueError(f"Unsupported pqc_suite_id {suite_id}")
    pk = bytes(items[8])
    sig = bytes(items[9])

    algo = SUITE_ID_TO_ALGO[suite_id]
    if len(pk) != EXPECTED_PK_BYTES_BY_ALGO[algo]:
        raise ValueError(f"Invalid public key size {len(pk)} for {algo}")
    if len(sig) != EXPECTED_SIG_BYTES_BY_ALGO[algo]:
        raise ValueError(f"Invalid signature size {len(sig)} for {algo}")

    return PqcEvmTx(
        chain_id=chain_id,
        nonce=nonce,
        gas_price_wei=gas_price_wei,
        gas_limit=gas_limit,
        to_address=to_address,
        value_wei=value_wei,
        data=data,
        pqc_suite_id=suite_id,
        public_key=pk,
        signature=sig,
        raw_bytes=bytes(raw_bytes),
    )


def verify_pqc_evm_tx(decoded: PqcEvmTx) -> Tuple[bool, str]:
    """Verify PQC signature over canonical Type 0x71 signing hash."""
    algo = decoded.algorithm
    if not algo:
        return False, "Unsupported PQC suite id"
    pk_b64 = base64.b64encode(decoded.public_key).decode("utf-8")
    sig_b64 = base64.b64encode(decoded.signature).decode("utf-8")
    res = verify_signature(decoded.signing_hash.hex(), sig_b64, pk_b64, algo)
    if not res.get("valid"):
        return False, f"Invalid {algo} signature"
    return True, "ok"
