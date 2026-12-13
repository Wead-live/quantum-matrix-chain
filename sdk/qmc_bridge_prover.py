"""Stateless NIST FIPS 205 (SLH-DSA-SHA2-128s) Bridge Prover & ABI Encoder for QMCQuantumVault.

Zero extra EVM dependencies required (includes pure-Python Keccak-256 and Solidity ABI
encoder, automatically cross-compatible with eth_abi / eth_utils / Solidity abi.encode).

Produces M-of-N stateless post-quantum quorum proofs verified on-chain by
contracts/evm/SlhDsaSha2_128sVerifier.sol and contracts/evm/QMCQuantumVault.sol
across any EVM spoke chain (Soneium, Base, Arbitrum, Optimism, BNB, Polygon, Ethereum).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Sequence, Tuple

import slhdsa
from slhdsa import sha2_128s as SLH_SHA2_128S


# ---------------------------------------------------------------------------
# Pure-Python Ethereum Keccak-256 (FIPS 202 sponge with 0x01 Keccak padding)
# ---------------------------------------------------------------------------

_RC = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)
_ROTS = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)
_M64 = (1 << 64) - 1


def _rol64(x: int, n: int) -> int:
    return ((x << n) | (x >> (64 - n))) & _M64


def _keccak_f1600(s: List[int]) -> None:
    for rc in _RC:
        c = [s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol64(c[(x + 1) % 5], 1) for x in range(5)]
        for i in range(25):
            s[i] ^= d[i % 5]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rol64(s[x + 5 * y], _ROTS[x][y])
        for x in range(5):
            for y in range(5):
                s[x + 5 * y] = b[x + 5 * y] ^ ((~b[((x + 1) % 5) + 5 * y]) & b[((x + 2) % 5) + 5 * y])
        s[0] ^= rc


def _pure_keccak256(data: bytes) -> bytes:
    rate = 136  # (1600 - 512) // 8
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != rate - 1:
        padded.append(0x00)
    padded.append(0x80)
    s = [0] * 25
    for off in range(0, len(padded), rate):
        block = padded[off : off + rate]
        for i in range(rate // 8):
            s[i] ^= int.from_bytes(block[i * 8 : (i + 1) * 8], "little")
        _keccak_f1600(s)
    out = bytearray()
    for i in range(4):
        out.extend(s[i].to_bytes(8, "little"))
    return bytes(out)


def _keccak256(data: bytes) -> bytes:
    try:
        from eth_utils import keccak

        return bytes(keccak(data))
    except ImportError:
        return _pure_keccak256(data)


# ---------------------------------------------------------------------------
# Pure-Python Solidity ABI Encoder (exact match to abi.encode / eth_abi)
# ---------------------------------------------------------------------------

def _pad32(b: bytes) -> bytes:
    rem = len(b) % 32
    return b if rem == 0 else b + b"\x00" * (32 - rem)


def _u256(n: int) -> bytes:
    if n < 0 or n >= (1 << 256):
        raise ValueError(f"uint256 out of range: {n}")
    return int(n).to_bytes(32, "big")


def _encode_single(typ: str, val: object) -> Tuple[bool, bytes]:
    if typ == "uint256":
        return False, _u256(int(val))  # type: ignore[arg-type]
    if typ == "address":
        a = _norm_addr(str(val)).removeprefix("0x")
        return False, b"\x00" * 12 + bytes.fromhex(a)
    if typ == "bytes32":
        return False, _norm_bytes32(val)  # type: ignore[arg-type]
    if typ == "string":
        raw = str(val).encode("utf-8")
        return True, _u256(len(raw)) + _pad32(raw)
    if typ == "bytes":
        raw = bytes(val)  # type: ignore[arg-type]
        return True, _u256(len(raw)) + _pad32(raw)
    if typ == "bytes32[]":
        items = [_norm_bytes32(x) for x in val]  # type: ignore[union-attr]
        return True, _u256(len(items)) + b"".join(items)
    if typ == "uint256[]":
        items = [_u256(int(x)) for x in val]  # type: ignore[union-attr]
        return True, _u256(len(items)) + b"".join(items)
    if typ == "bytes[]":
        items = [bytes(x) for x in val]  # type: ignore[union-attr]
        n = len(items)
        head_len = n * 32
        offsets: List[bytes] = []
        tails: List[bytes] = []
        cur = head_len
        for it in items:
            offsets.append(_u256(cur))
            enc = _u256(len(it)) + _pad32(it)
            tails.append(enc)
            cur += len(enc)
        return True, _u256(n) + b"".join(offsets) + b"".join(tails)
    raise ValueError(f"Unsupported ABI type: {typ}")


def _abi_encode(types: Sequence[str], values: Sequence[object]) -> bytes:
    if len(types) != len(values):
        raise ValueError("ABI types/values length mismatch")
    parts = [_encode_single(t, v) for t, v in zip(types, values)]
    head_len = len(parts) * 32
    heads: List[bytes] = []
    tails: List[bytes] = []
    cur = head_len
    for is_dyn, data in parts:
        if is_dyn:
            heads.append(_u256(cur))
            tails.append(data)
            cur += len(data)
        else:
            heads.append(data)
    return b"".join(heads) + b"".join(tails)


def _norm_addr(addr: str) -> str:
    clean = str(addr or "").strip().lower()
    if not clean.startswith("0x"):
        clean = "0x" + clean
    if len(clean) != 42:
        raise ValueError(f"Invalid EVM address: {addr!r}")
    return clean


def _norm_bytes32(val: bytes | str) -> bytes:
    if isinstance(val, str):
        raw = bytes.fromhex(val.strip().removeprefix("0x"))
    else:
        raw = bytes(val)
    if len(raw) != 32:
        raise ValueError(f"Expected 32 bytes, got {len(raw)}")
    return raw


@dataclass(frozen=True)
class BridgeSignerKey:
    """Stateless NIST FIPS 205 SLH-DSA-SHA2-128s keypair (QMC Suite #4)."""

    public_key: bytes  # 32 bytes: PK.seed (16B) || PK.root (16B)
    secret_key: bytes = field(repr=False)  # 64 bytes (redacted from repr/logs)

    @classmethod
    def generate(cls) -> "BridgeSignerKey":
        kp = slhdsa.KeyPair.gen(SLH_SHA2_128S)
        return cls(public_key=kp.pub.digest(), secret_key=kp.sec.digest())

    def sign_pure(self, digest32: bytes) -> bytes:
        d = _norm_bytes32(digest32)
        sk = slhdsa.SecretKey.from_digest(self.secret_key, SLH_SHA2_128S)
        sig = sk.sign_pure(d)
        if len(sig) != 7856:
            raise RuntimeError(f"Unexpected SLH-DSA-128s signature length {len(sig)}")
        return sig

    @staticmethod
    def verify_pure(digest32: bytes, public_key: bytes, signature: bytes) -> bool:
        d = _norm_bytes32(digest32)
        pk = _norm_bytes32(public_key)
        if len(signature) != 7856:
            return False
        pub = slhdsa.PublicKey.from_digest(pk, SLH_SHA2_128S)
        return bool(pub.verify_pure(d, signature))


def sort_signers(pubkeys: Sequence[bytes]) -> List[bytes]:
    """Return strictly ascending sorted 32-byte SLH-DSA-128s public keys (no duplicates)."""
    normed = [_norm_bytes32(pk) for pk in pubkeys]
    ordered = sorted(normed, key=lambda b: int.from_bytes(b, "big"))
    for i, pk in enumerate(ordered):
        if pk == b"\x00" * 32:
            raise ValueError("Zero public key not allowed")
        if i > 0 and pk == ordered[i - 1]:
            raise ValueError("Duplicate signer public key")
    return ordered


def compute_pqc_root(threshold: int, sorted_pubkeys: Sequence[bytes]) -> bytes:
    """Match SlhDsaSha2_128sVerifier.computePqcRoot(threshold, sortedSigners)."""
    ordered = sort_signers(sorted_pubkeys)
    if threshold <= 0 or threshold > len(ordered) or len(ordered) > 20:
        raise ValueError(f"Invalid threshold {threshold} for {len(ordered)} signers (max 20)")
    return _keccak256(_abi_encode(["uint256", "bytes32[]"], [int(threshold), ordered]))


def set_cap_digest(
    *,
    chain_id: int,
    vault_address: str,
    token: str,
    daily_cap_wei: int,
    nonce: int,
    deadline: int,
) -> bytes:
    """Match QMCQuantumVault.setDailyCapWithPQC() domain-separated digest (monotonic nonce)."""
    return _keccak256(
        _abi_encode(
            ["string", "uint256", "address", "address", "uint256", "uint256", "uint256"],
            [
                "QMC_VAULT_SET_CAP_V3",
                int(chain_id),
                _norm_addr(vault_address),
                _norm_addr(token),
                int(daily_cap_wei),
                int(nonce),
                int(deadline),
            ],
        )
    )


def unpause_digest(
    *,
    chain_id: int,
    vault_address: str,
    pause_epoch: int,
    deadline: int,
) -> bytes:
    """Match QMCQuantumVault.unpauseWithPQC() domain-separated digest bound to pauseEpoch."""
    return _keccak256(
        _abi_encode(
            ["string", "uint256", "address", "uint256", "uint256"],
            [
                "QMC_VAULT_UNPAUSE_V3",
                int(chain_id),
                _norm_addr(vault_address),
                int(pause_epoch),
                int(deadline),
            ],
        )
    )


def release_direct_digest(
    *,
    chain_id: int,
    vault_address: str,
    token: str,
    recipient: str,
    amount_wei: int,
    qmc_tx_id: bytes | str,
    deadline: int,
) -> bytes:
    """Match QMCQuantumVault.releaseDirect() domain-separated digest."""
    return _keccak256(
        _abi_encode(
            ["string", "uint256", "address", "address", "address", "uint256", "bytes32", "uint256"],
            [
                "QMC_VAULT_RELEASE_V2",
                int(chain_id),
                _norm_addr(vault_address),
                _norm_addr(token),
                _norm_addr(recipient),
                int(amount_wei),
                _norm_bytes32(qmc_tx_id),
                int(deadline),
            ],
        )
    )


def epoch_leaf_hash(
    *,
    chain_id: int,
    vault_address: str,
    epoch_id: int,
    token: str,
    recipient: str,
    amount_wei: int,
    qmc_tx_id: bytes | str,
) -> bytes:
    """Match QMCQuantumVault.claimFromEpoch() leaf hash."""
    return _keccak256(
        _abi_encode(
            ["string", "uint256", "address", "uint256", "address", "address", "uint256", "bytes32"],
            [
                "QMC_EPOCH_LEAF_V2",
                int(chain_id),
                _norm_addr(vault_address),
                int(epoch_id),
                _norm_addr(token),
                _norm_addr(recipient),
                int(amount_wei),
                _norm_bytes32(qmc_tx_id),
            ],
        )
    )


def epoch_root_digest(
    *,
    chain_id: int,
    vault_address: str,
    epoch_id: int,
    token: str,
    merkle_root: bytes | str,
    max_total_amount_wei: int,
    deadline: int,
) -> bytes:
    """Match QMCQuantumVault.commitEpochRoot() domain-separated digest."""
    return _keccak256(
        _abi_encode(
            ["string", "uint256", "address", "uint256", "address", "bytes32", "uint256", "uint256"],
            [
                "QMC_VAULT_EPOCH_V2",
                int(chain_id),
                _norm_addr(vault_address),
                int(epoch_id),
                _norm_addr(token),
                _norm_bytes32(merkle_root),
                int(max_total_amount_wei),
                int(deadline),
            ],
        )
    )


def rotate_root_digest(
    *,
    chain_id: int,
    vault_address: str,
    current_root: bytes | str,
    next_root: bytes | str,
    rotation_nonce: int,
    deadline: int,
) -> bytes:
    """Match QMCQuantumVault.schedulePqcRoot() domain-separated digest."""
    return _keccak256(
        _abi_encode(
            ["string", "uint256", "address", "bytes32", "bytes32", "uint256", "uint256"],
            [
                "QMC_VAULT_ROTATE_ROOT_V2",
                int(chain_id),
                _norm_addr(vault_address),
                _norm_bytes32(current_root),
                _norm_bytes32(next_root),
                int(rotation_nonce),
                int(deadline),
            ],
        )
    )


def build_sorted_merkle_tree(leaves: Sequence[bytes]) -> Tuple[bytes, List[List[bytes]]]:
    """Build sorted-pair Keccak256 Merkle root and per-leaf inclusion proofs matching QMCQuantumVault."""
    if not leaves:
        raise ValueError("Cannot build Merkle tree from empty leaf list")
    level = [_norm_bytes32(leaf) for leaf in leaves]
    layers: List[List[bytes]] = [list(level)]
    while len(level) > 1:
        nxt: List[bytes] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            pair = (left + right) if left <= right else (right + left)
            nxt.append(_keccak256(pair))
        layers.append(nxt)
        level = nxt

    root = level[0]
    proofs: List[List[bytes]] = []
    for idx in range(len(leaves)):
        proof: List[bytes] = []
        pos = idx
        for layer in layers[:-1]:
            sib = pos ^ 1
            if sib < len(layer):
                proof.append(layer[sib])
            else:
                proof.append(layer[pos])
            pos //= 2
        proofs.append(proof)
    return root, proofs


def encode_quorum_proof(
    *,
    threshold: int,
    all_signers_sorted: Sequence[bytes],
    signer_indices: Sequence[int],
    signatures: Sequence[bytes],
) -> bytes:
    """Encode M-of-N proof payload for SlhDsaSha2_128sVerifier.verifyPQCProof()."""
    ordered = sort_signers(all_signers_sorted)
    if len(signer_indices) != threshold or len(signatures) != threshold:
        raise ValueError("signer_indices and signatures length must equal threshold")
    idxs = [int(i) for i in signer_indices]
    for j, idx in enumerate(idxs):
        if idx < 0 or idx >= len(ordered):
            raise ValueError(f"Signer index {idx} out of bounds")
        if j > 0 and idx <= idxs[j - 1]:
            raise ValueError("signer_indices must be strictly ascending")
    sigs = [bytes(s) for s in signatures]
    for s in sigs:
        if len(s) != 7856:
            raise ValueError(f"Invalid SLH-DSA-128s signature length {len(s)}")
    return _abi_encode(
        ["uint256", "bytes32[]", "uint256[]", "bytes[]"],
        [int(threshold), ordered, idxs, sigs],
    )
