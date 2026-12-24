"""Data models for the WeAD Quantum Blockchain."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List
import hashlib
import json
import time


def _hash_text(payload: str) -> str:
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def compute_tx_id(
    sender: str,
    recipient: str,
    value: float,
    data: str,
    timestamp: float,
    nonce: int,
    gas_limit: int = 0,
    gas_price: float = 0.0,
    chain_id: int = 0,
    tx_type: str = "transfer",
) -> str:
    """Compute deterministic tx id."""
    payload = (
        f"{sender}:{recipient}:{value:.6f}:{data}:{timestamp:.6f}:{nonce}:"
        f"{int(gas_limit)}:{float(gas_price):.6f}:{int(chain_id)}:{tx_type}"
    )
    return _hash_text(payload)


def compute_merkle_root(tx_ids: List[str]) -> str:
    """Compute Merkle root from a transaction id list."""
    if not tx_ids:
        return _hash_text("")

    current = tx_ids[:]
    while len(current) > 1:
        if len(current) % 2 == 1:
            current.append(current[-1])
        next_level: List[str] = []
        for i in range(0, len(current), 2):
            next_level.append(_hash_text(current[i] + current[i + 1]))
        current = next_level
    return current[0]


def compute_block_hash(
    height: int,
    timestamp: float,
    previous_hash: str,
    merkle_root: str,
    quantum_seed: str,
    quantum_proof: Dict[str, object],
    validator: str,
    total_fees: float = 0.0,
    gas_used: int = 0,
    state_root: str = "",
) -> str:
    """Compute deterministic block hash."""
    proof_payload = json.dumps(quantum_proof, separators=(",", ":"), sort_keys=True)
    payload = (
        f"{height}:{timestamp:.6f}:{previous_hash}:{merkle_root}:"
        f"{quantum_seed}:{proof_payload}:{validator}:{total_fees:.6f}:{gas_used}:{state_root}"
    )
    return _hash_text(payload)


@dataclass
class Transaction:
    """Quantum blockchain transaction."""

    tx_id: str
    sender: str
    recipient: str
    value: float
    data: str
    timestamp: float
    nonce: int
    public_key: str
    signature: str
    tx_type: str = "transfer"
    gas_limit: int = 0
    gas_price: float = 0.0
    fee: float = 0.0
    contract_address: str = ""
    chain_id: int = 0
    value_wei: str = ""
    raw_envelope: str = ""

    def to_dict(self) -> Dict[str, object]:
        d: Dict[str, object] = {
            "tx_id": self.tx_id,
            "sender": self.sender,
            "recipient": self.recipient,
            "value": round(float(self.value), 6),
            "data": self.data,
            "timestamp": float(self.timestamp),
            "nonce": int(self.nonce),
            "public_key": self.public_key,
            "signature": self.signature,
            "tx_type": self.tx_type,
            "gas_limit": int(self.gas_limit),
            "gas_price": round(float(self.gas_price), 6),
            "fee": round(float(self.fee), 6),
            "contract_address": self.contract_address,
            "chain_id": int(self.chain_id),
        }
        if self.value_wei:
            d["value_wei"] = str(self.value_wei)
        if self.raw_envelope:
            d["raw_envelope"] = str(self.raw_envelope)
        return d

    @classmethod
    def from_dict(cls, payload: Dict[str, object]) -> "Transaction":
        return cls(
            tx_id=str(payload.get("tx_id", "")),
            sender=str(payload.get("sender", "")),
            recipient=str(payload.get("recipient", "")),
            value=round(float(payload.get("value", 0.0)), 6),
            data=str(payload.get("data", "")),
            timestamp=float(payload.get("timestamp", time.time())),
            nonce=int(payload.get("nonce", 0)),
            public_key=str(payload.get("public_key", "")),
            signature=str(payload.get("signature", "")),
            tx_type=str(payload.get("tx_type", "transfer")),
            gas_limit=int(payload.get("gas_limit", 0)),
            gas_price=round(float(payload.get("gas_price", 0.0)), 6),
            fee=round(float(payload.get("fee", 0.0)), 6),
            contract_address=str(payload.get("contract_address", "")),
            chain_id=int(payload.get("chain_id", 0)),
            value_wei=str(payload.get("value_wei", "") or ""),
            raw_envelope=str(payload.get("raw_envelope", "") or ""),
        )


@dataclass
class Block:
    """Quantum blockchain block."""

    height: int
    timestamp: float
    previous_hash: str
    transactions: List[Transaction] = field(default_factory=list)
    merkle_root: str = ""
    quantum_seed: str = ""
    quantum_proof: Dict[str, object] = field(default_factory=dict)
    validator: str = ""
    validator_public_key: str = ""
    signature: str = ""
    hash: str = ""
    tx_count: int = 0
    total_fees: float = 0.0
    gas_used: int = 0
    state_root: str = ""
    votes: List[Dict[str, str]] = field(default_factory=list)

    def finalize(self, preserve_exec_totals: bool = False) -> None:
        """Compute tx_count, merkle root, and hash from current fields."""
        self.tx_count = len(self.transactions)
        if not preserve_exec_totals:
            self.total_fees = round(sum(float(tx.fee) for tx in self.transactions), 6)
            self.gas_used = int(sum(int(tx.gas_limit or 0) for tx in self.transactions))
        tx_ids = [tx.tx_id for tx in self.transactions]
        self.merkle_root = compute_merkle_root(tx_ids)
        self.hash = compute_block_hash(
            height=self.height,
            timestamp=self.timestamp,
            previous_hash=self.previous_hash,
            merkle_root=self.merkle_root,
            quantum_seed=self.quantum_seed,
            quantum_proof=self.quantum_proof,
            validator=self.validator,
            total_fees=self.total_fees,
            gas_used=self.gas_used,
            state_root=self.state_root,
        )

    def to_dict(self) -> Dict[str, object]:
        return {
            "height": int(self.height),
            "timestamp": float(self.timestamp),
            "previous_hash": self.previous_hash,
            "transactions": [tx.to_dict() for tx in self.transactions],
            "merkle_root": self.merkle_root,
            "quantum_seed": self.quantum_seed,
            "quantum_proof": self.quantum_proof,
            "validator": self.validator,
            "validator_public_key": self.validator_public_key,
            "signature": self.signature,
            "hash": self.hash,
            "tx_count": int(self.tx_count),
            "total_fees": round(float(self.total_fees), 6),
            "gas_used": int(self.gas_used),
            "state_root": self.state_root,
            "votes": list(self.votes or []),
            "vote_count": len(self.votes or []),
        }

    @classmethod
    def from_dict(cls, payload: Dict[str, object]) -> "Block":
        txs = payload.get("transactions", []) or []
        tx_list = [Transaction.from_dict(tx) for tx in txs]
        return cls(
            height=int(payload.get("height", 0)),
            timestamp=float(payload.get("timestamp", time.time())),
            previous_hash=str(payload.get("previous_hash", "")),
            transactions=tx_list,
            merkle_root=str(payload.get("merkle_root", "")),
            quantum_seed=str(payload.get("quantum_seed", "")),
            quantum_proof=dict(payload.get("quantum_proof", {}) or {}),
            validator=str(payload.get("validator", "")),
            validator_public_key=str(payload.get("validator_public_key", "")),
            signature=str(payload.get("signature", "")),
            hash=str(payload.get("hash", "")),
            tx_count=int(payload.get("tx_count", len(tx_list))),
            total_fees=round(float(payload.get("total_fees", 0.0)), 6),
            gas_used=int(payload.get("gas_used", 0)),
            state_root=str(payload.get("state_root", "")),
            votes=[
                {
                    "address": str(item.get("address", "")),
                    "public_key": str(item.get("public_key", "")),
                    "signature": str(item.get("signature", "")),
                }
                for item in (payload.get("votes") or [])
                if isinstance(item, dict)
            ],
        )


from typing import Optional as _Opt


@dataclass
class Account:
    """Address state for the quantum blockchain."""

    address: str
    balance: float
    nonce: int
    public_key: str
    is_validator: bool
    created_at: float
    balance_wei: _Opt[int] = None
    code_hash: str = ""
    _loaded_balance: _Opt[float] = field(default=None, repr=False, compare=False)
    _loaded_wei: _Opt[int] = field(default=None, repr=False, compare=False)

    def resolved_wei(self) -> int:
        if self.balance_wei is not None:
            return int(self.balance_wei)
        return int(round(float(self.balance) * 10**6)) * (10**12)

    def to_dict(self) -> Dict[str, object]:
        return {
            "address": self.address,
            "balance": round(float(self.balance), 6),
            "balance_wei": str(self.resolved_wei()),
            "nonce": int(self.nonce),
            "public_key": self.public_key,
            "is_validator": bool(self.is_validator),
            "code_hash": self.code_hash,
            "created_at": float(self.created_at),
        }

    @classmethod
    def from_dict(cls, payload: Dict[str, object]) -> "Account":
        raw_wei = payload.get("balance_wei")
        wei_val = int(raw_wei) if raw_wei not in (None, "") else None
        return cls(
            address=str(payload.get("address", "")),
            balance=round(float(payload.get("balance", 0.0)), 6),
            nonce=int(payload.get("nonce", 0)),
            public_key=str(payload.get("public_key", "")),
            is_validator=bool(payload.get("is_validator", False)),
            created_at=float(payload.get("created_at", time.time())),
            balance_wei=wei_val,
            code_hash=str(payload.get("code_hash", "") or ""),
        )
