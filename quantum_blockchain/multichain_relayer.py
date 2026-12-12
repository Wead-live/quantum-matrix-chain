"""Two-Way Multi-Chain Hub-and-Spoke Bridge Relayer for Quantum Matrix Chain (QMC).

Supports QMC L1 <-> EVM Spoke Chains (Soneium, Base, Arbitrum, Optimism, BNB Chain,
Polygon, Ethereum, and testnets) backed by QMCQuantumVault.sol + SlhDsaSha2_128sVerifier.sol.

Key hardening over legacy soneium_relayer.py:
  1. Zero ECDSA release custody: releases on spoke chains are authorized by M-of-N
     stateless NIST FIPS 205 SLH-DSA-SHA2-128s signatures verified on-chain.
  2. True two-way return path (Spoke -> QMC): polls LockedToQMC events at safe
     confirmation depth (min_confirmations >= 32, never HEAD_LAG=3), verifies
     tx receipt.status == 1, validates 40-hex QMC PQC recipients, keys replay
     protection on canonical (chain_id, tx_hash, log_index) (immune to QWDBridge.sol:31
     timestamp collisions), enforces escrow solvency (released <= escrowed), and
     applies per-tx and rolling 24h outflow circuit-breaker caps.
  3. Fixes soneium_relayer.py:159 variable-shadowing bug (already_done vs processed_count).
  4. Mainnet spoke vaults remain disabled (enabled=False) until audited & explicitly activated.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Sequence, Tuple

logger = logging.getLogger("qmc.multichain_relayer")

_QMC_ADDR_RE = re.compile(r"^(?:0x)?[0-9a-fA-F]{40}$")
_EVM_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_ZERO_ADDR = "0x0000000000000000000000000000000000000000"


@dataclass(frozen=True)
class ChainSpokeConfig:
    """Configuration for one EVM spoke chain connected to QMC L1."""

    key: str
    name: str
    chain_id: int
    native_symbol: str
    rpc_url: str = ""
    vault_contract: str = ""
    verifier_contract: str = ""
    min_confirmations: int = 32
    max_single_release: float = 10_000.0
    daily_release_cap: float = 100_000.0
    enabled: bool = False
    auto_release_on_qmc: bool = False


DEFAULT_SPOKE_CHAINS: Dict[str, ChainSpokeConfig] = {
    "soneium": ChainSpokeConfig(
        key="soneium",
        name="Soneium",
        chain_id=1868,
        native_symbol="ETH",
        rpc_url="https://rpc.soneium.org/",
        min_confirmations=32,
        enabled=False,
    ),
    "base": ChainSpokeConfig(
        key="base",
        name="Base",
        chain_id=8453,
        native_symbol="ETH",
        rpc_url="https://mainnet.base.org",
        min_confirmations=32,
        enabled=False,
    ),
    "arbitrum": ChainSpokeConfig(
        key="arbitrum",
        name="Arbitrum One",
        chain_id=42161,
        native_symbol="ETH",
        rpc_url="https://arb1.arbitrum.io/rpc",
        min_confirmations=32,
        enabled=False,
    ),
    "optimism": ChainSpokeConfig(
        key="optimism",
        name="OP Mainnet",
        chain_id=10,
        native_symbol="ETH",
        rpc_url="https://mainnet.optimism.io",
        min_confirmations=32,
        enabled=False,
    ),
    "bnb": ChainSpokeConfig(
        key="bnb",
        name="BNB Smart Chain",
        chain_id=56,
        native_symbol="BNB",
        rpc_url="https://bsc-dataseed.binance.org",
        min_confirmations=32,
        enabled=False,
    ),
    "polygon": ChainSpokeConfig(
        key="polygon",
        name="Polygon PoS",
        chain_id=137,
        native_symbol="POL",
        rpc_url="https://polygon-rpc.com",
        min_confirmations=64,
        enabled=False,
    ),
    "ethereum": ChainSpokeConfig(
        key="ethereum",
        name="Ethereum Mainnet",
        chain_id=1,
        native_symbol="ETH",
        min_confirmations=64,
        enabled=False,
    ),
}


def canonical_event_proof_id(chain_id: int, tx_hash: str, log_index: int) -> str:
    """Collision-free replay key bound to (chain_id, tx_hash, log_index).

    Avoids QWDBridge.sol:31's block.timestamp lockId collision risk.
    """
    tx_norm = str(tx_hash or "").strip().lower().removeprefix("0x")
    if len(tx_norm) != 64 or any(c not in "0123456789abcdef" for c in tx_norm):
        raise ValueError(f"Invalid EVM tx_hash: {tx_hash!r}")
    if int(chain_id) <= 0 or int(log_index) < 0:
        raise ValueError("Invalid chain_id or log_index")
    raw = f"qmc-spoke-lock-v2:{int(chain_id)}:{tx_norm}:{int(log_index)}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def is_valid_qmc_address(addr: str) -> bool:
    return bool(_QMC_ADDR_RE.match(str(addr or "").strip()))


def normalize_qmc_address(addr: str) -> str:
    s = str(addr or "").strip().lower().removeprefix("0x")
    if len(s) != 40 or any(c not in "0123456789abcdef" for c in s):
        raise ValueError(f"Invalid 40-hex QMC PQC address: {addr!r}")
    return s


@dataclass
class SpokeLockEvent:
    """Normalized LockedToQMC event observed on a finalized EVM spoke chain block."""

    chain_key: str
    chain_id: int
    block_number: int
    tx_hash: str
    log_index: int
    tx_status: int
    token: str
    evm_sender: str
    amount_wei: int
    qmc_recipient: str
    contract_lock_id: str = ""
    nonce: int = 0

    @property
    def amount_qwd(self) -> float:
        return round(float(self.amount_wei) / 1e18, 6)

    @property
    def proof_id(self) -> str:
        return canonical_event_proof_id(self.chain_id, self.tx_hash, self.log_index)


@dataclass
class ChainEscrowLedger:
    """Per-chain accounting & rolling 24h circuit-breaker state for two-way solvency."""

    escrowed_by_chain: Dict[str, float] = field(default_factory=dict)
    released_by_chain: Dict[str, float] = field(default_factory=dict)
    processed_events: Dict[str, Dict[str, object]] = field(default_factory=dict)
    daily_window_start: Dict[str, float] = field(default_factory=dict)
    daily_window_spent: Dict[str, float] = field(default_factory=dict)

    def credit_escrow(self, chain_key: str, amount: float) -> None:
        if amount <= 0:
            raise ValueError("Escrow credit must be positive")
        k = chain_key.lower()
        self.escrowed_by_chain[k] = round(self.escrowed_by_chain.get(k, 0.0) + float(amount), 6)

    def available_escrow(self, chain_key: str) -> float:
        k = chain_key.lower()
        return round(self.escrowed_by_chain.get(k, 0.0) - self.released_by_chain.get(k, 0.0), 6)

    def check_and_consume_return(
        self,
        cfg: ChainSpokeConfig,
        event: SpokeLockEvent,
        head_block: int,
        now: Optional[float] = None,
    ) -> Tuple[bool, str]:
        """Validate finality, receipt status, replay, recipient, solvency, and rate limits."""
        now_ts = time.time() if now is None else float(now)
        k = cfg.key.lower()

        if not cfg.enabled:
            return False, f"spoke chain {cfg.key} is disabled"
        if int(event.chain_id) != int(cfg.chain_id):
            return False, f"chain_id mismatch ({event.chain_id} != {cfg.chain_id})"
        if int(event.tx_status) != 1:
            return False, "source EVM transaction reverted (status != 1)"
        confirmations = int(head_block) - int(event.block_number)
        if confirmations < int(cfg.min_confirmations):
            return False, f"insufficient confirmations ({confirmations} < {cfg.min_confirmations})"
        if not is_valid_qmc_address(event.qmc_recipient):
            return False, f"invalid 40-hex QMC recipient: {event.qmc_recipient!r}"
        amt = event.amount_qwd
        if amt <= 0:
            return False, "amount must be positive"
        if amt > float(cfg.max_single_release):
            return False, f"amount {amt} exceeds max_single_release {cfg.max_single_release}"

        pid = event.proof_id
        if pid in self.processed_events:
            return False, f"event proof_id {pid[:16]}... already processed (replay rejected)"

        avail = self.available_escrow(k)
        if amt > avail + 1e-9:
            return False, f"escrow solvency guard: requested {amt} > available {avail} on {k}"

        # Rolling 24h outflow circuit breaker
        win_start = self.daily_window_start.get(k, 0.0)
        win_spent = self.daily_window_spent.get(k, 0.0)
        if now_ts >= win_start + 86400.0:
            win_start = now_ts
            win_spent = 0.0
        if round(win_spent + amt, 6) > float(cfg.daily_release_cap):
            return False, f"daily_release_cap exceeded on {k} ({win_spent + amt} > {cfg.daily_release_cap})"

        # Commit accounting atomically
        self.daily_window_start[k] = win_start
        self.daily_window_spent[k] = round(win_spent + amt, 6)
        self.released_by_chain[k] = round(self.released_by_chain.get(k, 0.0) + amt, 6)
        self.processed_events[pid] = {
            "chain_key": k,
            "chain_id": event.chain_id,
            "tx_hash": event.tx_hash,
            "log_index": event.log_index,
            "qmc_recipient": normalize_qmc_address(event.qmc_recipient),
            "amount": amt,
            "processed_at": now_ts,
        }
        return True, "ok"


class MultiChainRelayer:
    """Hub-and-spoke two-way relayer orchestrator with PQC-verified spoke releases."""

    def __init__(
        self,
        spokes: Dict[str, ChainSpokeConfig],
        ledger: Optional[ChainEscrowLedger] = None,
        qmc_release_callback: Optional[Callable[[SpokeLockEvent], Optional[str]]] = None,
        spoke_release_callback: Optional[Callable[[ChainSpokeConfig, Dict[str, object]], Optional[str]]] = None,
        is_spoke_proof_used_fn: Optional[Callable[[ChainSpokeConfig, str], Optional[bool]]] = None,
    ) -> None:
        self.spokes = {k.lower(): v for k, v in spokes.items()}
        self.ledger = ledger or ChainEscrowLedger()
        self.qmc_release_callback = qmc_release_callback
        self.spoke_release_callback = spoke_release_callback
        self.is_spoke_proof_used_fn = is_spoke_proof_used_fn

    def process_qmc_to_spoke(
        self,
        chain_key: str,
        pending_locks: Sequence[Dict[str, object]],
    ) -> Tuple[int, List[Dict[str, object]]]:
        """Relay pending QMC locks to a spoke chain using PQC proofs (fixes soneium_relayer.py:159 counter bug)."""
        cfg = self.spokes.get(chain_key.lower())
        if not cfg or not cfg.enabled:
            return 0, []

        relayed_count = 0
        results: List[Dict[str, object]] = []
        for lock in pending_locks:
            bridge_id = str(lock.get("bridge_id") or "")
            recipient = str(lock.get("evm_recipient") or "")
            amount = float(lock.get("amount") or 0.0)
            if not bridge_id or not _EVM_ADDR_RE.match(recipient) or amount <= 0:
                results.append({"bridge_id": bridge_id, "status": "skipped_invalid"})
                continue

            if self.is_spoke_proof_used_fn is not None:
                already_done = self.is_spoke_proof_used_fn(cfg, bridge_id)
                if already_done is None:
                    results.append({"bridge_id": bridge_id, "status": "rpc_unavailable"})
                    continue
                if already_done:
                    results.append({"bridge_id": bridge_id, "status": "already_on_chain"})
                    continue

            if self.spoke_release_callback is None:
                results.append({"bridge_id": bridge_id, "status": "no_callback"})
                continue

            tx_hash = self.spoke_release_callback(cfg, dict(lock))
            if tx_hash:
                self.ledger.credit_escrow(cfg.key, amount)
                relayed_count += 1
                results.append({"bridge_id": bridge_id, "status": "relayed", "spoke_tx": tx_hash})
            else:
                results.append({"bridge_id": bridge_id, "status": "relay_failed"})

        return relayed_count, results

    def process_spoke_to_qmc(
        self,
        chain_key: str,
        events: Sequence[SpokeLockEvent],
        head_block: int,
        now: Optional[float] = None,
    ) -> Tuple[int, List[Dict[str, object]]]:
        """Process finalized LockedToQMC events from a spoke chain back onto QMC L1."""
        cfg = self.spokes.get(chain_key.lower())
        if not cfg:
            return 0, []

        released_count = 0
        results: List[Dict[str, object]] = []
        for ev in events:
            ok, reason = self.ledger.check_and_consume_return(cfg, ev, head_block=head_block, now=now)
            if not ok:
                results.append({"proof_id": ev.proof_id if ev.tx_hash else "", "status": "rejected", "reason": reason})
                continue

            if cfg.auto_release_on_qmc and self.qmc_release_callback is not None:
                qmc_tx = self.qmc_release_callback(ev)
                if qmc_tx:
                    released_count += 1
                    results.append({"proof_id": ev.proof_id, "status": "released_on_qmc", "qmc_tx": qmc_tx})
                else:
                    results.append({"proof_id": ev.proof_id, "status": "qmc_submit_failed"})
            else:
                results.append({"proof_id": ev.proof_id, "status": "verified_queued_manual"})

        return released_count, results
