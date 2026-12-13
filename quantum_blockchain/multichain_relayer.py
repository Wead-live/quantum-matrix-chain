"""Staged Two-Way Multi-Chain Relayer Policy & SQLite Persistence Library for QMC.

IMPORTANT STATUS NOTE:
  This module is a standalone relayer policy, verification, and SQLite-persisted
  accounting library ready for integration into a future multi-chain daemon. It is
  NOT yet wired to a running mainnet daemon; mainnet Soneium (1868) and QMC (7771)
  remain unchanged pending external audit.

Security hardening (closing audit findings H1, H2, M3, M4):
  - H1: Strict per-chain token allowlist with exact decimals, per-(chain, token)
        escrow isolation, log_emitter == vault_contract check, and LockedToQMC
        event-topic verification (worthless/unallowlisted ERC-20s cannot drain QWD).
  - H2: Atomic SQLite WAL persistence (SqliteEscrowLedger) for escrow balances,
        processed (chain_id, tx_hash, log_index) replay keys, and rolling 24h windows.
  - M3: Two-phase accounting: spoke->QMC reserves & rolls back cleanly on QMC submit
        failure (no stuck funds); QMC->spoke credits escrow ONLY on confirmed receipt
        (confirmed=True and receipt_status==1).
  - M4: Enforces both finalized_block bound (when provided) / min_confirmations and
        optional canonical block-hash re-check against RPC to defeat reorgs.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import sqlite3
import time
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from sdk.qmc_bridge_prover import _keccak256

logger = logging.getLogger("qmc.multichain_relayer")

_QMC_ADDR_RE = re.compile(r"^(?:0x)?[0-9a-fA-F]{40}$")
_EVM_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
ZERO_ADDRESS = "0x0000000000000000000000000000000000000000"

# Keccak256("LockedToQMC(address,address,uint256,string,bytes32,uint256)")
LOCKED_TO_QMC_TOPIC = "0x" + _keccak256(
    b"LockedToQMC(address,address,uint256,string,bytes32,uint256)"
).hex()


def _norm_evm_addr(addr: str) -> str:
    s = str(addr or "").strip().lower()
    if not s.startswith("0x"):
        s = "0x" + s
    if not _EVM_ADDR_RE.match(s):
        raise ValueError(f"Invalid EVM address: {addr!r}")
    return s


@dataclass(frozen=True)
class TokenRoute:
    """Allowlisted asset route on a spoke chain with exact decimal scaling & caps."""

    token_address: str  # ZERO_ADDRESS for native gas coin, else checksummed/lower ERC-20
    symbol: str
    decimals: int
    qmc_asset: str  # e.g. "QWD", "qETH", "qUSDC"
    max_single_release: float = 10_000.0
    daily_release_cap: float = 100_000.0
    enabled: bool = True

    @property
    def token_norm(self) -> str:
        return _norm_evm_addr(self.token_address)

    def scale_raw_amount(self, amount_raw: int) -> float:
        if amount_raw <= 0:
            return 0.0
        if self.decimals < 0 or self.decimals > 36:
            raise ValueError(f"Unsupported decimals: {self.decimals}")
        val = Decimal(int(amount_raw)) / (Decimal(10) ** int(self.decimals))
        return float(round(val, 6))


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
    require_finalized_tag: bool = True
    enabled: bool = False
    auto_release_on_qmc: bool = False
    allowed_tokens: Tuple[TokenRoute, ...] = ()

    def get_token_route(self, token_address: str) -> Optional[TokenRoute]:
        try:
            norm = _norm_evm_addr(token_address)
        except ValueError:
            return None
        for r in self.allowed_tokens:
            if r.enabled and r.token_norm == norm:
                return r
        return None


DEFAULT_SPOKE_CHAINS: Dict[str, ChainSpokeConfig] = {
    "soneium": ChainSpokeConfig(
        key="soneium",
        name="Soneium",
        chain_id=1868,
        native_symbol="ETH",
        rpc_url="https://rpc.soneium.org/",
        min_confirmations=64,
        enabled=False,
    ),
    "base": ChainSpokeConfig(
        key="base",
        name="Base",
        chain_id=8453,
        native_symbol="ETH",
        rpc_url="https://mainnet.base.org",
        min_confirmations=64,
        enabled=False,
    ),
    "arbitrum": ChainSpokeConfig(
        key="arbitrum",
        name="Arbitrum One",
        chain_id=42161,
        native_symbol="ETH",
        rpc_url="https://arb1.arbitrum.io/rpc",
        min_confirmations=64,
        enabled=False,
    ),
    "optimism": ChainSpokeConfig(
        key="optimism",
        name="OP Mainnet",
        chain_id=10,
        native_symbol="ETH",
        rpc_url="https://mainnet.optimism.io",
        min_confirmations=64,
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
        min_confirmations=128,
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
    """Collision-free replay key bound to (chain_id, tx_hash, log_index)."""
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


@dataclass(frozen=True)
class SpokeSubmitResult:
    """Explicit spoke relay outcome: escrow is credited ONLY when confirmed & status == 1."""

    tx_hash: str
    confirmed: bool = False
    receipt_status: int = 0


@dataclass
class SpokeLockEvent:
    """Normalized LockedToQMC log observed on a finalized EVM spoke chain block."""

    chain_key: str
    chain_id: int
    block_number: int
    tx_hash: str
    log_index: int
    tx_status: int
    log_emitter: str
    event_topic: str
    token: str
    evm_sender: str
    amount_raw: int
    qmc_recipient: str
    block_hash: str = ""
    contract_lock_id: str = ""
    nonce: int = 0

    @property
    def proof_id(self) -> str:
        return canonical_event_proof_id(self.chain_id, self.tx_hash, self.log_index)


class SqliteEscrowLedger:
    """SQLite WAL-persisted per-(chain, token) escrow, replay, and two-phase return ledger.

    Pass db_path=":memory:" for ephemeral unit tests, or a filesystem path for durable
    restart-safe persistence (closes audit finding H2).
    """

    def __init__(self, db_path: str = ":memory:") -> None:
        self.db_path = db_path
        self._conn = sqlite3.connect(db_path, isolation_level=None)
        if db_path != ":memory:":
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=FULL")
        self._init_schema()

    def _init_schema(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS escrow_balances (
                chain_key TEXT NOT NULL,
                token_addr TEXT NOT NULL,
                escrowed REAL NOT NULL DEFAULT 0.0,
                released REAL NOT NULL DEFAULT 0.0,
                PRIMARY KEY (chain_key, token_addr)
            );
            CREATE TABLE IF NOT EXISTS daily_windows (
                chain_key TEXT NOT NULL,
                token_addr TEXT NOT NULL,
                window_start REAL NOT NULL DEFAULT 0.0,
                window_spent REAL NOT NULL DEFAULT 0.0,
                PRIMARY KEY (chain_key, token_addr)
            );
            CREATE TABLE IF NOT EXISTS processed_events (
                proof_id TEXT PRIMARY KEY,
                chain_key TEXT NOT NULL,
                token_addr TEXT NOT NULL,
                chain_id INTEGER NOT NULL,
                tx_hash TEXT NOT NULL,
                log_index INTEGER NOT NULL,
                qmc_recipient TEXT NOT NULL,
                amount REAL NOT NULL,
                status TEXT NOT NULL,
                qmc_tx TEXT DEFAULT '',
                created_at REAL NOT NULL
            );
            """
        )

    def close(self) -> None:
        self._conn.close()

    def credit_escrow(self, chain_key: str, token_address: str, amount: float) -> None:
        if amount <= 0:
            raise ValueError("Escrow credit must be positive")
        k = chain_key.lower()
        t = _norm_evm_addr(token_address)
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            self._conn.execute(
                """
                INSERT INTO escrow_balances(chain_key, token_addr, escrowed, released)
                VALUES (?, ?, ?, 0.0)
                ON CONFLICT(chain_key, token_addr)
                DO UPDATE SET escrowed = ROUND(escrowed + excluded.escrowed, 6)
                """,
                (k, t, round(float(amount), 6)),
            )
            self._conn.execute("COMMIT")
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    def available_escrow(self, chain_key: str, token_address: str) -> float:
        k = chain_key.lower()
        t = _norm_evm_addr(token_address)
        row = self._conn.execute(
            "SELECT escrowed, released FROM escrow_balances WHERE chain_key=? AND token_addr=?",
            (k, t),
        ).fetchone()
        if not row:
            return 0.0
        return round(float(row[0]) - float(row[1]), 6)

    def reserve_return(
        self,
        cfg: ChainSpokeConfig,
        event: SpokeLockEvent,
        *,
        head_block: int,
        finalized_block: Optional[int] = None,
        canonical_block_hash_fn: Optional[Callable[[int], Optional[str]]] = None,
        now: Optional[float] = None,
    ) -> Tuple[bool, str, float]:
        """Validate all security invariants and atomically reserve escrow + replay lock (phase 1)."""
        now_ts = time.time() if now is None else float(now)
        k = cfg.key.lower()

        if not cfg.enabled:
            return False, f"spoke chain {cfg.key} is disabled", 0.0
        if not cfg.vault_contract:
            return False, f"vault_contract not configured for {cfg.key}", 0.0
        if int(event.chain_id) != int(cfg.chain_id):
            return False, f"chain_id mismatch ({event.chain_id} != {cfg.chain_id})", 0.0
        if int(event.tx_status) != 1:
            return False, "source EVM transaction reverted (status != 1)", 0.0

        # H1: Verify emitter contract == configured vault AND event topic == LockedToQMC
        try:
            emitter_norm = _norm_evm_addr(event.log_emitter)
            vault_norm = _norm_evm_addr(cfg.vault_contract)
        except ValueError as exc:
            return False, f"invalid emitter/vault address: {exc}", 0.0
        if emitter_norm != vault_norm:
            return False, f"log emitter {emitter_norm} != configured vault {vault_norm}", 0.0
        if str(event.event_topic or "").strip().lower() != LOCKED_TO_QMC_TOPIC:
            return False, "event topic does not match LockedToQMC", 0.0

        # H1: Verify token is explicitly allowlisted & scale by exact token decimals
        route = cfg.get_token_route(event.token)
        if route is None:
            return False, f"token {event.token} is not allowlisted on {cfg.key}", 0.0
        token_norm = route.token_norm
        amt = route.scale_raw_amount(event.amount_raw)
        if amt <= 0:
            return False, "amount must be positive", 0.0

        # M4: Enforce finalized block bound (when required/provided), min_confirmations, & canonical block hash
        if finalized_block is not None:
            if int(event.block_number) > int(finalized_block):
                return False, f"block {event.block_number} exceeds finalized block {finalized_block}", 0.0
        elif cfg.require_finalized_tag:
            return False, "finalized_block tag required by spoke policy", 0.0

        confirmations = int(head_block) - int(event.block_number)
        if confirmations < int(cfg.min_confirmations):
            return False, f"insufficient confirmations ({confirmations} < {cfg.min_confirmations})", 0.0

        if canonical_block_hash_fn is not None:
            if not event.block_hash:
                return False, "event missing block_hash for canonical check", 0.0
            canonical_hash = canonical_block_hash_fn(int(event.block_number))
            if not canonical_hash or canonical_hash.lower().removeprefix("0x") != event.block_hash.lower().removeprefix("0x"):
                return False, f"block_hash mismatch at height {event.block_number} (reorg detected)", 0.0

        if not is_valid_qmc_address(event.qmc_recipient):
            return False, f"invalid 40-hex QMC recipient: {event.qmc_recipient!r}", 0.0
        if amt > float(route.max_single_release):
            return False, f"amount {amt} exceeds max_single_release {route.max_single_release} for {route.symbol}", 0.0

        pid = event.proof_id
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            existing = self._conn.execute(
                "SELECT status FROM processed_events WHERE proof_id=?", (pid,)
            ).fetchone()
            if existing is not None:
                self._conn.execute("ROLLBACK")
                return False, f"event proof_id {pid[:16]}... already processed ({existing[0]}, replay rejected)", 0.0

            row = self._conn.execute(
                "SELECT escrowed, released FROM escrow_balances WHERE chain_key=? AND token_addr=?",
                (k, token_norm),
            ).fetchone()
            avail = round(float(row[0]) - float(row[1]), 6) if row else 0.0
            if amt > avail + 1e-9:
                self._conn.execute("ROLLBACK")
                return (
                    False,
                    f"escrow solvency guard: requested {amt} {route.symbol} > available {avail} on {k}",
                    0.0,
                )

            wrow = self._conn.execute(
                "SELECT window_start, window_spent FROM daily_windows WHERE chain_key=? AND token_addr=?",
                (k, token_norm),
            ).fetchone()
            win_start, win_spent = (float(wrow[0]), float(wrow[1])) if wrow else (0.0, 0.0)
            if now_ts >= win_start + 86400.0:
                win_start = now_ts
                win_spent = 0.0
            if round(win_spent + amt, 6) > float(route.daily_release_cap):
                self._conn.execute("ROLLBACK")
                return (
                    False,
                    f"daily_release_cap exceeded for {route.symbol} on {k} ({win_spent + amt} > {route.daily_release_cap})",
                    0.0,
                )

            self._conn.execute(
                """
                INSERT INTO daily_windows(chain_key, token_addr, window_start, window_spent)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(chain_key, token_addr)
                DO UPDATE SET window_start=excluded.window_start, window_spent=excluded.window_spent
                """,
                (k, token_norm, win_start, round(win_spent + amt, 6)),
            )
            self._conn.execute(
                "UPDATE escrow_balances SET released = ROUND(released + ?, 6) WHERE chain_key=? AND token_addr=?",
                (amt, k, token_norm),
            )
            self._conn.execute(
                """
                INSERT INTO processed_events
                    (proof_id, chain_key, token_addr, chain_id, tx_hash, log_index, qmc_recipient, amount, status, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'reserved', ?)
                """,
                (pid, k, token_norm, event.chain_id, event.tx_hash, event.log_index, normalize_qmc_address(event.qmc_recipient), amt, now_ts),
            )
            self._conn.execute("COMMIT")
            return True, "ok", amt
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    def finalize_return(self, proof_id: str, status: str, qmc_tx: str = "") -> None:
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            self._conn.execute(
                "UPDATE processed_events SET status=?, qmc_tx=? WHERE proof_id=?",
                (status, qmc_tx, proof_id),
            )
            self._conn.execute("COMMIT")
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    def rollback_return(self, proof_id: str) -> None:
        """Undo a reserved return on QMC submit failure so escrow & retry remain intact (fixes M3)."""
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            row = self._conn.execute(
                "SELECT chain_key, token_addr, amount, status FROM processed_events WHERE proof_id=?",
                (proof_id,),
            ).fetchone()
            if not row or row[3] != "reserved":
                self._conn.execute("ROLLBACK")
                return
            k, token_norm, amt = str(row[0]), str(row[1]), float(row[2])
            self._conn.execute(
                "UPDATE escrow_balances SET released = MAX(0.0, ROUND(released - ?, 6)) WHERE chain_key=? AND token_addr=?",
                (amt, k, token_norm),
            )
            self._conn.execute(
                "UPDATE daily_windows SET window_spent = MAX(0.0, ROUND(window_spent - ?, 6)) WHERE chain_key=? AND token_addr=?",
                (amt, k, token_norm),
            )
            self._conn.execute("DELETE FROM processed_events WHERE proof_id=?", (proof_id,))
            self._conn.execute("COMMIT")
        except Exception:
            self._conn.execute("ROLLBACK")
            raise


# Backwards-compatible alias
ChainEscrowLedger = SqliteEscrowLedger


class MultiChainRelayer:
    """Hub-and-spoke two-way relayer policy orchestrator backed by SqliteEscrowLedger."""

    def __init__(
        self,
        spokes: Dict[str, ChainSpokeConfig],
        ledger: Optional[SqliteEscrowLedger] = None,
        qmc_release_callback: Optional[Callable[[SpokeLockEvent, float], Optional[str]]] = None,
        spoke_release_callback: Optional[Callable[[ChainSpokeConfig, Dict[str, object]], Optional[SpokeSubmitResult]]] = None,
        is_spoke_proof_used_fn: Optional[Callable[[ChainSpokeConfig, str], Optional[bool]]] = None,
        canonical_block_hash_fn: Optional[Callable[[str, int], Optional[str]]] = None,
    ) -> None:
        self.spokes = {k.lower(): v for k, v in spokes.items()}
        self.ledger = ledger or SqliteEscrowLedger(":memory:")
        self.qmc_release_callback = qmc_release_callback
        self.spoke_release_callback = spoke_release_callback
        self.is_spoke_proof_used_fn = is_spoke_proof_used_fn
        self.canonical_block_hash_fn = canonical_block_hash_fn

    def process_qmc_to_spoke(
        self,
        chain_key: str,
        pending_locks: Sequence[Dict[str, object]],
    ) -> Tuple[int, List[Dict[str, object]]]:
        """Relay pending QMC locks to a spoke chain. Credits escrow ONLY on confirmed receipt (M3)."""
        cfg = self.spokes.get(chain_key.lower())
        if not cfg or not cfg.enabled:
            return 0, []

        relayed_count = 0
        results: List[Dict[str, object]] = []
        for lock in pending_locks:
            bridge_id = str(lock.get("bridge_id") or "")
            recipient = str(lock.get("evm_recipient") or "")
            token_addr = str(lock.get("token") or ZERO_ADDRESS)
            amount = float(lock.get("amount") or 0.0)
            route = cfg.get_token_route(token_addr)
            if not bridge_id or not _EVM_ADDR_RE.match(recipient) or amount <= 0 or route is None:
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

            res = self.spoke_release_callback(cfg, dict(lock))
            if res and res.confirmed and int(res.receipt_status) == 1 and res.tx_hash:
                self.ledger.credit_escrow(cfg.key, route.token_norm, amount)
                relayed_count += 1
                results.append({"bridge_id": bridge_id, "status": "relayed_confirmed", "spoke_tx": res.tx_hash})
            elif res and res.tx_hash:
                # Submitted but NOT yet confirmed -> do NOT credit escrow yet (M3)!
                results.append({"bridge_id": bridge_id, "status": "pending_confirmation", "spoke_tx": res.tx_hash})
            else:
                results.append({"bridge_id": bridge_id, "status": "relay_failed"})

        return relayed_count, results

    def process_spoke_to_qmc(
        self,
        chain_key: str,
        events: Sequence[SpokeLockEvent],
        *,
        head_block: int,
        finalized_block: Optional[int] = None,
        now: Optional[float] = None,
    ) -> Tuple[int, List[Dict[str, object]]]:
        """Process finalized LockedToQMC events back onto QMC with atomic rollback on QMC submit failure (M3)."""
        cfg = self.spokes.get(chain_key.lower())
        if not cfg:
            return 0, []

        hash_checker = (
            (lambda blk_num: self.canonical_block_hash_fn(cfg.key, blk_num))
            if self.canonical_block_hash_fn is not None
            else None
        )

        released_count = 0
        results: List[Dict[str, object]] = []
        for ev in events:
            ok, reason, scaled_amt = self.ledger.reserve_return(
                cfg,
                ev,
                head_block=head_block,
                finalized_block=finalized_block,
                canonical_block_hash_fn=hash_checker,
                now=now,
            )
            if not ok:
                results.append({"proof_id": ev.proof_id if ev.tx_hash else "", "status": "rejected", "reason": reason})
                continue

            if cfg.auto_release_on_qmc and self.qmc_release_callback is not None:
                try:
                    qmc_tx = self.qmc_release_callback(ev, scaled_amt)
                except Exception as exc:
                    logger.error("QMC release callback error for %s: %s", ev.proof_id, exc)
                    qmc_tx = None
                if qmc_tx:
                    self.ledger.finalize_return(ev.proof_id, "released_on_qmc", qmc_tx=qmc_tx)
                    released_count += 1
                    results.append({"proof_id": ev.proof_id, "status": "released_on_qmc", "qmc_tx": qmc_tx, "amount": scaled_amt})
                else:
                    # M3 fix: roll back reservation cleanly so escrow & retry path stay intact!
                    self.ledger.rollback_return(ev.proof_id)
                    results.append({"proof_id": ev.proof_id, "status": "qmc_submit_failed_rolled_back"})
            else:
                self.ledger.finalize_return(ev.proof_id, "verified_queued_manual")
                results.append({"proof_id": ev.proof_id, "status": "verified_queued_manual", "amount": scaled_amt})

        return released_count, results
