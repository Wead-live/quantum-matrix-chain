"""Staged Two-Way Multi-Chain Relayer Policy & SQLite Persistence Library for QMC.

IMPORTANT STATUS NOTE:
  This module is a standalone relayer policy, verification, and SQLite-persisted
  accounting library ready for integration into a future multi-chain daemon. It is
  NOT yet wired to a running mainnet daemon; mainnet Soneium (1868) and QMC (7771)
  remain unchanged pending external audit.

Security hardening (closing H1/H2/M3/M4 and N1-N6):
  - H1: Strict per-chain TokenRoute allowlist with exact decimals, per-(chain, token)
        isolation, log_emitter == vault_contract, and LockedToQMC topic checks.
  - H2: Atomic SQLite WAL persistence (SqliteEscrowLedger) across restarts.
  - N1/N2: NEVER deletes a replay key on an ambiguous failure (timeout/crash).
        Distinguishes definitive pre-broadcast rejection (safe rollback) from
        unknown broadcast outcome (marked 'submit_unknown', replay key kept locked)
        and provides explicit reconcile_pending_returns() against QMC chain state.
  - N3: Tracks outbound QMC->spoke relays in SQLite ('pending_confirmation' ->
        'credited') with reconcile_outbound_relays() so delayed confirmations credit
        escrow exactly once.
  - N4: Stores reservation window_start; rollbacks decrement daily window_spent
        only if the reservation belongs to the current window.
  - N5: Exact arbitrary-precision integer raw units (stored as TEXT in SQLite) end
        to end — zero float/REAL drift, zero half-even over-crediting, zero lost dust.
        Human/6-dp conversion uses explicit ROUND_FLOOR.
  - N6: Origin-aware invariants ('qmc' vs 'spoke' native assets) and passes full
        (event, TokenRoute, amount_raw) to qmc_release_callback.
"""

from __future__ import annotations

import hashlib
import logging
import re
import sqlite3
import time
from dataclasses import dataclass
from decimal import Decimal, ROUND_FLOOR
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
    """Allowlisted asset route on a spoke chain using exact integer raw units (N5, N6).

    origin:
      - "qmc":   QMC-origin asset (e.g. QWD wrapped on spoke). QMC->spoke credits
                 escrow; spoke->QMC unlocks strictly <= escrowed raw units.
      - "spoke": Spoke-origin asset (e.g. ETH->qETH, USDC->qUSDC). Spoke->QMC
                 locks in spoke vault and mints wrapped asset on QMC (increasing
                 spoke_locked_raw); QMC->spoke burns wrapped and unlocks strictly
                 <= spoke_locked_raw.
    """

    token_address: str  # ZERO_ADDRESS for native gas coin, else ERC-20 address
    symbol: str
    decimals: int
    qmc_asset: str  # e.g. "QWD", "qETH", "qUSDC"
    max_single_release_raw: int
    daily_release_cap_raw: int
    origin: str = "qmc"  # "qmc" | "spoke"
    enabled: bool = True

    def __post_init__(self) -> None:
        if self.decimals < 0 or self.decimals > 36:
            raise ValueError(f"Unsupported decimals: {self.decimals}")
        if self.origin not in ("qmc", "spoke"):
            raise ValueError(f"Unsupported origin: {self.origin!r}")
        if self.max_single_release_raw <= 0 or self.daily_release_cap_raw <= 0:
            raise ValueError("Caps must be positive integer raw units")

    @property
    def token_norm(self) -> str:
        return _norm_evm_addr(self.token_address)

    def format_floor(self, amount_raw: int, places: int = 6) -> Decimal:
        """Convert exact integer raw units to display Decimal using ROUND_FLOOR (never rounds up)."""
        q = Decimal(10) ** (-places)
        val = Decimal(int(amount_raw)) / (Decimal(10) ** int(self.decimals))
        return val.quantize(q, rounding=ROUND_FLOOR)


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
    "soneium": ChainSpokeConfig(key="soneium", name="Soneium", chain_id=1868, native_symbol="ETH", rpc_url="https://rpc.soneium.org/", min_confirmations=64, enabled=False),
    "base": ChainSpokeConfig(key="base", name="Base", chain_id=8453, native_symbol="ETH", rpc_url="https://mainnet.base.org", min_confirmations=64, enabled=False),
    "arbitrum": ChainSpokeConfig(key="arbitrum", name="Arbitrum One", chain_id=42161, native_symbol="ETH", rpc_url="https://arb1.arbitrum.io/rpc", min_confirmations=64, enabled=False),
    "optimism": ChainSpokeConfig(key="optimism", name="OP Mainnet", chain_id=10, native_symbol="ETH", rpc_url="https://mainnet.optimism.io", min_confirmations=64, enabled=False),
    "bnb": ChainSpokeConfig(key="bnb", name="BNB Smart Chain", chain_id=56, native_symbol="BNB", rpc_url="https://bsc-dataseed.binance.org", min_confirmations=32, enabled=False),
    "polygon": ChainSpokeConfig(key="polygon", name="Polygon PoS", chain_id=137, native_symbol="POL", rpc_url="https://polygon-rpc.com", min_confirmations=128, enabled=False),
    "ethereum": ChainSpokeConfig(key="ethereum", name="Ethereum Mainnet", chain_id=1, native_symbol="ETH", min_confirmations=64, enabled=False),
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
    """Outcome of submitting a QMC->spoke relay tx."""

    tx_hash: str
    confirmed: bool = False
    receipt_status: int = 0


@dataclass(frozen=True)
class QmcSubmitResult:
    """Explicit outcome of submitting a spoke->QMC release/mint tx (fixes N1).

    status:
      - "confirmed":             Broadcast and accepted on QMC (qmc_tx required).
      - "pre_broadcast_rejected": Definitively rejected BEFORE any tx was broadcast
                                 (safe to roll back reservation).
      - "unknown":               Ambiguous outcome (network/RPC timeout after send).
                                 Replay key stays LOCKED as 'submit_unknown' until
                                 reconcile_pending_returns() verifies QMC chain state.
    """

    status: str  # "confirmed" | "pre_broadcast_rejected" | "unknown"
    qmc_tx: str = ""
    error: str = ""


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
    """SQLite WAL-persisted integer-raw-unit ledger for two-way multi-chain accounting."""

    def __init__(self, db_path: str = ":memory:") -> None:
        self.db_path = db_path
        self._conn = sqlite3.connect(db_path, isolation_level=None)
        if db_path != ":memory:":
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=FULL")
        self._init_schema()

    def _init_schema(self) -> None:
        # All raw token amounts are stored as exact decimal-string integers (arbitrary 256-bit precision, N5).
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS escrow_balances (
                chain_key TEXT NOT NULL,
                token_addr TEXT NOT NULL,
                escrowed_raw TEXT NOT NULL DEFAULT '0',
                released_raw TEXT NOT NULL DEFAULT '0',
                PRIMARY KEY (chain_key, token_addr)
            );
            CREATE TABLE IF NOT EXISTS daily_windows (
                chain_key TEXT NOT NULL,
                token_addr TEXT NOT NULL,
                window_start REAL NOT NULL DEFAULT 0.0,
                window_spent_raw TEXT NOT NULL DEFAULT '0',
                PRIMARY KEY (chain_key, token_addr)
            );
            CREATE TABLE IF NOT EXISTS processed_events (
                proof_id TEXT PRIMARY KEY,
                chain_key TEXT NOT NULL,
                token_addr TEXT NOT NULL,
                origin TEXT NOT NULL,
                chain_id INTEGER NOT NULL,
                tx_hash TEXT NOT NULL,
                log_index INTEGER NOT NULL,
                qmc_recipient TEXT NOT NULL,
                amount_raw TEXT NOT NULL,
                window_start REAL NOT NULL,
                status TEXT NOT NULL,
                qmc_tx TEXT DEFAULT '',
                created_at REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS outbound_relays (
                bridge_id TEXT PRIMARY KEY,
                chain_key TEXT NOT NULL,
                token_addr TEXT NOT NULL,
                origin TEXT NOT NULL,
                amount_raw TEXT NOT NULL,
                spoke_tx TEXT DEFAULT '',
                status TEXT NOT NULL,
                created_at REAL NOT NULL
            );
            """
        )

    def close(self) -> None:
        self._conn.close()

    def _get_escrow_pair(self, k: str, t: str) -> Tuple[int, int]:
        row = self._conn.execute(
            "SELECT escrowed_raw, released_raw FROM escrow_balances WHERE chain_key=? AND token_addr=?",
            (k, t),
        ).fetchone()
        if not row:
            return 0, 0
        return int(row[0]), int(row[1])

    def _set_escrow_pair(self, k: str, t: str, escrowed: int, released: int) -> None:
        self._conn.execute(
            """
            INSERT INTO escrow_balances(chain_key, token_addr, escrowed_raw, released_raw)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(chain_key, token_addr)
            DO UPDATE SET escrowed_raw=excluded.escrowed_raw, released_raw=excluded.released_raw
            """,
            (k, t, str(int(escrowed)), str(int(released))),
        )

    def credit_escrow_raw(self, chain_key: str, token_address: str, amount_raw: int) -> None:
        if int(amount_raw) <= 0:
            raise ValueError("Escrow credit must be positive integer raw units")
        k = chain_key.lower()
        t = _norm_evm_addr(token_address)
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            esc, rel = self._get_escrow_pair(k, t)
            self._set_escrow_pair(k, t, esc + int(amount_raw), rel)
            self._conn.execute("COMMIT")
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    def available_escrow_raw(self, chain_key: str, token_address: str) -> int:
        esc, rel = self._get_escrow_pair(chain_key.lower(), _norm_evm_addr(token_address))
        return esc - rel

    def record_outbound_relay(
        self,
        bridge_id: str,
        chain_key: str,
        token_address: str,
        origin: str,
        amount_raw: int,
        spoke_tx: str,
        confirmed: bool,
    ) -> str:
        """Track QMC->spoke relay idempotently so pending confirmations credit escrow exactly once (N3)."""
        k = chain_key.lower()
        t = _norm_evm_addr(token_address)
        amt = int(amount_raw)
        if amt <= 0:
            raise ValueError("amount_raw must be positive")
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            row = self._conn.execute(
                "SELECT status FROM outbound_relays WHERE bridge_id=?", (bridge_id,)
            ).fetchone()
            if row and row[0] == "credited":
                self._conn.execute("COMMIT")
                return "already_credited"

            if confirmed:
                esc, rel = self._get_escrow_pair(k, t)
                if origin == "qmc":
                    # QMC->spoke locks QWD on QMC & mints wrapped on spoke -> increases returnable escrow
                    self._set_escrow_pair(k, t, esc + amt, rel)
                else:
                    # Spoke-origin asset returning from QMC to spoke unlocks spoke vault liquidity
                    if amt > esc - rel:
                        self._conn.execute("ROLLBACK")
                        raise ValueError("spoke-origin unlock exceeds recorded spoke locked liquidity")
                    self._set_escrow_pair(k, t, esc, rel + amt)
                new_status = "credited"
            else:
                new_status = "pending_confirmation"

            self._conn.execute(
                """
                INSERT INTO outbound_relays(bridge_id, chain_key, token_addr, origin, amount_raw, spoke_tx, status, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(bridge_id)
                DO UPDATE SET spoke_tx=excluded.spoke_tx, status=excluded.status
                """,
                (bridge_id, k, t, origin, str(amt), spoke_tx, new_status, time.time()),
            )
            self._conn.execute("COMMIT")
            return new_status
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    def get_pending_outbound_relays(self, chain_key: str) -> List[Dict[str, object]]:
        rows = self._conn.execute(
            "SELECT bridge_id, token_addr, origin, amount_raw, spoke_tx FROM outbound_relays WHERE chain_key=? AND status='pending_confirmation'",
            (chain_key.lower(),),
        ).fetchall()
        return [
            {
                "bridge_id": r[0],
                "token_addr": r[1],
                "origin": r[2],
                "amount_raw": int(r[3]),
                "spoke_tx": r[4],
            }
            for r in rows
        ]

    def get_outbound_status(self, bridge_id: str) -> Optional[str]:
        row = self._conn.execute(
            "SELECT status FROM outbound_relays WHERE bridge_id=?", (bridge_id,)
        ).fetchone()
        return str(row[0]) if row else None

    def reserve_return(
        self,
        cfg: ChainSpokeConfig,
        event: SpokeLockEvent,
        *,
        head_block: int,
        finalized_block: Optional[int] = None,
        canonical_block_hash_fn: Optional[Callable[[int], Optional[str]]] = None,
        now: Optional[float] = None,
    ) -> Tuple[bool, str, Optional[TokenRoute]]:
        """Validate invariants and atomically reserve integer raw units + replay lock (phase 1)."""
        now_ts = time.time() if now is None else float(now)
        k = cfg.key.lower()

        if not cfg.enabled:
            return False, f"spoke chain {cfg.key} is disabled", None
        if not cfg.vault_contract:
            return False, f"vault_contract not configured for {cfg.key}", None
        if int(event.chain_id) != int(cfg.chain_id):
            return False, f"chain_id mismatch ({event.chain_id} != {cfg.chain_id})", None
        if int(event.tx_status) != 1:
            return False, "source EVM transaction reverted (status != 1)", None

        try:
            emitter_norm = _norm_evm_addr(event.log_emitter)
            vault_norm = _norm_evm_addr(cfg.vault_contract)
        except ValueError as exc:
            return False, f"invalid emitter/vault address: {exc}", None
        if emitter_norm != vault_norm:
            return False, f"log emitter {emitter_norm} != configured vault {vault_norm}", None
        if str(event.event_topic or "").strip().lower() != LOCKED_TO_QMC_TOPIC:
            return False, "event topic does not match LockedToQMC", None

        route = cfg.get_token_route(event.token)
        if route is None:
            return False, f"token {event.token} is not allowlisted on {cfg.key}", None
        token_norm = route.token_norm
        amt_raw = int(event.amount_raw)
        if amt_raw <= 0:
            return False, "amount_raw must be positive", None

        if finalized_block is not None:
            if int(event.block_number) > int(finalized_block):
                return False, f"block {event.block_number} exceeds finalized block {finalized_block}", None
        elif cfg.require_finalized_tag:
            return False, "finalized_block tag required by spoke policy", None

        confirmations = int(head_block) - int(event.block_number)
        if confirmations < int(cfg.min_confirmations):
            return False, f"insufficient confirmations ({confirmations} < {cfg.min_confirmations})", None

        if canonical_block_hash_fn is not None:
            if not event.block_hash:
                return False, "event missing block_hash for canonical check", None
            canonical_hash = canonical_block_hash_fn(int(event.block_number))
            if not canonical_hash or canonical_hash.lower().removeprefix("0x") != event.block_hash.lower().removeprefix("0x"):
                return False, f"block_hash mismatch at height {event.block_number} (reorg detected)", None

        if not is_valid_qmc_address(event.qmc_recipient):
            return False, f"invalid 40-hex QMC recipient: {event.qmc_recipient!r}", None
        if amt_raw > int(route.max_single_release_raw):
            return False, f"amount_raw {amt_raw} exceeds max_single_release_raw {route.max_single_release_raw} for {route.symbol}", None

        pid = event.proof_id
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            existing = self._conn.execute(
                "SELECT status FROM processed_events WHERE proof_id=?", (pid,)
            ).fetchone()
            if existing is not None:
                self._conn.execute("ROLLBACK")
                return False, f"event proof_id {pid[:16]}... already processed ({existing[0]}, replay rejected)", None

            esc_raw, rel_raw = self._get_escrow_pair(k, token_norm)
            if route.origin == "qmc":
                # Returning QMC-origin QWD: must not exceed escrowed QWD for this spoke
                avail = esc_raw - rel_raw
                if amt_raw > avail:
                    self._conn.execute("ROLLBACK")
                    return (
                        False,
                        f"escrow solvency guard: requested {amt_raw} > available {avail} raw units of {route.symbol} on {k}",
                        None,
                    )

            wrow = self._conn.execute(
                "SELECT window_start, window_spent_raw FROM daily_windows WHERE chain_key=? AND token_addr=?",
                (k, token_norm),
            ).fetchone()
            win_start, win_spent = (float(wrow[0]), int(wrow[1])) if wrow else (0.0, 0)
            if now_ts >= win_start + 86400.0:
                win_start = now_ts
                win_spent = 0
            if win_spent + amt_raw > int(route.daily_release_cap_raw):
                self._conn.execute("ROLLBACK")
                return (
                    False,
                    f"daily_release_cap exceeded for {route.symbol} on {k} ({win_spent + amt_raw} > {route.daily_release_cap_raw})",
                    None,
                )

            self._conn.execute(
                """
                INSERT INTO daily_windows(chain_key, token_addr, window_start, window_spent_raw)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(chain_key, token_addr)
                DO UPDATE SET window_start=excluded.window_start, window_spent_raw=excluded.window_spent_raw
                """,
                (k, token_norm, win_start, str(win_spent + amt_raw)),
            )
            if route.origin == "qmc":
                self._set_escrow_pair(k, t=token_norm, escrowed=esc_raw, released=rel_raw + amt_raw)
            else:
                # Spoke-origin lock increases spoke_locked_raw backing wrapped qETH/qUSDC on QMC (N6)
                self._set_escrow_pair(k, t=token_norm, escrowed=esc_raw + amt_raw, released=rel_raw)

            self._conn.execute(
                """
                INSERT INTO processed_events
                    (proof_id, chain_key, token_addr, origin, chain_id, tx_hash, log_index, qmc_recipient, amount_raw, window_start, status, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'reserved', ?)
                """,
                (
                    pid,
                    k,
                    token_norm,
                    route.origin,
                    event.chain_id,
                    event.tx_hash,
                    event.log_index,
                    normalize_qmc_address(event.qmc_recipient),
                    str(amt_raw),
                    win_start,
                    now_ts,
                ),
            )
            self._conn.execute("COMMIT")
            return True, "ok", route
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    def mark_return_status(self, proof_id: str, status: str, qmc_tx: str = "") -> None:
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

    def get_unreconciled_returns(self, chain_key: str) -> List[Dict[str, object]]:
        """List 'reserved' or 'submit_unknown' rows needing reconciliation after crash/timeout (N1/N2)."""
        rows = self._conn.execute(
            "SELECT proof_id, token_addr, origin, amount_raw, qmc_recipient, status FROM processed_events WHERE chain_key=? AND status IN ('reserved', 'submit_unknown')",
            (chain_key.lower(),),
        ).fetchall()
        return [
            {
                "proof_id": r[0],
                "token_addr": r[1],
                "origin": r[2],
                "amount_raw": int(r[3]),
                "qmc_recipient": r[4],
                "status": r[5],
            }
            for r in rows
        ]

    def rollback_return(self, proof_id: str, *, allow_unknown: bool = False) -> bool:
        """Undo a reservation ONLY on definitive pre-broadcast failure or explicit reconciled non-existence (N1/N4)."""
        allowed_statuses = ("reserved", "submit_unknown") if allow_unknown else ("reserved",)
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            row = self._conn.execute(
                "SELECT chain_key, token_addr, origin, amount_raw, window_start, status FROM processed_events WHERE proof_id=?",
                (proof_id,),
            ).fetchone()
            if not row or row[5] not in allowed_statuses:
                self._conn.execute("ROLLBACK")
                return False
            k, token_norm, origin, amt_raw, res_win_start = (
                str(row[0]),
                str(row[1]),
                str(row[2]),
                int(row[3]),
                float(row[4]),
            )
            esc_raw, rel_raw = self._get_escrow_pair(k, token_norm)
            if origin == "qmc":
                self._set_escrow_pair(k, token_norm, esc_raw, max(0, rel_raw - amt_raw))
            else:
                self._set_escrow_pair(k, token_norm, max(0, esc_raw - amt_raw), rel_raw)

            # N4 fix: ONLY decrement daily_windows.window_spent_raw if window_start matches!
            wrow = self._conn.execute(
                "SELECT window_start, window_spent_raw FROM daily_windows WHERE chain_key=? AND token_addr=?",
                (k, token_norm),
            ).fetchone()
            if wrow and abs(float(wrow[0]) - res_win_start) < 1e-6:
                new_spent = max(0, int(wrow[1]) - amt_raw)
                self._conn.execute(
                    "UPDATE daily_windows SET window_spent_raw=? WHERE chain_key=? AND token_addr=?",
                    (str(new_spent), k, token_norm),
                )

            self._conn.execute("DELETE FROM processed_events WHERE proof_id=?", (proof_id,))
            self._conn.execute("COMMIT")
            return True
        except Exception:
            self._conn.execute("ROLLBACK")
            raise


ChainEscrowLedger = SqliteEscrowLedger


class MultiChainRelayer:
    """Hub-and-spoke two-way relayer policy orchestrator backed by SqliteEscrowLedger."""

    def __init__(
        self,
        spokes: Dict[str, ChainSpokeConfig],
        ledger: Optional[SqliteEscrowLedger] = None,
        qmc_release_callback: Optional[Callable[[SpokeLockEvent, TokenRoute, int], QmcSubmitResult]] = None,
        spoke_release_callback: Optional[Callable[[ChainSpokeConfig, TokenRoute, Dict[str, object]], Optional[SpokeSubmitResult]]] = None,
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
        """Relay pending QMC locks to a spoke chain with persistent pending_confirmation tracking (N3)."""
        cfg = self.spokes.get(chain_key.lower())
        if not cfg or not cfg.enabled:
            return 0, []

        relayed_count = 0
        results: List[Dict[str, object]] = []
        for lock in pending_locks:
            bridge_id = str(lock.get("bridge_id") or "")
            recipient = str(lock.get("evm_recipient") or "")
            token_addr = str(lock.get("token") or ZERO_ADDRESS)
            amount_raw = int(lock.get("amount_raw") or 0)
            route = cfg.get_token_route(token_addr)
            if not bridge_id or not _EVM_ADDR_RE.match(recipient) or amount_raw <= 0 or route is None:
                results.append({"bridge_id": bridge_id, "status": "skipped_invalid"})
                continue

            prior = self.ledger.get_outbound_status(bridge_id)
            if prior == "credited":
                results.append({"bridge_id": bridge_id, "status": "already_credited"})
                continue

            if self.is_spoke_proof_used_fn is not None:
                already_done = self.is_spoke_proof_used_fn(cfg, bridge_id)
                if already_done is None:
                    results.append({"bridge_id": bridge_id, "status": "rpc_unavailable"})
                    continue
                if already_done:
                    # N3 fix: if a prior pending_confirmation tx mined on-chain, credit it now exactly once!
                    if prior == "pending_confirmation":
                        st = self.ledger.record_outbound_relay(bridge_id, cfg.key, route.token_norm, route.origin, amount_raw, "confirmed_on_chain", confirmed=True)
                        if st == "credited":
                            relayed_count += 1
                        results.append({"bridge_id": bridge_id, "status": "reconciled_credited"})
                    else:
                        results.append({"bridge_id": bridge_id, "status": "already_on_chain"})
                    continue

            if self.spoke_release_callback is None:
                results.append({"bridge_id": bridge_id, "status": "no_callback"})
                continue

            res = self.spoke_release_callback(cfg, route, dict(lock))
            if res and res.tx_hash and res.confirmed and int(res.receipt_status) == 1:
                st = self.ledger.record_outbound_relay(bridge_id, cfg.key, route.token_norm, route.origin, amount_raw, res.tx_hash, confirmed=True)
                if st == "credited":
                    relayed_count += 1
                results.append({"bridge_id": bridge_id, "status": "relayed_confirmed", "spoke_tx": res.tx_hash})
            elif res and res.tx_hash:
                self.ledger.record_outbound_relay(bridge_id, cfg.key, route.token_norm, route.origin, amount_raw, res.tx_hash, confirmed=False)
                results.append({"bridge_id": bridge_id, "status": "pending_confirmation", "spoke_tx": res.tx_hash})
            else:
                results.append({"bridge_id": bridge_id, "status": "relay_failed"})

        return relayed_count, results

    def reconcile_outbound_relays(
        self,
        chain_key: str,
        receipt_lookup_fn: Callable[[str], Optional[int]],
    ) -> int:
        """Confirm previously 'pending_confirmation' outbound relays once mined (N3).

        receipt_lookup_fn(spoke_tx) returns 1 (success), 0 (reverted), or None (still pending).
        """
        cfg = self.spokes.get(chain_key.lower())
        if not cfg:
            return 0
        credited = 0
        for row in self.ledger.get_pending_outbound_relays(cfg.key):
            rcpt_status = receipt_lookup_fn(str(row["spoke_tx"]))
            if rcpt_status == 1:
                st = self.ledger.record_outbound_relay(
                    str(row["bridge_id"]),
                    cfg.key,
                    str(row["token_addr"]),
                    str(row["origin"]),
                    int(row["amount_raw"]),
                    str(row["spoke_tx"]),
                    confirmed=True,
                )
                if st == "credited":
                    credited += 1
        return credited

    def process_spoke_to_qmc(
        self,
        chain_key: str,
        events: Sequence[SpokeLockEvent],
        *,
        head_block: int,
        finalized_block: Optional[int] = None,
        now: Optional[float] = None,
    ) -> Tuple[int, List[Dict[str, object]]]:
        """Process finalized LockedToQMC events back onto QMC (fail-safe on unknown broadcast, N1/N2/N6)."""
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
            ok, reason, route = self.ledger.reserve_return(
                cfg,
                ev,
                head_block=head_block,
                finalized_block=finalized_block,
                canonical_block_hash_fn=hash_checker,
                now=now,
            )
            if not ok or route is None:
                results.append({"proof_id": ev.proof_id if ev.tx_hash else "", "status": "rejected", "reason": reason})
                continue

            if cfg.auto_release_on_qmc and self.qmc_release_callback is not None:
                try:
                    sub = self.qmc_release_callback(ev, route, int(ev.amount_raw))
                except Exception as exc:
                    # N1 FIX: Exception/timeout is AMBIGUOUS — NEVER delete replay key!
                    logger.error("Ambiguous QMC release error for %s: %s", ev.proof_id, exc)
                    self.ledger.mark_return_status(ev.proof_id, "submit_unknown")
                    results.append({"proof_id": ev.proof_id, "status": "submit_unknown_locked"})
                    continue

                if sub.status == "confirmed" and sub.qmc_tx:
                    self.ledger.mark_return_status(ev.proof_id, "released_on_qmc", qmc_tx=sub.qmc_tx)
                    released_count += 1
                    results.append({
                        "proof_id": ev.proof_id,
                        "status": "released_on_qmc",
                        "qmc_tx": sub.qmc_tx,
                        "qmc_asset": route.qmc_asset,
                        "amount_raw": int(ev.amount_raw),
                    })
                elif sub.status == "pre_broadcast_rejected":
                    # Definitive pre-broadcast rejection -> safe to roll back reservation
                    self.ledger.rollback_return(ev.proof_id, allow_unknown=False)
                    results.append({"proof_id": ev.proof_id, "status": "pre_broadcast_rejected_rolled_back"})
                else:
                    # Unknown outcome -> keep replay key locked until reconcile_pending_returns()!
                    self.ledger.mark_return_status(ev.proof_id, "submit_unknown")
                    results.append({"proof_id": ev.proof_id, "status": "submit_unknown_locked"})
            else:
                self.ledger.mark_return_status(ev.proof_id, "verified_queued_manual")
                results.append({
                    "proof_id": ev.proof_id,
                    "status": "verified_queued_manual",
                    "qmc_asset": route.qmc_asset,
                    "amount_raw": int(ev.amount_raw),
                })

        return released_count, results

    def reconcile_pending_returns(
        self,
        chain_key: str,
        lookup_qmc_release_fn: Callable[[str], Tuple[str, str]],
    ) -> List[Dict[str, object]]:
        """Reconcile crashed ('reserved') or timed-out ('submit_unknown') returns against QMC chain state (N1/N2).

        lookup_qmc_release_fn(proof_id) returns:
          - ("found", qmc_tx_hash)     -> finalize as 'released_on_qmc' (zero double-release!)
          - ("confirmed_absent", "")   -> definitively absent on QMC; safe rollback for clean retry
          - ("pending", "")            -> still indeterminate; leave locked
        """
        outcomes: List[Dict[str, object]] = []
        for row in self.ledger.get_unreconciled_returns(chain_key):
            pid = str(row["proof_id"])
            state, qmc_tx = lookup_qmc_release_fn(pid)
            if state == "found" and qmc_tx:
                self.ledger.mark_return_status(pid, "released_on_qmc", qmc_tx=qmc_tx)
                outcomes.append({"proof_id": pid, "action": "finalized_found", "qmc_tx": qmc_tx})
            elif state == "confirmed_absent":
                self.ledger.rollback_return(pid, allow_unknown=True)
                outcomes.append({"proof_id": pid, "action": "rolled_back_for_retry"})
            else:
                outcomes.append({"proof_id": pid, "action": "still_locked"})
        return outcomes
