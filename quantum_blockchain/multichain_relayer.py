"""Staged Two-Way Multi-Chain Relayer Policy & SQLite Persistence Library for QMC.

IMPORTANT STATUS NOTE:
  This module is a standalone relayer policy, verification, and SQLite-persisted
  accounting library ready for integration into a future multi-chain daemon. It is
  NOT yet wired to a running mainnet daemon; mainnet Soneium (1868) and QMC (7771)
  remain unchanged pending external audit.

Security hardening (closing H1/H2/M3/M4, N1-N6, and R1-R5):
  - H1/N6: Strict per-chain TokenRoute allowlist with exact decimals, origin-aware
        invariants ('qmc' vs 'spoke'), per-(chain, token) isolation, emitter == vault,
        LockedToQMC topic checks, and full (event, route, amount_raw) callback args.
  - H2/N5: Durable SQLite WAL persistence using exact integer raw units (TEXT) and
        ROUND_FLOOR display formatting (zero float drift, zero over-crediting).
  - N1/N2/R1/R2: Ambiguous QMC failures (exceptions, timeouts, None, or malformed
        returns) lock as 'submit_unknown' without deleting replay keys; reconciliation
        requires a minimum grace-period age (default 300s) before accepting
        'confirmed_absent' (production daemons must pair with a QMC-side proof_id
        nullifier).
  - N3/R3/R4/R5: Outbound relays reserve BEFORE calling spoke_release_callback
        (checking spoke-origin backing upfront, zero duplicate spoke submissions while
        pending, reverted receipt_status==0 marked 'reverted' with reserve rollback,
        crash-before-record recovery, single-rollback SQLite guard, and optional
        VerifiedSpokeReceipt emitter/finality/amount verification).
  - N4: Window-aware rollback (decrements window_spent_raw only on matching window_start).
"""

from __future__ import annotations

import hashlib
import logging
import re
import sqlite3
import time
from dataclasses import dataclass
from decimal import Decimal, ROUND_FLOOR
from typing import Callable, Dict, List, Optional, Sequence, Tuple, Union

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
    """Allowlisted asset route on a spoke chain using exact integer raw units (N5, N6)."""

    token_address: str
    symbol: str
    decimals: int
    qmc_asset: str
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
        """Convert exact integer raw units to display Decimal using ROUND_FLOOR."""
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
    require_verified_receipt: bool = False
    min_reconcile_age_sec: float = 300.0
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
class VerifiedSpokeReceipt:
    """Verified finalized spoke receipt (addresses R5: emitter, finality & amount checked)."""

    receipt_status: int  # 1 = success, 0 = reverted
    emitter: str = ""
    verified_amount_raw: Optional[int] = None
    finalized: bool = False


@dataclass(frozen=True)
class SpokeSubmitResult:
    """Outcome of submitting a QMC->spoke relay tx."""

    tx_hash: str
    confirmed: bool = False
    receipt_status: int = 0
    emitter: str = ""
    verified_amount_raw: Optional[int] = None
    finalized: bool = False


@dataclass(frozen=True)
class QmcSubmitResult:
    """Explicit outcome of submitting a spoke->QMC release/mint tx."""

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

    def _safe_rollback(self) -> None:
        """Roll back active SQLite transaction safely without double-ROLLBACK error (fixes R4)."""
        if self._conn.in_transaction:
            self._conn.execute("ROLLBACK")

    def _init_schema(self) -> None:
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
                broadcast_started_at REAL NOT NULL DEFAULT 0.0,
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
            self._safe_rollback()
            raise

    def available_escrow_raw(self, chain_key: str, token_address: str) -> int:
        esc, rel = self._get_escrow_pair(chain_key.lower(), _norm_evm_addr(token_address))
        return esc - rel

    # ------------------------------------------------------------------
    # Outbound (QMC -> Spoke) Pre-Submit Reservation & Reconciliation (R3/R4)
    # ------------------------------------------------------------------

    def reserve_outbound_relay(
        self,
        bridge_id: str,
        chain_key: str,
        token_address: str,
        origin: str,
        amount_raw: int,
        now: Optional[float] = None,
    ) -> Tuple[str, str]:
        """Reserve outbound relay BEFORE calling spoke_release_callback (fixes R3 & R4).

        Returns (state, existing_spoke_tx):
          - ("reserved", "")                     -> safe to submit to spoke chain
          - ("already_credited", tx)             -> already completed
          - ("already_pending", tx)              -> in flight; DO NOT re-submit!
          - ("insufficient_spoke_backing", "")   -> spoke-origin unlock exceeds backing (no tx sent)
        """
        k = chain_key.lower()
        t = _norm_evm_addr(token_address)
        amt = int(amount_raw)
        if amt <= 0:
            raise ValueError("amount_raw must be positive")
        now_ts = time.time() if now is None else float(now)

        self._conn.execute("BEGIN IMMEDIATE")
        try:
            row = self._conn.execute(
                "SELECT status, spoke_tx FROM outbound_relays WHERE bridge_id=?", (bridge_id,)
            ).fetchone()
            if row:
                st, stx = str(row[0]), str(row[1] or "")
                if st == "credited":
                    self._conn.execute("COMMIT")
                    return "already_credited", stx
                if st == "pending_confirmation":
                    self._conn.execute("COMMIT")
                    return "already_pending", stx

            if origin == "spoke":
                esc, rel = self._get_escrow_pair(k, t)
                if amt > esc - rel:
                    self._safe_rollback()
                    return "insufficient_spoke_backing", ""
                # Reserve spoke-origin backing upfront BEFORE submitting to spoke chain (R4)
                self._set_escrow_pair(k, t, esc, rel + amt)

            self._conn.execute(
                """
                INSERT INTO outbound_relays(bridge_id, chain_key, token_addr, origin, amount_raw, spoke_tx, status, created_at)
                VALUES (?, ?, ?, ?, ?, '', 'pending_confirmation', ?)
                ON CONFLICT(bridge_id)
                DO UPDATE SET spoke_tx='', status='pending_confirmation', created_at=excluded.created_at
                """,
                (bridge_id, k, t, origin, str(amt), now_ts),
            )
            self._conn.execute("COMMIT")
            return "reserved", ""
        except Exception:
            self._safe_rollback()
            raise

    def update_outbound_tx(self, bridge_id: str, spoke_tx: str) -> None:
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            self._conn.execute(
                "UPDATE outbound_relays SET spoke_tx=? WHERE bridge_id=? AND status='pending_confirmation'",
                (spoke_tx, bridge_id),
            )
            self._conn.execute("COMMIT")
        except Exception:
            self._safe_rollback()
            raise

    def finalize_outbound_credited(
        self,
        bridge_id: str,
        chain_key: str,
        token_address: str,
        origin: str,
        amount_raw: int,
        spoke_tx: str,
    ) -> str:
        """Mark outbound relay credited exactly once (handles both reserved and crash-recovered rows, R3)."""
        k = chain_key.lower()
        t = _norm_evm_addr(token_address)
        amt = int(amount_raw)
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            row = self._conn.execute(
                "SELECT status, amount_raw FROM outbound_relays WHERE bridge_id=?", (bridge_id,)
            ).fetchone()
            prior = str(row[0]) if row else None
            if prior == "credited":
                self._conn.execute("COMMIT")
                return "already_credited"
            if prior == "pending_confirmation" and int(row[1]) != amt:
                self._safe_rollback()
                raise ValueError(f"finalize amount_raw {amt} != reserved amount_raw {int(row[1])}")

            esc, rel = self._get_escrow_pair(k, t)
            if origin == "qmc":
                # QMC-origin asset now confirmed on spoke -> credit returnable escrow once
                self._set_escrow_pair(k, t, esc + amt, rel)
            elif prior != "pending_confirmation":
                # Crash-before-reserve recovery for spoke-origin unlock
                if amt > esc - rel:
                    self._safe_rollback()
                    raise ValueError("spoke-origin unlock exceeds recorded spoke locked liquidity")
                self._set_escrow_pair(k, t, esc, rel + amt)

            self._conn.execute(
                """
                INSERT INTO outbound_relays(bridge_id, chain_key, token_addr, origin, amount_raw, spoke_tx, status, created_at)
                VALUES (?, ?, ?, ?, ?, ?, 'credited', ?)
                ON CONFLICT(bridge_id)
                DO UPDATE SET spoke_tx=excluded.spoke_tx, status='credited'
                """,
                (bridge_id, k, t, origin, str(amt), spoke_tx, time.time()),
            )
            self._conn.execute("COMMIT")
            return "credited"
        except Exception:
            self._safe_rollback()
            raise

    def mark_outbound_failed(self, bridge_id: str, new_status: str = "reverted") -> bool:
        """Mark a pending outbound relay as reverted/failed_pre_broadcast & restore spoke-origin reserve (R3)."""
        if new_status not in ("reverted", "failed_pre_broadcast"):
            raise ValueError(f"Invalid outbound failure status: {new_status!r}")
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            row = self._conn.execute(
                "SELECT chain_key, token_addr, origin, amount_raw, status FROM outbound_relays WHERE bridge_id=?",
                (bridge_id,),
            ).fetchone()
            if not row or str(row[4]) != "pending_confirmation":
                self._conn.execute("COMMIT")
                return False
            k, t, origin, amt = str(row[0]), str(row[1]), str(row[2]), int(row[3])
            if origin == "spoke":
                esc, rel = self._get_escrow_pair(k, t)
                self._set_escrow_pair(k, t, esc, max(0, rel - amt))
            self._conn.execute(
                "UPDATE outbound_relays SET status=? WHERE bridge_id=?",
                (new_status, bridge_id),
            )
            self._conn.execute("COMMIT")
            return True
        except Exception:
            self._safe_rollback()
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

    # ------------------------------------------------------------------
    # Inbound (Spoke -> QMC) Reservation, Broadcast Timestamp & Reconcile
    # ------------------------------------------------------------------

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
                self._safe_rollback()
                return False, f"event proof_id {pid[:16]}... already processed ({existing[0]}, replay rejected)", None

            esc_raw, rel_raw = self._get_escrow_pair(k, token_norm)
            if route.origin == "qmc":
                avail = esc_raw - rel_raw
                if amt_raw > avail:
                    self._safe_rollback()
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
                self._safe_rollback()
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
                self._set_escrow_pair(k, t=token_norm, escrowed=esc_raw + amt_raw, released=rel_raw)

            self._conn.execute(
                """
                INSERT INTO processed_events
                    (proof_id, chain_key, token_addr, origin, chain_id, tx_hash, log_index,
                     qmc_recipient, amount_raw, window_start, broadcast_started_at, status, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'reserved', ?)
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
                    now_ts,
                ),
            )
            self._conn.execute("COMMIT")
            return True, "ok", route
        except Exception:
            self._safe_rollback()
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
            self._safe_rollback()
            raise

    def get_unreconciled_returns(self, chain_key: str) -> List[Dict[str, object]]:
        rows = self._conn.execute(
            """
            SELECT proof_id, token_addr, origin, amount_raw, qmc_recipient,
                   broadcast_started_at, created_at, status
            FROM processed_events
            WHERE chain_key=? AND status IN ('reserved', 'submit_unknown')
            """,
            (chain_key.lower(),),
        ).fetchall()
        return [
            {
                "proof_id": r[0],
                "token_addr": r[1],
                "origin": r[2],
                "amount_raw": int(r[3]),
                "qmc_recipient": r[4],
                "broadcast_started_at": float(r[5]),
                "created_at": float(r[6]),
                "status": r[7],
            }
            for r in rows
        ]

    def rollback_return(self, proof_id: str, *, allow_unknown: bool = False) -> bool:
        """Undo a reservation ONLY on definitive pre-broadcast failure or aged reconciled absence."""
        allowed_statuses = ("reserved", "submit_unknown") if allow_unknown else ("reserved",)
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            row = self._conn.execute(
                "SELECT chain_key, token_addr, origin, amount_raw, window_start, status FROM processed_events WHERE proof_id=?",
                (proof_id,),
            ).fetchone()
            if not row or row[5] not in allowed_statuses:
                self._safe_rollback()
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
            self._safe_rollback()
            raise


ChainEscrowLedger = SqliteEscrowLedger


def _validate_receipt_for_credit(
    cfg: ChainSpokeConfig,
    expected_amount_raw: int,
    receipt: Union[int, VerifiedSpokeReceipt, None],
) -> Tuple[Optional[int], str]:
    """Validate receipt status + optional emitter/finality/amount fields (R5).

    Returns (status_int_or_None, reason).
    """
    if receipt is None:
        return None, "pending"
    if isinstance(receipt, VerifiedSpokeReceipt):
        if int(receipt.receipt_status) == 0:
            return 0, "reverted"
        if int(receipt.receipt_status) != 1:
            return None, "unknown_status"
        if cfg.require_verified_receipt:
            if not receipt.finalized:
                return None, "receipt_not_finalized"
            if not cfg.vault_contract:
                return None, "vault_contract_unconfigured"
            try:
                if _norm_evm_addr(receipt.emitter) != _norm_evm_addr(cfg.vault_contract):
                    return None, "receipt_emitter_mismatch"
            except ValueError:
                return None, "invalid_receipt_emitter"
            if receipt.verified_amount_raw is None or int(receipt.verified_amount_raw) != int(expected_amount_raw):
                return None, "receipt_amount_mismatch"
        return 1, "verified"
    # Plain int status (1 = success, 0 = reverted)
    if cfg.require_verified_receipt and int(receipt) == 1:
        return None, "verified_receipt_object_required"
    return int(receipt), "ok"


class MultiChainRelayer:
    """Hub-and-spoke two-way relayer policy orchestrator backed by SqliteEscrowLedger."""

    def __init__(
        self,
        spokes: Dict[str, ChainSpokeConfig],
        ledger: Optional[SqliteEscrowLedger] = None,
        qmc_release_callback: Optional[Callable[[SpokeLockEvent, TokenRoute, int], QmcSubmitResult]] = None,
        spoke_release_callback: Optional[Callable[[ChainSpokeConfig, TokenRoute, Dict[str, object]], Optional[SpokeSubmitResult]]] = None,
        is_spoke_proof_used_fn: Optional[Callable[[ChainSpokeConfig, str], Union[bool, VerifiedSpokeReceipt, None]]] = None,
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
        """Relay pending QMC locks to a spoke chain (closes R3, R4, R5)."""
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

            # Check on-chain proof status if available
            if self.is_spoke_proof_used_fn is not None:
                used_check = self.is_spoke_proof_used_fn(cfg, bridge_id)
                if used_check is None:
                    results.append({"bridge_id": bridge_id, "status": "rpc_unavailable"})
                    continue
                if used_check is True or isinstance(used_check, VerifiedSpokeReceipt):
                    rcpt_obj: Union[int, VerifiedSpokeReceipt] = (
                        used_check if isinstance(used_check, VerifiedSpokeReceipt) else 1
                    )
                    st_val, reason = _validate_receipt_for_credit(cfg, amount_raw, rcpt_obj)
                    if st_val == 1:
                        # R3 Problem 2 fix: credits both pending_confirmation AND crash-before-record rows once!
                        st = self.ledger.finalize_outbound_credited(
                            bridge_id, cfg.key, route.token_norm, route.origin, amount_raw, "confirmed_on_chain"
                        )
                        if st == "credited":
                            relayed_count += 1
                        tag = "reconciled_credited" if prior == "pending_confirmation" else "recovered_on_chain_credited"
                        results.append({"bridge_id": bridge_id, "status": tag})
                    else:
                        results.append({"bridge_id": bridge_id, "status": "receipt_verification_rejected", "reason": reason})
                    continue

            # R3 Problem 1 fix: never re-submit duplicate spoke tx while pending_confirmation!
            if prior == "pending_confirmation":
                results.append({"bridge_id": bridge_id, "status": "already_pending_confirmation"})
                continue

            if self.spoke_release_callback is None:
                results.append({"bridge_id": bridge_id, "status": "no_callback"})
                continue

            # R3 + R4 fix: reserve & validate spoke-origin backing BEFORE calling spoke_release_callback!
            res_state, _ = self.ledger.reserve_outbound_relay(
                bridge_id, cfg.key, route.token_norm, route.origin, amount_raw
            )
            if res_state == "insufficient_spoke_backing":
                results.append({"bridge_id": bridge_id, "status": "rejected_insufficient_spoke_backing"})
                continue
            if res_state == "already_pending":
                results.append({"bridge_id": bridge_id, "status": "already_pending_confirmation"})
                continue
            if res_state == "already_credited":
                results.append({"bridge_id": bridge_id, "status": "already_credited"})
                continue

            try:
                res = self.spoke_release_callback(cfg, route, dict(lock))
                if res is not None and not isinstance(res, SpokeSubmitResult):
                    raise TypeError(f"Expected Optional[SpokeSubmitResult], got {type(res).__name__}")
                tx_hash_val = str(res.tx_hash or "").strip() if res is not None else ""
                confirmed_val = bool(res.confirmed) if res is not None else False
                rcpt_status_val = int(res.receipt_status) if res is not None else 0
            except Exception as exc:
                logger.error("Spoke submit error/malformed return for %s: %s (row stays pending_confirmation)", bridge_id, exc)
                results.append({"bridge_id": bridge_id, "status": "pending_confirmation_unknown_error"})
                continue

            if res is None or not tx_hash_val:
                # Definitive pre-broadcast failure (no tx_hash produced) -> roll back reservation cleanly
                self.ledger.mark_outbound_failed(bridge_id, "failed_pre_broadcast")
                results.append({"bridge_id": bridge_id, "status": "relay_failed_rolled_back"})
                continue

            self.ledger.update_outbound_tx(bridge_id, tx_hash_val)
            if confirmed_val and rcpt_status_val == 1:
                rcpt = VerifiedSpokeReceipt(
                    receipt_status=1,
                    emitter=res.emitter,
                    verified_amount_raw=res.verified_amount_raw,
                    finalized=res.finalized,
                )
                st_val, reason = _validate_receipt_for_credit(
                    cfg, amount_raw, rcpt if cfg.require_verified_receipt else 1
                )
                if st_val == 1:
                    st = self.ledger.finalize_outbound_credited(
                        bridge_id, cfg.key, route.token_norm, route.origin, amount_raw, tx_hash_val
                    )
                    if st == "credited":
                        relayed_count += 1
                    results.append({"bridge_id": bridge_id, "status": "relayed_confirmed", "spoke_tx": tx_hash_val})
                else:
                    results.append({"bridge_id": bridge_id, "status": "pending_confirmation", "spoke_tx": tx_hash_val, "reason": reason})
            elif confirmed_val and rcpt_status_val == 0:
                self.ledger.mark_outbound_failed(bridge_id, "reverted")
                results.append({"bridge_id": bridge_id, "status": "reverted", "spoke_tx": tx_hash_val})
            else:
                results.append({"bridge_id": bridge_id, "status": "pending_confirmation", "spoke_tx": tx_hash_val})

        return relayed_count, results

    def reconcile_outbound_relays(
        self,
        chain_key: str,
        receipt_lookup_fn: Callable[[str], Union[int, VerifiedSpokeReceipt, None]],
    ) -> Tuple[int, List[Dict[str, object]]]:
        """Reconcile 'pending_confirmation' outbound relays (credits status==1, marks status==0 'reverted', R3/R5)."""
        cfg = self.spokes.get(chain_key.lower())
        if not cfg:
            return 0, []
        credited = 0
        outcomes: List[Dict[str, object]] = []
        for row in self.ledger.get_pending_outbound_relays(cfg.key):
            bid = str(row["bridge_id"])
            stx = str(row["spoke_tx"] or "")
            if not stx:
                if self.is_spoke_proof_used_fn is not None:
                    used_check = self.is_spoke_proof_used_fn(cfg, bid)
                    if used_check is True or isinstance(used_check, VerifiedSpokeReceipt):
                        rcpt_obj: Union[int, VerifiedSpokeReceipt] = (
                            used_check if isinstance(used_check, VerifiedSpokeReceipt) else 1
                        )
                        st_val, reason = _validate_receipt_for_credit(cfg, int(row["amount_raw"]), rcpt_obj)
                        if st_val == 1:
                            st = self.ledger.finalize_outbound_credited(
                                bid, cfg.key, str(row["token_addr"]), str(row["origin"]), int(row["amount_raw"]), "confirmed_on_chain"
                            )
                            if st == "credited":
                                credited += 1
                            outcomes.append({"bridge_id": bid, "action": "credited", "spoke_tx": "confirmed_on_chain"})
                            continue
                outcomes.append({"bridge_id": bid, "action": "missing_spoke_tx"})
                continue
            rcpt = receipt_lookup_fn(stx)
            st_val, reason = _validate_receipt_for_credit(cfg, int(row["amount_raw"]), rcpt)
            if st_val == 1:
                st = self.ledger.finalize_outbound_credited(
                    bid, cfg.key, str(row["token_addr"]), str(row["origin"]), int(row["amount_raw"]), stx
                )
                if st == "credited":
                    credited += 1
                outcomes.append({"bridge_id": bid, "action": "credited", "spoke_tx": stx})
            elif st_val == 0:
                self.ledger.mark_outbound_failed(bid, "reverted")
                outcomes.append({"bridge_id": bid, "action": "marked_reverted", "spoke_tx": stx})
            else:
                outcomes.append({"bridge_id": bid, "action": "still_pending", "reason": reason})
        return credited, outcomes

    def process_spoke_to_qmc(
        self,
        chain_key: str,
        events: Sequence[SpokeLockEvent],
        *,
        head_block: int,
        finalized_block: Optional[int] = None,
        now: Optional[float] = None,
    ) -> Tuple[int, List[Dict[str, object]]]:
        """Process finalized LockedToQMC events back onto QMC (fail-safe on malformed/timeout callbacks, R2)."""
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
                # R2 FIX: wrap BOTH callback invocation AND return-shape parsing in the ambiguous handler!
                try:
                    sub = self.qmc_release_callback(ev, route, int(ev.amount_raw))
                    if not isinstance(sub, QmcSubmitResult):
                        raise TypeError(f"Expected QmcSubmitResult, got {type(sub).__name__}")
                    sub_status = str(sub.status)
                    sub_tx = str(sub.qmc_tx or "")
                except Exception as exc:
                    logger.error("Ambiguous QMC release error/return for %s: %s", ev.proof_id, exc)
                    self.ledger.mark_return_status(ev.proof_id, "submit_unknown")
                    results.append({"proof_id": ev.proof_id, "status": "submit_unknown_locked"})
                    continue

                if sub_status == "confirmed" and sub_tx:
                    self.ledger.mark_return_status(ev.proof_id, "released_on_qmc", qmc_tx=sub_tx)
                    released_count += 1
                    results.append({
                        "proof_id": ev.proof_id,
                        "status": "released_on_qmc",
                        "qmc_tx": sub_tx,
                        "qmc_asset": route.qmc_asset,
                        "amount_raw": int(ev.amount_raw),
                    })
                elif sub_status == "pre_broadcast_rejected":
                    self.ledger.rollback_return(ev.proof_id, allow_unknown=False)
                    results.append({"proof_id": ev.proof_id, "status": "pre_broadcast_rejected_rolled_back"})
                else:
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
        *,
        min_reconcile_age_sec: Optional[float] = None,
        now: Optional[float] = None,
    ) -> List[Dict[str, object]]:
        """Reconcile crashed ('reserved') or timed-out ('submit_unknown') returns against QMC chain state (R1).

        Security requirements:
          - 'confirmed_absent' is REJECTED until (now - max(broadcast_started_at, created_at)) >= min_age
            (default 300s / ~10 QMC blocks) to prevent concurrent-worker races or lagging-RPC rollbacks.
          - Production integration MUST also enforce an on-chain QMC nullifier on proof_id so a duplicate
            submission is rejected by QMC L1 consensus regardless of relayer DB state.
        """
        cfg = self.spokes.get(chain_key.lower())
        min_age = float(
            min_reconcile_age_sec
            if min_reconcile_age_sec is not None
            else (cfg.min_reconcile_age_sec if cfg else 300.0)
        )
        now_ts = time.time() if now is None else float(now)

        outcomes: List[Dict[str, object]] = []
        for row in self.ledger.get_unreconciled_returns(chain_key):
            pid = str(row["proof_id"])
            ref_ts = max(float(row["broadcast_started_at"]), float(row["created_at"]))
            age = now_ts - ref_ts
            state, qmc_tx = lookup_qmc_release_fn(pid)
            if state == "found" and qmc_tx:
                self.ledger.mark_return_status(pid, "released_on_qmc", qmc_tx=qmc_tx)
                outcomes.append({"proof_id": pid, "action": "finalized_found", "qmc_tx": qmc_tx})
            elif state == "confirmed_absent":
                if age < min_age:
                    outcomes.append({
                        "proof_id": pid,
                        "action": "grace_period_locked",
                        "age_sec": round(age, 2),
                        "min_age_sec": min_age,
                    })
                else:
                    self.ledger.rollback_return(pid, allow_unknown=True)
                    outcomes.append({"proof_id": pid, "action": "rolled_back_for_retry"})
            else:
                outcomes.append({"proof_id": pid, "action": "still_locked"})
        return outcomes
