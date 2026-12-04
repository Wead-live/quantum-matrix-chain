"""SQLite persistence for the WeAD Quantum Blockchain."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from typing import Dict, List, Optional

from .config import load_chain_config
from .models import Account, Block, Transaction


_DB_LOCAL = threading.local()
_WRITE_LOCK = threading.Lock()


def _resolve_db_path() -> str:
    env_path = os.getenv("QCHAIN_DB", "").strip()
    if env_path:
        return env_path
    cfg = load_chain_config()
    if getattr(cfg, "network_name", "mainnet") == "testnet" or int(cfg.chain_id) == 7772:
        return "quantum_chain_testnet.db"
    return "quantum_chain_mainnet.db"


def _get_conn() -> sqlite3.Connection:
    conn = getattr(_DB_LOCAL, "conn", None)
    path = _resolve_db_path()
    current_path = getattr(_DB_LOCAL, "path", None)
    if conn is None or current_path != path:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
        conn = sqlite3.connect(path, check_same_thread=False, timeout=10)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA busy_timeout=8000")
        except Exception:
            pass
        _DB_LOCAL.conn = conn
        _DB_LOCAL.path = path
    return conn


def init_db() -> None:
    """Initialize schema."""
    conn = _get_conn()
    with _WRITE_LOCK:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS blocks (
                height INTEGER PRIMARY KEY,
                timestamp REAL NOT NULL,
                previous_hash TEXT NOT NULL,
                merkle_root TEXT NOT NULL,
                quantum_seed TEXT NOT NULL,
                quantum_proof TEXT NOT NULL,
                validator TEXT NOT NULL,
                validator_public_key TEXT NOT NULL,
                signature TEXT NOT NULL,
                hash TEXT UNIQUE NOT NULL,
                tx_count INTEGER NOT NULL DEFAULT 0,
                total_fees REAL NOT NULL DEFAULT 0.0,
                gas_used INTEGER NOT NULL DEFAULT 0,
                state_root TEXT NOT NULL DEFAULT '',
                created_at REAL NOT NULL DEFAULT (strftime('%s','now'))
            );

            CREATE TABLE IF NOT EXISTS transactions (
                tx_id TEXT PRIMARY KEY,
                block_height INTEGER,
                tx_index INTEGER,
                sender TEXT NOT NULL,
                recipient TEXT NOT NULL,
                value REAL NOT NULL,
                data TEXT DEFAULT '',
                timestamp REAL NOT NULL,
                nonce INTEGER NOT NULL,
                public_key TEXT NOT NULL,
                signature TEXT NOT NULL,
                tx_type TEXT NOT NULL DEFAULT 'transfer',
                gas_limit INTEGER NOT NULL DEFAULT 0,
                gas_price REAL NOT NULL DEFAULT 0.0,
                fee REAL NOT NULL DEFAULT 0.0,
                contract_address TEXT NOT NULL DEFAULT '',
                chain_id INTEGER NOT NULL DEFAULT 0,
                FOREIGN KEY (block_height) REFERENCES blocks(height)
            );

            CREATE TABLE IF NOT EXISTS accounts (
                address TEXT PRIMARY KEY,
                balance REAL NOT NULL DEFAULT 0.0,
                nonce INTEGER NOT NULL DEFAULT 0,
                public_key TEXT NOT NULL,
                is_validator INTEGER NOT NULL DEFAULT 0,
                created_at REAL NOT NULL
            );

            CREATE TABLE IF NOT EXISTS stakes (
                address TEXT PRIMARY KEY,
                amount REAL NOT NULL DEFAULT 0.0,
                status TEXT NOT NULL DEFAULT 'active',
                staked_at REAL NOT NULL,
                unstake_available_at REAL NOT NULL DEFAULT 0.0
            );

            CREATE TABLE IF NOT EXISTS contract_state (
                contract_address TEXT NOT NULL,
                state_key TEXT NOT NULL,
                state_value TEXT NOT NULL,
                updated_at REAL NOT NULL,
                PRIMARY KEY (contract_address, state_key)
            );

            CREATE TABLE IF NOT EXISTS peers (
                peer_address TEXT PRIMARY KEY,
                last_seen REAL NOT NULL DEFAULT 0.0,
                meta TEXT NOT NULL DEFAULT '{}'
            );

            CREATE TABLE IF NOT EXISTS contract_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                contract_address TEXT NOT NULL,
                event_name TEXT NOT NULL,
                event_data TEXT NOT NULL DEFAULT '{}',
                block_height INTEGER NOT NULL DEFAULT -1,
                tx_id TEXT NOT NULL DEFAULT '',
                created_at REAL NOT NULL DEFAULT (strftime('%s','now'))
            );

            CREATE INDEX IF NOT EXISTS idx_tx_sender ON transactions(sender);
            CREATE INDEX IF NOT EXISTS idx_tx_recipient ON transactions(recipient);
            CREATE INDEX IF NOT EXISTS idx_tx_block ON transactions(block_height);
            CREATE INDEX IF NOT EXISTS idx_blocks_hash ON blocks(hash);
            CREATE INDEX IF NOT EXISTS idx_contract_events_contract ON contract_events(contract_address);
            CREATE INDEX IF NOT EXISTS idx_contract_events_block ON contract_events(block_height);

            CREATE TABLE IF NOT EXISTS faucet_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                address TEXT NOT NULL,
                amount REAL NOT NULL,
                tx_id TEXT NOT NULL,
                created_at REAL NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_faucet_created ON faucet_log(created_at);
            """
        )
        # Backward-compatible migrations for already-existing databases.
        _ensure_column(conn, "blocks", "total_fees", "REAL NOT NULL DEFAULT 0.0")
        _ensure_column(conn, "blocks", "gas_used", "INTEGER NOT NULL DEFAULT 0")
        _ensure_column(conn, "blocks", "state_root", "TEXT NOT NULL DEFAULT ''")
        _ensure_column(conn, "blocks", "validator_votes", "TEXT NOT NULL DEFAULT '[]'")
        _ensure_column(conn, "transactions", "gas_limit", "INTEGER NOT NULL DEFAULT 0")
        _ensure_column(conn, "transactions", "gas_price", "REAL NOT NULL DEFAULT 0.0")
        _ensure_column(conn, "transactions", "fee", "REAL NOT NULL DEFAULT 0.0")
        _ensure_column(conn, "transactions", "contract_address", "TEXT NOT NULL DEFAULT ''")
        _ensure_column(conn, "transactions", "chain_id", "INTEGER NOT NULL DEFAULT 0")
        conn.commit()


_SAFE_IDENTIFIER_RE = __import__("re").compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")

def _ensure_column(conn: sqlite3.Connection, table_name: str, column_name: str, column_sql: str) -> None:
    if not _SAFE_IDENTIFIER_RE.match(table_name) or not _SAFE_IDENTIFIER_RE.match(column_name):
        raise ValueError(f"Unsafe identifier in _ensure_column: {table_name!r}, {column_name!r}")
    rows = conn.execute(f"PRAGMA table_info({table_name})").fetchall()
    existing = {str(row["name"]) for row in rows}
    if column_name in existing:
        return
    conn.execute(f"ALTER TABLE {table_name} ADD COLUMN {column_name} {column_sql}")


def insert_block(block: Block) -> None:
    """Insert block and all transactions atomically."""
    conn = _get_conn()
    with _WRITE_LOCK:
        cur = conn.cursor()
        cur.execute(
            """
            INSERT OR REPLACE INTO blocks (
                height, timestamp, previous_hash, merkle_root,
                quantum_seed, quantum_proof, validator, validator_public_key,
                signature, hash, tx_count, total_fees, gas_used, state_root,
                validator_votes, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                block.height,
                block.timestamp,
                block.previous_hash,
                block.merkle_root,
                block.quantum_seed,
                json.dumps(block.quantum_proof, separators=(",", ":")),
                block.validator,
                block.validator_public_key,
                block.signature,
                block.hash,
                block.tx_count,
                block.total_fees,
                block.gas_used,
                block.state_root,
                json.dumps(block.votes or [], separators=(",", ":")),
                time.time(),
            ),
        )
        for idx, tx in enumerate(block.transactions):
            cur.execute(
                """
                INSERT OR REPLACE INTO transactions (
                    tx_id, block_height, tx_index, sender, recipient, value, data,
                    timestamp, nonce, public_key, signature, tx_type, gas_limit, gas_price,
                    fee, contract_address, chain_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    tx.tx_id,
                    block.height,
                    idx,
                    tx.sender,
                    tx.recipient,
                    tx.value,
                    tx.data,
                    tx.timestamp,
                    tx.nonce,
                    tx.public_key,
                    tx.signature,
                    tx.tx_type,
                    tx.gas_limit,
                    tx.gas_price,
                    tx.fee,
                    tx.contract_address,
                    tx.chain_id,
                ),
            )
        conn.commit()


def _row_to_tx(row: sqlite3.Row) -> Transaction:
    return Transaction(
        tx_id=row["tx_id"],
        sender=row["sender"],
        recipient=row["recipient"],
        value=row["value"],
        data=row["data"] or "",
        timestamp=row["timestamp"],
        nonce=row["nonce"],
        public_key=row["public_key"],
        signature=row["signature"],
        tx_type=row["tx_type"] or "transfer",
        gas_limit=int(row["gas_limit"] or 0),
        gas_price=float(row["gas_price"] or 0.0),
        fee=float(row["fee"] or 0.0),
        contract_address=row["contract_address"] or "",
        chain_id=int(row["chain_id"] or 0),
    )


def _row_to_block(row: sqlite3.Row) -> Block:
    txs = get_transactions_for_block(int(row["height"]))
    keys = set(row.keys())
    raw_votes = row["validator_votes"] if "validator_votes" in keys else "[]"
    try:
        votes = json.loads(raw_votes or "[]")
    except Exception:
        votes = []
    if not isinstance(votes, list):
        votes = []
    return Block(
        height=int(row["height"]),
        timestamp=float(row["timestamp"]),
        previous_hash=row["previous_hash"],
        transactions=txs,
        merkle_root=row["merkle_root"],
        quantum_seed=row["quantum_seed"],
        quantum_proof=json.loads(row["quantum_proof"] or "{}"),
        validator=row["validator"],
        validator_public_key=row["validator_public_key"],
        signature=row["signature"],
        hash=row["hash"],
        tx_count=int(row["tx_count"]),
        total_fees=float(row["total_fees"] or 0.0),
        gas_used=int(row["gas_used"] or 0),
        state_root=row["state_root"] or "",
        votes=[
            {
                "address": str(item.get("address", "")),
                "public_key": str(item.get("public_key", "")),
                "signature": str(item.get("signature", "")),
            }
            for item in votes
            if isinstance(item, dict)
        ],
    )


def get_block(height: int) -> Optional[Block]:
    conn = _get_conn()
    row = conn.execute("SELECT * FROM blocks WHERE height = ?", (height,)).fetchone()
    if not row:
        return None
    return _row_to_block(row)


def get_block_by_hash(hash_value: str) -> Optional[Block]:
    conn = _get_conn()
    row = conn.execute("SELECT * FROM blocks WHERE hash = ?", (hash_value,)).fetchone()
    if not row:
        return None
    return _row_to_block(row)


def get_latest_block() -> Optional[Block]:
    conn = _get_conn()
    row = conn.execute("SELECT * FROM blocks ORDER BY height DESC LIMIT 1").fetchone()
    try:
        conn.commit()
    except Exception:
        pass
    if not row:
        return None
    return _row_to_block(row)


def get_blocks(page: int, limit: int) -> List[Block]:
    conn = _get_conn()
    page = max(1, page)
    limit = max(1, min(limit, 100))
    offset = (page - 1) * limit
    rows = conn.execute(
        "SELECT * FROM blocks ORDER BY height DESC LIMIT ? OFFSET ?",
        (limit, offset),
    ).fetchall()
    return [_row_to_block(row) for row in rows]


def get_blocks_from(start_height: int, limit: int = 50) -> List[Block]:
    """Ascending range for P2P catch-up. Does not page from the tip."""
    conn = _get_conn()
    start_height = max(0, int(start_height))
    limit = max(1, min(int(limit), 50))
    rows = conn.execute(
        "SELECT * FROM blocks WHERE height >= ? ORDER BY height ASC LIMIT ?",
        (start_height, limit),
    ).fetchall()
    try:
        conn.commit()
    except Exception:
        pass
    return [_row_to_block(row) for row in rows]


def get_transaction(tx_id: str) -> Optional[Transaction]:
    conn = _get_conn()
    row = conn.execute("SELECT * FROM transactions WHERE tx_id = ?", (tx_id,)).fetchone()
    if not row:
        return None
    return _row_to_tx(row)


def get_transactions_for_block(height: int) -> List[Transaction]:
    conn = _get_conn()
    rows = conn.execute(
        "SELECT * FROM transactions WHERE block_height = ? ORDER BY tx_index ASC",
        (height,),
    ).fetchall()
    return [_row_to_tx(row) for row in rows]


def get_transactions_for_address(address: str, limit: int = 20) -> List[Transaction]:
    conn = _get_conn()
    limit = max(1, min(limit, 200))
    rows = conn.execute(
        """
        SELECT * FROM transactions
        WHERE sender = ? OR recipient = ?
        ORDER BY timestamp DESC
        LIMIT ?
        """,
        (address, address, limit),
    ).fetchall()
    return [_row_to_tx(row) for row in rows]


def get_account(address: str) -> Optional[Account]:
    conn = _get_conn()
    row = conn.execute("SELECT * FROM accounts WHERE address = ?", (address,)).fetchone()
    if not row:
        return None
    return Account(
        address=row["address"],
        balance=float(row["balance"]),
        nonce=int(row["nonce"]),
        public_key=row["public_key"],
        is_validator=bool(row["is_validator"]),
        created_at=float(row["created_at"]),
    )


def create_or_update_account(account: Account) -> None:
    conn = _get_conn()
    with _WRITE_LOCK:
        conn.execute(
            """
            INSERT INTO accounts (address, balance, nonce, public_key, is_validator, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(address) DO UPDATE SET
                balance = excluded.balance,
                nonce = excluded.nonce,
                public_key = excluded.public_key,
                is_validator = excluded.is_validator
            """,
            (
                account.address,
                account.balance,
                account.nonce,
                account.public_key,
                1 if account.is_validator else 0,
                account.created_at,
            ),
        )
        conn.commit()


def get_validators() -> List[Account]:
    conn = _get_conn()
    rows = conn.execute(
        "SELECT * FROM accounts WHERE is_validator = 1 ORDER BY created_at ASC"
    ).fetchall()
    result: List[Account] = []
    for row in rows:
        result.append(
            Account(
                address=row["address"],
                balance=float(row["balance"]),
                nonce=int(row["nonce"]),
                public_key=row["public_key"],
                is_validator=bool(row["is_validator"]),
                created_at=float(row["created_at"]),
            )
        )
    return result


def get_chain_stats() -> Dict[str, object]:
    conn = _get_conn()
    latest = conn.execute("SELECT MAX(height) AS h FROM blocks").fetchone()
    txs = conn.execute("SELECT COUNT(*) AS c FROM transactions").fetchone()
    accounts = conn.execute("SELECT COUNT(*) AS c FROM accounts").fetchone()
    validators = conn.execute(
        "SELECT COUNT(*) AS c FROM accounts WHERE is_validator = 1"
    ).fetchone()

    return {
        "height": int(latest["h"]) if latest and latest["h"] is not None else -1,
        "total_transactions": int(txs["c"]) if txs else 0,
        "total_accounts": int(accounts["c"]) if accounts else 0,
        "total_validators": int(validators["c"]) if validators else 0,
        "db_path": "(hidden)",
    }


def get_stake(address: str) -> Optional[Dict[str, object]]:
    conn = _get_conn()
    row = conn.execute("SELECT * FROM stakes WHERE address = ?", (address,)).fetchone()
    if not row:
        return None
    return {
        "address": row["address"],
        "amount": float(row["amount"]),
        "status": row["status"],
        "staked_at": float(row["staked_at"]),
        "unstake_available_at": float(row["unstake_available_at"]),
    }


def upsert_stake(
    address: str,
    amount: float,
    status: str = "active",
    staked_at: Optional[float] = None,
    unstake_available_at: float = 0.0,
) -> None:
    conn = _get_conn()
    with _WRITE_LOCK:
        conn.execute(
            """
            INSERT INTO stakes (address, amount, status, staked_at, unstake_available_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(address) DO UPDATE SET
                amount = excluded.amount,
                status = excluded.status,
                staked_at = excluded.staked_at,
                unstake_available_at = excluded.unstake_available_at
            """,
            (
                address,
                round(float(amount), 6),
                status,
                float(staked_at if staked_at is not None else time.time()),
                float(unstake_available_at),
            ),
        )
        conn.commit()


def get_all_stakes(active_only: bool = False) -> List[Dict[str, object]]:
    conn = _get_conn()
    if active_only:
        rows = conn.execute(
            "SELECT * FROM stakes WHERE status = 'active' ORDER BY amount DESC, staked_at ASC"
        ).fetchall()
    else:
        rows = conn.execute("SELECT * FROM stakes ORDER BY staked_at DESC").fetchall()
    return [
        {
            "address": row["address"],
            "amount": float(row["amount"]),
            "status": row["status"],
            "staked_at": float(row["staked_at"]),
            "unstake_available_at": float(row["unstake_available_at"]),
        }
        for row in rows
    ]


def set_contract_state(contract_address: str, state_key: str, state_value: str) -> None:
    conn = _get_conn()
    with _WRITE_LOCK:
        conn.execute(
            """
            INSERT INTO contract_state (contract_address, state_key, state_value, updated_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(contract_address, state_key) DO UPDATE SET
                state_value = excluded.state_value,
                updated_at = excluded.updated_at
            """,
            (contract_address, state_key, state_value, time.time()),
        )
        conn.commit()


def get_contract_state(contract_address: str, state_key: str) -> Optional[str]:
    conn = _get_conn()
    row = conn.execute(
        """
        SELECT state_value FROM contract_state
        WHERE contract_address = ? AND state_key = ?
        """,
        (contract_address, state_key),
    ).fetchone()
    if not row:
        return None
    return str(row["state_value"])


def save_peer(peer_address: str, meta: Optional[Dict[str, object]] = None) -> None:
    conn = _get_conn()
    with _WRITE_LOCK:
        conn.execute(
            """
            INSERT INTO peers (peer_address, last_seen, meta)
            VALUES (?, ?, ?)
            ON CONFLICT(peer_address) DO UPDATE SET
                last_seen = excluded.last_seen,
                meta = excluded.meta
            """,
            (peer_address, time.time(), json.dumps(meta or {}, separators=(",", ":"))),
        )
        conn.commit()


def get_peers(limit: int = 100) -> List[Dict[str, object]]:
    conn = _get_conn()
    rows = conn.execute(
        "SELECT * FROM peers ORDER BY last_seen DESC LIMIT ?",
        (max(1, min(limit, 1000)),),
    ).fetchall()
    result: List[Dict[str, object]] = []
    for row in rows:
        try:
            meta = json.loads(row["meta"] or "{}")
        except Exception:
            meta = {}
        result.append(
            {
                "peer_address": row["peer_address"],
                "last_seen": float(row["last_seen"]),
                "meta": meta,
            }
        )
    return result


def insert_contract_event(
    contract_address: str,
    event_name: str,
    event_data: Dict[str, object],
    block_height: int = -1,
    tx_id: str = "",
) -> None:
    conn = _get_conn()
    with _WRITE_LOCK:
        conn.execute(
            """
            INSERT INTO contract_events (
                contract_address, event_name, event_data, block_height, tx_id, created_at
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                contract_address,
                event_name,
                json.dumps(event_data or {}, separators=(",", ":")),
                int(block_height),
                tx_id,
                time.time(),
            ),
        )
        conn.commit()


def get_contract_events(
    contract_address: str = "",
    from_block: int = 0,
    to_block: int = 2**31 - 1,
    event_name: str = "",
    limit: int = 200,
) -> List[Dict[str, object]]:
    conn = _get_conn()
    clauses = ["block_height >= ?", "block_height <= ?"]
    params: List[object] = [int(from_block), int(to_block)]
    if contract_address:
        clauses.append("contract_address = ?")
        params.append(contract_address)
    if event_name:
        clauses.append("event_name = ?")
        params.append(event_name)
    params.append(max(1, min(limit, 1000)))
    sql = (
        "SELECT * FROM contract_events WHERE "
        + " AND ".join(clauses)
        + " ORDER BY id DESC LIMIT ?"
    )
    rows = conn.execute(sql, tuple(params)).fetchall()
    items: List[Dict[str, object]] = []
    for row in rows:
        try:
            payload = json.loads(row["event_data"] or "{}")
        except Exception:
            payload = {}
        items.append(
            {
                "id": int(row["id"]),
                "contract_address": row["contract_address"],
                "event_name": row["event_name"],
                "event_data": payload,
                "block_height": int(row["block_height"]),
                "tx_id": row["tx_id"],
                "created_at": float(row["created_at"]),
            }
        )
    return items


def log_faucet(address: str, amount: float, tx_id: str) -> None:
    conn = _get_conn()
    with _WRITE_LOCK:
        conn.execute(
            "INSERT INTO faucet_log (address, amount, tx_id, created_at) VALUES (?, ?, ?, ?)",
            (address, float(amount), tx_id, time.time()),
        )
        conn.commit()


def faucet_spent_since(since_ts: float) -> float:
    conn = _get_conn()
    row = conn.execute(
        "SELECT COALESCE(SUM(amount), 0) FROM faucet_log WHERE created_at >= ?",
        (since_ts,),
    ).fetchone()
    return float(row[0] if row else 0.0)
