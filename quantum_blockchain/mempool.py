"""Thread-safe in-memory transaction mempool."""

from __future__ import annotations

import threading
from typing import Callable, Dict, Iterable, List, Optional, Tuple

from .models import Transaction


class Mempool:
    """Simple mempool for pending transactions."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._pool: Dict[str, Transaction] = {}

    def add(
        self,
        tx: Transaction,
        refuse: Optional[Callable[[Iterable[Transaction]], str]] = None,
    ) -> Tuple[bool, str]:
        """Queue tx. `refuse` sees the waiting transactions under the lock and may return a reason not to."""
        with self._lock:
            if tx.tx_id in self._pool:
                return False, "Transaction already in mempool"
            reason = refuse(self._pool.values()) if refuse else ""
            if reason:
                return False, reason
            self._pool[tx.tx_id] = tx
            return True, "Transaction added"

    def get_pending(self, max_count: int = 50) -> List[Transaction]:
        with self._lock:
            ordered = sorted(
                self._pool.values(),
                key=lambda t: (-float(t.fee), float(t.timestamp)),
            )
            return ordered[: max(1, max_count)]

    def remove(self, tx_ids: List[str]) -> None:
        with self._lock:
            for tx_id in tx_ids:
                self._pool.pop(tx_id, None)

    def size(self) -> int:
        with self._lock:
            return len(self._pool)

    def get_all(self) -> List[Transaction]:
        with self._lock:
            return sorted(
                self._pool.values(),
                key=lambda t: (-float(t.fee), float(t.timestamp)),
            )
