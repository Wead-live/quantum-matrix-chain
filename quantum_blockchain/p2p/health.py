"""Peer health scoring helpers."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Dict


@dataclass
class PeerHealth:
    score: int = 100
    invalid_messages: int = 0
    failed_sends: int = 0
    last_ok: float = 0.0
    banned_until: float = 0.0

    def is_banned(self) -> bool:
        return time.time() < self.banned_until

    def mark_ok(self) -> None:
        self.last_ok = time.time()
        self.score = min(100, self.score + 1)

    def mark_invalid(self) -> None:
        self.invalid_messages += 1
        self.score -= 15
        if self.invalid_messages >= 5 or self.score <= 0:
            self.banned_until = time.time() + 3600

    def mark_failed_send(self) -> None:
        self.failed_sends += 1
        self.score -= 5
        if self.failed_sends >= 10 or self.score <= 0:
            self.banned_until = time.time() + 3600


class PeerHealthBook:
    def __init__(self) -> None:
        self._data: Dict[str, PeerHealth] = {}

    def get(self, address: str) -> PeerHealth:
        if address not in self._data:
            self._data[address] = PeerHealth()
        return self._data[address]

    def is_banned(self, address: str) -> bool:
        return self.get(address).is_banned()
