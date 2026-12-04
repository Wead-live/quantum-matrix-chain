"""Peer connection abstraction."""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Optional

from .protocol import Message


@dataclass
class Peer:
    address: str
    node_id: str = ""
    height: int = -1
    latency_ms: float = 0.0
    last_seen: float = field(default_factory=time.time)
    websocket: Optional[object] = None
    authenticated: bool = False
    wallet_address: str = ""
    _send_lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    async def send(self, message: Message) -> bool:
        if self.websocket is None:
            return False
        try:
            async with self._send_lock:
                await self.websocket.send(message.to_json())
            self.last_seen = time.time()
            return True
        except Exception:
            return False

