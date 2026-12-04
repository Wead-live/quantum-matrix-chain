"""Wire protocol models for node-to-node messages."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import json
import time
from typing import Any, Dict


class MessageType(str, Enum):
    HANDSHAKE = "handshake"
    HANDSHAKE_ACK = "handshake_ack"
    NEW_BLOCK = "new_block"
    NEW_TX = "new_tx"
    GET_BLOCKS = "get_blocks"
    BLOCKS = "blocks"
    GET_PEERS = "get_peers"
    PEERS = "peers"
    PING = "ping"
    PONG = "pong"
    PROPOSE_BLOCK = "propose_block"
    BLOCK_VOTE = "block_vote"


@dataclass
class Message:
    type: MessageType
    payload: Dict[str, Any] = field(default_factory=dict)
    node_id: str = ""
    timestamp: float = field(default_factory=time.time)

    def to_json(self) -> str:
        return json.dumps(
            {
                "type": self.type.value,
                "payload": self.payload,
                "node_id": self.node_id,
                "timestamp": float(self.timestamp),
            },
            separators=(",", ":"),
        )

    @classmethod
    def from_json(cls, raw: str) -> "Message":
        data = json.loads(raw or "{}")
        raw_type = str(data.get("type", MessageType.PING.value))
        try:
            mtype = MessageType(raw_type)
        except ValueError:
            mtype = MessageType.PING
        return cls(
            type=mtype,
            payload=dict(data.get("payload", {}) or {}),
            node_id=str(data.get("node_id", "")),
            timestamp=float(data.get("timestamp", time.time())),
        )

