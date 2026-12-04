"""Async P2P node manager with reconnect and health checks."""

from __future__ import annotations

import asyncio
import hashlib
import os
import random
import time
from typing import Any, Dict, List, Optional

from .discovery import PeerDiscovery
from .health import PeerHealthBook
from .peer import Peer
from .protocol import Message, MessageType
from .sync import ChainSync
from .. import db
from ..chain import QuantumChain
from ..config import load_chain_config
from ..mempool import Mempool
from ..models import Block, Transaction


class P2PNode:
    """Maintains peer connections and relays chain traffic."""

    def __init__(self, host: str, port: int, chain: QuantumChain, mempool: Mempool) -> None:
        self.host = host
        self.port = int(port)
        self.chain = chain
        self.mempool = mempool
        self.config = load_chain_config()
        self.node_id = hashlib.sha256(f"{host}:{port}:{time.time()}".encode("utf-8")).hexdigest()[:24]
        self.peers: Dict[str, Peer] = {}
        self.health = PeerHealthBook()
        self.discovery = PeerDiscovery(self.config.bootstrap_nodes)
        self.sync = ChainSync(chain)
        self._server = None
        self._running = False
        self._maintenance_task: Optional[asyncio.Task] = None
        self.max_peers = max(1, int(getattr(self.config, "max_peers", 25)))
        self.peer_timeout = max(10, int(getattr(self.config, "peer_timeout", 30)))
        self._pending_votes: Dict[str, List[Dict[str, str]]] = {}
        self._pending_lock = asyncio.Lock()
        self.identity_address = ""
        self.identity_public_key = ""
        self.identity_secret_key = ""
        self.identity_algorithm = ""
        self.identity_role = "writer"
        self.require_handshake = os.getenv("QCHAIN_P2P_REQUIRE_HANDSHAKE", "1") != "0"

    def set_identity(self, wallet: Dict[str, str], role: str = "writer") -> None:
        self.identity_address = str(wallet.get("address", "")).strip().lower()
        self.identity_public_key = str(wallet.get("public_key", "")).strip()
        self.identity_secret_key = str(wallet.get("secret_key", "")).strip()
        self.identity_algorithm = str(wallet.get("algorithm", "")).strip().lower()
        self.identity_role = str(role or "writer")

    def _signed_handshake_payload(self, extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        from .auth import build_handshake_payload

        return build_handshake_payload(
            chain_id=int(self.config.chain_id),
            node_id=self.node_id,
            height=self._local_height(),
            role=self.identity_role,
            address=self.identity_address,
            public_key=self.identity_public_key,
            secret_key=self.identity_secret_key,
            algorithm=self.identity_algorithm or None,
            extra=extra,
        )

    async def start(self) -> None:
        try:
            import websockets
        except Exception as exc:
            raise RuntimeError("websockets package is required for P2P mode") from exc

        if self._running:
            return
        self._running = True
        self._server = await websockets.serve(
            self._handle_inbound,
            self.host,
            self.port,
            max_size=262144,
            open_timeout=10,
            ping_interval=20,
            ping_timeout=20,
        )
        await self._connect_bootstrap()
        self._maintenance_task = asyncio.create_task(self._maintenance_loop())

    async def stop(self) -> None:
        self._running = False
        if self._maintenance_task is not None:
            self._maintenance_task.cancel()
            try:
                await self._maintenance_task
            except Exception:
                pass
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    def _is_self_address(self, address: str) -> bool:
        addr = (address or "").strip()
        host = str(getattr(self.config, "p2p_external_host", "") or "").strip()
        if f":{self.port}" in addr and host and host in addr:
            return True
        if addr.endswith(f":{self.port}") and ("127.0.0.1" in addr or "localhost" in addr):
            return True
        if host and host in addr and ((self.port == 9900 and addr.rstrip("/").endswith("/p2p")) or (self.port == 9901 and addr.rstrip("/").endswith("/p2p-testnet"))):
            return True
        return False

    async def _connect_bootstrap(self) -> None:
        for address in self.discovery.all_candidates():
            if self._is_self_address(address):
                continue
            await self._connect_peer(address)

    async def _connect_peer(self, address: str) -> None:
        if address in self.peers or self.health.is_banned(address):
            return
        if len(self.peers) >= self.max_peers:
            return
        try:
            import websockets

            ws = await websockets.connect(address, open_timeout=2)
        except Exception:
            return
        peer = Peer(address=address, websocket=ws)
        self.peers[address] = peer
        db.save_peer(address, {"node_id": peer.node_id})
        await peer.send(
            Message(
                type=MessageType.HANDSHAKE,
                node_id=self.node_id,
                payload=self._signed_handshake_payload(
                    {
                        "advertised_host": self.config.p2p_external_host,
                        "port": self.port,
                    }
                ),
            )
        )
        asyncio.create_task(self._read_loop(peer))

    async def _handle_inbound(self, websocket) -> None:
        address = getattr(websocket, "remote_address", None)
        peer_address = f"ws://{address[0]}:{address[1]}" if address else "ws://unknown"
        if self.health.is_banned(peer_address):
            await websocket.close()
            return
        if len(self.peers) >= self.max_peers:
            await websocket.close()
            return
        peer = Peer(address=peer_address, websocket=websocket)
        self.peers[peer_address] = peer
        await self._read_loop(peer)

    async def _read_loop(self, peer: Peer) -> None:
        ws = peer.websocket
        if ws is None:
            return
        try:
            async for raw in ws:
                msg = Message.from_json(raw)
                await self.handle_message(peer, msg)
                peer.last_seen = time.time()
                self.health.get(peer.address).mark_ok()
        except Exception:
            self.health.get(peer.address).mark_invalid()
        finally:
            self.peers.pop(peer.address, None)
            try:
                await ws.close()
            except Exception:
                pass

    async def _drop_peer(self, peer: Peer, reason: str) -> None:
        print(f"[QCHAIN][P2P] handshake reject {reason}")
        ws = peer.websocket
        if ws is not None:
            try:
                await ws.close()
            except Exception:
                pass

    async def _on_handshake(self, peer: Peer, message: Message) -> None:
        from .auth import verify_handshake_payload

        ok, err, info = verify_handshake_payload(
            message.payload or {}, message.node_id, int(self.config.chain_id)
        )
        if not ok:
            await self._drop_peer(peer, err)
            return
        peer.authenticated = True
        peer.node_id = message.node_id
        peer.height = int((message.payload or {}).get("height", -1) or -1)
        peer.wallet_address = str(info.get("address", ""))
        await peer.send(
            Message(
                type=MessageType.HANDSHAKE_ACK,
                node_id=self.node_id,
                payload=self._signed_handshake_payload({"peers": list(self.peers.keys())}),
            )
        )

    async def _on_handshake_ack(self, peer: Peer, message: Message) -> None:
        from .auth import verify_handshake_payload

        ok, err, info = verify_handshake_payload(
            message.payload or {}, message.node_id, int(self.config.chain_id)
        )
        if not ok:
            if self.require_handshake:
                await self._drop_peer(peer, err)
            return
        peer.authenticated = True
        peer.node_id = message.node_id
        peer.height = int((message.payload or {}).get("height", -1) or -1)
        peer.wallet_address = str(info.get("address", ""))
        discovered = [str(item) for item in (message.payload or {}).get("peers", [])]
        for new_peer in self.discovery.ingest(discovered):
            asyncio.create_task(self._connect_peer(new_peer))
        if peer.height > self._local_height():
            await peer.send(
                Message(
                    type=MessageType.GET_BLOCKS,
                    node_id=self.node_id,
                    payload={"start_height": self._local_height() + 1, "limit": 50},
                )
            )

    async def handle_message(self, peer: Peer, message: Message) -> None:
        if message.type == MessageType.HANDSHAKE:
            await self._on_handshake(peer, message)
            return

        if message.type == MessageType.HANDSHAKE_ACK:
            await self._on_handshake_ack(peer, message)
            return

        if self.require_handshake and not peer.authenticated:
            print(f"[QCHAIN][P2P] drop unauthenticated {message.type.value}")
            return

        if message.type == MessageType.NEW_TX:
            tx_payload = dict(message.payload.get("tx", {}) or {})
            tx = Transaction.from_dict(tx_payload)
            self.chain.submit_transaction(tx)
            return

        if message.type == MessageType.NEW_BLOCK:
            block_payload = dict(message.payload.get("block", {}) or {})
            block = Block.from_dict(block_payload)
            self.sync.apply_blocks([block])
            return

        if message.type == MessageType.GET_PEERS:
            await peer.send(
                Message(
                    type=MessageType.PEERS,
                    node_id=self.node_id,
                    payload={"peers": list(self.peers.keys())},
                )
            )
            return

        if message.type == MessageType.PEERS:
            discovered = [str(item) for item in message.payload.get("peers", [])]
            for new_peer in self.discovery.ingest(discovered):
                asyncio.create_task(self._connect_peer(new_peer))
            return

        if message.type == MessageType.GET_BLOCKS:
            start = int(message.payload.get("start_height", 0))
            limit = min(50, max(1, int(message.payload.get("limit", 50))))
            blocks = [block.to_dict() for block in db.get_blocks_from(start, limit)]
            await peer.send(
                Message(
                    type=MessageType.BLOCKS,
                    node_id=self.node_id,
                    payload={"blocks": blocks},
                )
            )
            return

        if message.type == MessageType.PROPOSE_BLOCK:
            return

        if message.type == MessageType.BLOCK_VOTE:
            vote = message.payload.get("vote") if isinstance(message.payload, dict) else None
            block_hash = str(message.payload.get("hash", "")).strip().lower()
            if not block_hash and isinstance(vote, dict):
                block_hash = str(vote.get("hash", "")).strip().lower()
            if not isinstance(vote, dict) or not block_hash:
                return
            async with self._pending_lock:
                bucket = self._pending_votes.get(block_hash)
                if bucket is None:
                    return
                bucket.append(
                    {
                        "address": str(vote.get("address", "")),
                        "public_key": str(vote.get("public_key", "")),
                        "signature": str(vote.get("signature", "")),
                    }
                )
            return

        if message.type == MessageType.BLOCKS:
            raw_blocks = message.payload.get("blocks", []) or []
            blocks = [Block.from_dict(dict(item)) for item in raw_blocks]
            self.sync.apply_blocks(blocks)
            if blocks:
                max_h = max(item.height for item in blocks)
                if peer.height > max_h:
                    await peer.send(
                        Message(
                            type=MessageType.GET_BLOCKS,
                            node_id=self.node_id,
                            payload={"start_height": max_h + 1, "limit": 50},
                        )
                    )
            return

        if message.type == MessageType.PING:
            await peer.send(Message(type=MessageType.PONG, node_id=self.node_id, payload={}))

    async def collect_proposal_votes(self, proposal: Dict[str, object], timeout: float = 3.0) -> List[Dict[str, str]]:
        """Broadcast a block proposal and wait for Dilithium votes on this loop."""
        block_hash = str(proposal.get("hash", "")).strip().lower()
        if len(block_hash) != 64:
            return []
        async with self._pending_lock:
            self._pending_votes[block_hash] = []
        await self._broadcast(
            Message(
                type=MessageType.PROPOSE_BLOCK,
                node_id=self.node_id,
                payload=dict(proposal),
            )
        )
        await asyncio.sleep(max(0.2, float(timeout)))
        async with self._pending_lock:
            votes = list(self._pending_votes.pop(block_hash, []))
        return votes

    async def broadcast_tx(self, tx: Transaction) -> None:
        message = Message(type=MessageType.NEW_TX, node_id=self.node_id, payload={"tx": tx.to_dict()})
        await self._broadcast(message)

    async def broadcast_block(self, block: Block) -> None:
        message = Message(
            type=MessageType.NEW_BLOCK,
            node_id=self.node_id,
            payload={"block": block.to_dict()},
        )
        await self._broadcast(message)

    async def _broadcast(self, message: Message) -> None:
        tasks = []
        addresses = []
        for address, peer in list(self.peers.items()):
            if self.health.is_banned(address):
                continue
            addresses.append(address)
            tasks.append(peer.send(message))
        if not tasks:
            return
        results = await asyncio.gather(*tasks, return_exceptions=True)
        for index, result in enumerate(results):
            addr = addresses[index]
            health = self.health.get(addr)
            if isinstance(result, Exception):
                health.mark_failed_send()
            else:
                health.mark_ok()

    async def _maintenance_loop(self) -> None:
        while self._running:
            try:
                await self._reconnect_missing_peers()
                await self._request_peer_exchange()
                await self._heartbeat()
                await self._sync_from_taller_peers()
            except Exception:
                # best-effort background loop
                pass
            await asyncio.sleep(5)

    async def _reconnect_missing_peers(self) -> None:
        for candidate in self.discovery.all_candidates():
            if len(self.peers) >= self.max_peers:
                return
            if candidate in self.peers:
                continue
            if self.health.is_banned(candidate):
                continue
            if self._is_self_address(candidate):
                continue
            await self._connect_peer(candidate)

    async def _request_peer_exchange(self) -> None:
        peers = list(self.peers.values())
        if not peers:
            return
        sample = random.sample(peers, k=min(3, len(peers)))
        msg = Message(type=MessageType.GET_PEERS, node_id=self.node_id, payload={})
        for peer in sample:
            try:
                await peer.send(msg)
            except Exception:
                self.health.get(peer.address).mark_failed_send()

    async def _heartbeat(self) -> None:
        now = time.time()
        ping = Message(type=MessageType.PING, node_id=self.node_id, payload={})
        stale_addresses = []
        for address, peer in list(self.peers.items()):
            if now - peer.last_seen > self.peer_timeout * 2:
                stale_addresses.append(address)
                continue
            try:
                await peer.send(ping)
            except Exception:
                self.health.get(address).mark_failed_send()
        for address in stale_addresses:
            peer = self.peers.pop(address, None)
            if peer and peer.websocket:
                try:
                    await peer.websocket.close()
                except Exception:
                    pass

    async def _sync_from_taller_peers(self) -> None:
        local_h = self._local_height()
        taller = [peer for peer in self.peers.values() if peer.height > local_h]
        if not taller:
            return
        best_peer = sorted(taller, key=lambda item: item.height, reverse=True)[0]
        try:
            await best_peer.send(
                Message(
                    type=MessageType.GET_BLOCKS,
                    node_id=self.node_id,
                    payload={"start_height": local_h + 1, "limit": 50},
                )
            )
        except Exception:
            self.health.get(best_peer.address).mark_failed_send()

    def _local_height(self) -> int:
        latest = self.chain.get_latest_block()
        return latest.height if latest else -1

    def snapshot(self) -> Dict[str, object]:
        return {
            "node_id": self.node_id,
            "host": self.host,
            "port": self.port,
            "peers": [
                {
                    "address": peer.address,
                    "node_id": peer.node_id,
                    "height": peer.height,
                    "last_seen": peer.last_seen,
                }
                for peer in self.peers.values()
            ],
        }

