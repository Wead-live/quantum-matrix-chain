"""Peer discovery helpers."""

from __future__ import annotations

from typing import List, Set

from .. import db


class PeerDiscovery:
    """Tracks bootstrap and discovered peers."""

    def __init__(self, bootstrap_nodes: List[str]) -> None:
        self.bootstrap_nodes = [node.strip() for node in bootstrap_nodes if node.strip()]
        self._seen: Set[str] = set(self.bootstrap_nodes)

    def all_candidates(self) -> List[str]:
        saved = [item["peer_address"] for item in db.get_peers(limit=1000)]
        combined = list(dict.fromkeys(self.bootstrap_nodes + saved))
        self._seen.update(combined)
        return combined

    def ingest(self, peers: List[str]) -> List[str]:
        new_items: List[str] = []
        for peer in peers:
            value = str(peer).strip()
            if not value or value in self._seen:
                continue
            self._seen.add(value)
            db.save_peer(value)
            new_items.append(value)
        return new_items

