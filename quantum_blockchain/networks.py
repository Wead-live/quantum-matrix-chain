"""Network profiles for Quantum Matrix Chain."""

from __future__ import annotations

from typing import Dict, List


NETWORKS: Dict[str, Dict[str, object]] = {
    "mainnet": {
        "chain_id": 7771,
        "p2p_port": 9900,
        "bootstrap_nodes": ["wss://wead.live/p2p"],
    },
    "testnet": {
        "chain_id": 7772,
        "p2p_port": 9901,
        "bootstrap_nodes": ["wss://wead.live/p2p-testnet"],
    },
}


def network_name_from_chain_id(chain_id: int) -> str:
    for name, profile in NETWORKS.items():
        if int(profile.get("chain_id", -1)) == int(chain_id):
            return name
    return "custom"


def default_bootstrap_nodes(chain_id: int) -> List[str]:
    name = network_name_from_chain_id(chain_id)
    profile = NETWORKS.get(name, {})
    nodes = profile.get("bootstrap_nodes", [])
    return [str(item) for item in nodes] if isinstance(nodes, list) else []
