"""Network profiles for Quantum Matrix Chain."""

from __future__ import annotations

from typing import Dict, List, Optional


NETWORKS: Dict[str, Dict[str, object]] = {
    "mainnet": {
        "chain_id": 7773,
        "p2p_port": 9900,
        "bootstrap_nodes": ["wss://wead.live/p2p"],
        "approved_validators": [
            "57bdc478650195830c4dde0b8bf41844cea6e089",
            "661005265b578ac94b41fc52deca00e87012d87e",
            "ee3695f4f2249e96995ad1e4f5fd1333373c6c56",
            "9a635a2e2c7da055f87b5b6ecb48acd4e56c2a84",
        ],
        # The whole supply is created in genesis. Nobody can mint afterwards.
        "approved_minters": [],
        "fixed_genesis": True,
    },
    # The first mainnet, closed in favour of 7773.
    "mainnet-7771": {
        "chain_id": 7771,
        "p2p_port": 9900,
        "bootstrap_nodes": ["wss://wead.live/p2p"],
        # Validator seats on mainnet are by approval. Override with
        # QCHAIN_APPROVED_VALIDATORS (comma separated, or * for an open set).
        "approved_validators": [
            "57bdc478650195830c4dde0b8bf41844cea6e089",
            "661005265b578ac94b41fc52deca00e87012d87e",
            "ee3695f4f2249e96995ad1e4f5fd1333373c6c56",
            "9a635a2e2c7da055f87b5b6ecb48acd4e56c2a84",
        ],
        # Accounts a voter accepts a mint from (QCHAIN_APPROVED_MINTERS).
        "approved_minters": [
            "57bdc478650195830c4dde0b8bf41844cea6e089",
            "2ec28705afe223e4a0ad5344d16553c40a963c6e",
        ],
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


def has_fixed_genesis(chain_id: int) -> bool:
    """Networks that start only from a prepared genesis file and can never mint again."""
    return bool(NETWORKS.get(network_name_from_chain_id(chain_id), {}).get("fixed_genesis"))


def default_bootstrap_nodes(chain_id: int) -> List[str]:
    name = network_name_from_chain_id(chain_id)
    profile = NETWORKS.get(name, {})
    nodes = profile.get("bootstrap_nodes", [])
    return [str(item) for item in nodes] if isinstance(nodes, list) else []


def default_addresses(chain_id: int, key: str) -> Optional[List[str]]:
    """Address list from a network profile, or None when the network has no such list."""
    nodes = NETWORKS.get(network_name_from_chain_id(chain_id), {}).get(key)
    return [str(item) for item in nodes] if isinstance(nodes, list) else None
