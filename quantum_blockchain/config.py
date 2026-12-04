"""Centralized chain configuration helpers."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import List
from .networks import default_bootstrap_nodes, network_name_from_chain_id


@dataclass
class ChainConfig:
    chain_id: int = 7771
    chain_name: str = "WeAD Quantum Chain"
    network_name: str = "mainnet"
    native_token: str = "QWD"
    total_supply: float = 8_100_000_000.0
    block_interval: int = 30
    max_txs_per_block: int = 100
    min_stake: float = 10_000.0
    base_fee: float = 0.001
    gas_limit_per_block: int = 1_000_000
    bootstrap_nodes: List[str] = field(default_factory=list)
    genesis_file: str = "genesis.json"
    p2p_port: int = 9900
    p2p_external_host: str = "wead.live"
    max_peers: int = 25
    peer_timeout: int = 30


def _parse_bootstrap_nodes(raw: str) -> List[str]:
    raw = (raw or "").strip()
    if not raw:
        return []
    if raw.startswith("["):
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, list):
                return [str(item).strip() for item in parsed if str(item).strip()]
        except Exception:
            pass
    return [item.strip() for item in raw.split(",") if item.strip()]


def load_chain_config() -> ChainConfig:
    """Load runtime chain configuration from environment variables."""
    chain_id = int(os.getenv("QCHAIN_ID", "7771"))
    bootstrap_default = ",".join(default_bootstrap_nodes(chain_id))
    network_name = os.getenv("QCHAIN_NETWORK_NAME", network_name_from_chain_id(chain_id))
    return ChainConfig(
        chain_id=chain_id,
        chain_name=os.getenv("QCHAIN_NAME", "WeAD Quantum Chain"),
        network_name=network_name,
        native_token=os.getenv("QCHAIN_TOKEN_SYMBOL", "QWD"),
        total_supply=float(os.getenv("QCHAIN_TOTAL_SUPPLY", "8100000000")),
        block_interval=int(os.getenv("QCHAIN_BLOCK_INTERVAL", "30")),
        max_txs_per_block=int(os.getenv("QCHAIN_MAX_TX_PER_BLOCK", "100")),
        min_stake=float(os.getenv("QCHAIN_MIN_STAKE", "10000")),
        base_fee=float(os.getenv("QCHAIN_BASE_FEE", "0.001")),
        gas_limit_per_block=int(os.getenv("QCHAIN_GAS_LIMIT", "1000000")),
        bootstrap_nodes=_parse_bootstrap_nodes(
            os.getenv("QCHAIN_BOOTSTRAP_NODES", bootstrap_default)
        ),
        genesis_file=os.getenv("QCHAIN_GENESIS_FILE", "genesis.json"),
        p2p_port=int(
            os.getenv(
                "QCHAIN_P2P_PORT",
                str(9901 if network_name == "testnet" else 9900),
            )
        ),
        p2p_external_host=os.getenv("QCHAIN_P2P_EXTERNAL_HOST", "wead.live"),
        max_peers=int(os.getenv("QCHAIN_MAX_PEERS", "25")),
        peer_timeout=int(os.getenv("QCHAIN_PEER_TIMEOUT", "30")),
    )

