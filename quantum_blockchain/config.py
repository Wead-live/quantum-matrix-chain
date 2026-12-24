"""Centralized chain configuration helpers."""

from __future__ import annotations

import json
import os
from functools import lru_cache
from pathlib import Path
from dataclasses import dataclass, field
from typing import FrozenSet, List, Optional
from .networks import default_addresses, default_bootstrap_nodes, has_fixed_genesis, network_name_from_chain_id


@dataclass
class ChainConfig:
    chain_id: int = 7773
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
    evm_activation_height: int = 999_999_999
    # None means no restriction (testnet and private networks).
    approved_validators: Optional[FrozenSet[str]] = None
    approved_minters: Optional[FrozenSet[str]] = None
    bridge_hold: FrozenSet[str] = frozenset()
    faucet_enabled: bool = True
    fixed_genesis: bool = False
    genesis_hash: str = ""
    bridge_enabled: bool = True
    read_only: bool = False

    def is_approved_validator(self, address: str) -> bool:
        return self.approved_validators is None or _clean_address(address) in self.approved_validators


def _clean_address(value: object) -> str:
    return str(value or "").strip().lower().removeprefix("0x")


def _address_set(raw: str) -> FrozenSet[str]:
    return frozenset(filter(None, map(_clean_address, raw.split(","))))


def _approved_addresses(env_name: str, chain_id: int, key: str) -> Optional[FrozenSet[str]]:
    raw = os.getenv(env_name, "").strip()
    if raw == "*":
        return None
    if raw:
        return _address_set(raw)
    defaults = default_addresses(chain_id, key)
    return None if defaults is None else _address_set(",".join(defaults))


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


@lru_cache(maxsize=1)
def active_network() -> dict:
    """Which network this installation runs (active-network.json)."""
    path = Path(__file__).resolve().parent / "active-network.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}


active_network()  # Read once, when the process starts. A running process must never move to another network or database.


@lru_cache(maxsize=2)
def _read_page(path: str, changed: int) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def page_settings(chain_id: int) -> dict:
    """What pages show about this network: contract addresses and the notice date (network-page.json). Picked up at once."""
    path = str(Path(__file__).resolve().parent / "network-page.json")
    try:
        page = _read_page(path, os.stat(path).st_mtime_ns)
    except FileNotFoundError:
        return {}
    return page if int(page.get("chain_id") or 0) == int(chain_id) else {}


def closed_networks() -> dict:
    """{chain id: database path} of networks this installation used to run."""
    return {int(k): str(v) for k, v in (active_network().get("closed") or {}).items()}


def active_setting(chain_id: int, key: str) -> str:
    active = active_network()
    return str(active.get(key) or "") if int(active.get("chain_id") or 0) == int(chain_id) else ""


def load_chain_config() -> ChainConfig:
    """Load runtime chain configuration from environment variables."""
    chain_id = int(os.getenv("QCHAIN_ID") or active_network().get("chain_id") or 7773)
    bootstrap_default = ",".join(default_bootstrap_nodes(chain_id))
    network_name = os.getenv("QCHAIN_NETWORK_NAME") or active_setting(chain_id, "network_name") or network_name_from_chain_id(chain_id)
    default_gas_limit = "15000000"
    fixed_genesis = has_fixed_genesis(chain_id)
    default_evm_height = "0" if (fixed_genesis or network_name == "testnet" or chain_id == 7772) else "582800"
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
        gas_limit_per_block=int(os.getenv("QCHAIN_GAS_LIMIT", default_gas_limit)),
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
        evm_activation_height=int(os.getenv("QCHAIN_EVM_ACTIVATION_HEIGHT", default_evm_height)),
        approved_validators=_approved_addresses("QCHAIN_APPROVED_VALIDATORS", chain_id, "approved_validators"),
        approved_minters=_approved_addresses("QCHAIN_APPROVED_MINTERS", chain_id, "approved_minters"),
        bridge_hold=_address_set(os.getenv("QCHAIN_BRIDGE_HOLD", "")),
        # Free coins are for the testnet. No setting can open a faucet on mainnet.
        faucet_enabled=chain_id == 7772 and os.getenv("QCHAIN_FAUCET_ENABLED", "1").strip() == "1",
        fixed_genesis=fixed_genesis,
        genesis_hash=(os.getenv("QCHAIN_GENESIS_HASH") or active_setting(chain_id, "genesis_hash")).strip().lower(),
        # A new network has no bridge contracts of its own yet.
        bridge_enabled=os.getenv("QCHAIN_BRIDGE_ENABLED", "0" if fixed_genesis else "1").strip() == "1",
        read_only=os.getenv("QCHAIN_READ_ONLY", "0").strip() == "1",
    )

