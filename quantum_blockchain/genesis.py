"""Genesis helpers and system wallet persistence."""

from __future__ import annotations

import json
import os
import time
from typing import Dict

from .config import load_chain_config
from .consensus import generate_quantum_proof, generate_quantum_seed
from .models import Block, Transaction, compute_tx_id
from .wallet import (
    address_from_public_key,
    create_wallet,
    register_wallet_algorithm,
    sign_transaction,
)


def _system_wallet_path() -> str:
    explicit = os.getenv("QCHAIN_SYSTEM_WALLET_FILE", "").strip()
    if explicit:
        return explicit
    cfg = load_chain_config()
    network_name = getattr(cfg, "network_name", "mainnet")
    return f"qchain_wallet_{network_name}.json"


def _minter_wallet_path() -> str:
    explicit = os.getenv("QCHAIN_MINTER_WALLET_FILE", "").strip()
    if explicit:
        return explicit
    cfg = load_chain_config()
    network_name = getattr(cfg, "network_name", "mainnet")
    return f"qchain_wallet_{network_name}_minter.json"


def load_or_create_minter_wallet() -> Dict[str, str]:
    """Faucet minter — separate from the block-producer system wallet."""
    wallet_path = _minter_wallet_path()
    if os.path.exists(wallet_path):
        with open(wallet_path, "r", encoding="utf-8") as handle:
            wallet = json.load(handle)
            algo = str(wallet.get("algorithm", "dilithium"))
            register_wallet_algorithm(str(wallet["secret_key"]), algo)
            return {
                "address": str(wallet["address"]),
                "public_key": str(wallet["public_key"]),
                "secret_key": str(wallet["secret_key"]),
                "algorithm": algo,
            }
    wallet = create_wallet()
    with open(wallet_path, "w", encoding="utf-8") as handle:
        json.dump(wallet, handle, indent=2)
    os.chmod(wallet_path, 0o600)
    return wallet


def _validator_wallet_path(index: int) -> str:
    explicit = os.getenv(f"QCHAIN_VALIDATOR_{int(index)}_WALLET_FILE", "").strip()
    if explicit:
        return explicit
    cfg = load_chain_config()
    network_name = getattr(cfg, "network_name", "mainnet")
    return f"qchain_wallet_{network_name}_val{int(index)}.json"


def load_or_create_validator_wallet(index: int) -> Dict[str, str]:
    """Extra quorum voter identity. Never log secret_key."""
    wallet_path = _validator_wallet_path(index)
    if os.path.exists(wallet_path):
        with open(wallet_path, "r", encoding="utf-8") as handle:
            wallet = json.load(handle)
            algo = str(wallet.get("algorithm", "dilithium"))
            register_wallet_algorithm(str(wallet["secret_key"]), algo)
            return {
                "address": str(wallet["address"]),
                "public_key": str(wallet["public_key"]),
                "secret_key": str(wallet["secret_key"]),
                "algorithm": algo,
            }
    wallet = create_wallet()
    with open(wallet_path, "w", encoding="utf-8") as handle:
        json.dump(wallet, handle, indent=2)
    os.chmod(wallet_path, 0o600)
    return wallet


def load_or_create_system_wallet() -> Dict[str, str]:
    """Load system wallet from disk or create one."""
    wallet_path = _system_wallet_path()
    if os.path.exists(wallet_path):
        with open(wallet_path, "r", encoding="utf-8") as handle:
            wallet = json.load(handle)
            algo = str(wallet.get("algorithm", "dilithium"))
            register_wallet_algorithm(str(wallet["secret_key"]), algo)
            return {
                "address": str(wallet["address"]),
                "public_key": str(wallet["public_key"]),
                "secret_key": str(wallet["secret_key"]),
                "algorithm": algo,
            }

    wallet = create_wallet()
    with open(wallet_path, "w", encoding="utf-8") as handle:
        json.dump(wallet, handle, indent=2)
    return wallet


def create_genesis_block(system_wallet: Dict[str, str]) -> Block:
    """Create the genesis block minting total supply to system wallet."""
    cfg = load_chain_config()
    total_supply = cfg.total_supply
    ts = time.time()

    mint_tx = Transaction(
        tx_id="",
        sender=system_wallet["address"],
        recipient=system_wallet["address"],
        value=round(total_supply, 6),
        data="genesis-mint",
        timestamp=ts,
        nonce=0,
        public_key=system_wallet["public_key"],
        signature="",
        tx_type="mint",
        chain_id=cfg.chain_id,
    )
    mint_tx.tx_id = compute_tx_id(
        sender=mint_tx.sender,
        recipient=mint_tx.recipient,
        value=mint_tx.value,
        data=mint_tx.data,
        timestamp=mint_tx.timestamp,
        nonce=mint_tx.nonce,
        chain_id=mint_tx.chain_id,
        tx_type=mint_tx.tx_type,
    )
    mint_tx.signature = sign_transaction(mint_tx.tx_id, system_wallet)

    seed = generate_quantum_seed()
    proof = generate_quantum_proof(seed, shots=1000, use_hardware=True)

    block = Block(
        height=0,
        timestamp=ts,
        previous_hash="0" * 64,
        transactions=[mint_tx],
        quantum_seed=seed,
        quantum_proof=proof,
        validator=address_from_public_key(system_wallet["public_key"]),
        validator_public_key=system_wallet["public_key"],
    )
    block.finalize()
    block.signature = sign_transaction(block.hash, system_wallet)
    return block
