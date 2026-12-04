"""Standalone CLI utilities for the public chain rollout."""

from __future__ import annotations

import argparse
import json
import os
import time
from typing import Any, Dict

from . import init_chain
from . import db
from .config import load_chain_config
from .networks import NETWORKS
from .staking import StakingManager
from .wallet import create_wallet


def _print(payload: Dict[str, Any]) -> None:
    print(json.dumps(payload, indent=2))


def _ensure_db() -> None:
    db.init_db()


def cmd_wallet_create(_: argparse.Namespace) -> None:
    _print(create_wallet())


def cmd_status(_: argparse.Namespace) -> None:
    _ensure_db()
    cfg = load_chain_config()
    latest = db.get_latest_block()
    _print(
        {
            "chain_id": cfg.chain_id,
            "chain_name": cfg.chain_name,
            "height": latest.height if latest else -1,
            "latest_hash": latest.hash if latest else "",
            "validators": len(db.get_validators()),
            "peers": len(db.get_peers(limit=1000)),
        }
    )


def cmd_stake(args: argparse.Namespace) -> None:
    _ensure_db()
    staking = StakingManager()
    ok, msg = staking.stake(args.address, args.amount, public_key=args.public_key or "")
    _print({"success": ok, "message": msg, "stake": staking.get_stake(args.address)})


def cmd_unstake(args: argparse.Namespace) -> None:
    _ensure_db()
    staking = StakingManager()
    ok, msg = staking.unstake(args.address, cooldown_blocks=args.cooldown_blocks)
    _print({"success": ok, "message": msg, "stake": staking.get_stake(args.address)})


def cmd_peers(args: argparse.Namespace) -> None:
    _ensure_db()
    peers = db.get_peers(limit=args.limit)
    _print({"count": len(peers), "peers": peers})


def cmd_add_peer(args: argparse.Namespace) -> None:
    _ensure_db()
    address = str(args.address or "").strip()
    if not address:
        _print({"success": False, "error": "address is required"})
        return
    db.save_peer(address, {"added_by": "cli", "added_at": time.time()})
    _print({"success": True, "peer": address})


def cmd_run_node(_: argparse.Namespace) -> None:
    runtime = init_chain()
    latest = db.get_latest_block()
    _print(
        {
            "success": True,
            "message": "Node runtime started",
            "height": latest.height if latest else -1,
            "p2p_enabled": bool(runtime.get("p2p")),
        }
    )
    try:
        while True:
            time.sleep(3)
    except KeyboardInterrupt:
        _print({"success": True, "message": "Node stopped"})


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="quantum_blockchain", description="QWD chain CLI")
    parser.add_argument("--network", choices=["mainnet", "testnet"], help="Network profile")
    sub = parser.add_subparsers(dest="command", required=True)

    wallet = sub.add_parser("wallet-create", help="Create a PQ wallet")
    wallet.set_defaults(func=cmd_wallet_create)

    status = sub.add_parser("status", help="Show chain status")
    status.set_defaults(func=cmd_status)

    stake = sub.add_parser("stake", help="Stake QWD to become validator")
    stake.add_argument("--address", required=True)
    stake.add_argument("--amount", type=float, required=True)
    stake.add_argument("--public-key")
    stake.set_defaults(func=cmd_stake)

    unstake = sub.add_parser("unstake", help="Request unstake")
    unstake.add_argument("--address", required=True)
    unstake.add_argument("--cooldown-blocks", type=int, default=100)
    unstake.set_defaults(func=cmd_unstake)

    peers = sub.add_parser("peers", help="List known peers")
    peers.add_argument("--limit", type=int, default=100)
    peers.set_defaults(func=cmd_peers)

    add_peer = sub.add_parser("add-peer", help="Add a peer candidate")
    add_peer.add_argument("--address", required=True)
    add_peer.set_defaults(func=cmd_add_peer)

    run_node = sub.add_parser("run-node", help="Run standalone chain node")
    run_node.set_defaults(func=cmd_run_node)
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    _apply_network(args.network)
    args.func(args)


def _apply_network(network_name: str | None) -> None:
    if not network_name:
        return
    profile = NETWORKS.get(network_name, {})
    chain_id = int(profile.get("chain_id", 7771))
    p2p_port = int(profile.get("p2p_port", 9900))
    os.environ["QCHAIN_NETWORK_NAME"] = network_name
    os.environ["QCHAIN_ID"] = str(chain_id)
    os.environ["QCHAIN_P2P_PORT"] = str(p2p_port)
    if "QCHAIN_DB" not in os.environ:
        os.environ["QCHAIN_DB"] = (
            "quantum_chain_testnet.db" if network_name == "testnet" else "quantum_chain_mainnet.db"
        )
    if "QCHAIN_SYSTEM_WALLET_FILE" not in os.environ:
        os.environ["QCHAIN_SYSTEM_WALLET_FILE"] = f"qchain_wallet_{network_name}.json"


if __name__ == "__main__":
    main()

