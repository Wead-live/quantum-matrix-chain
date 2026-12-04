"""WeAD Quantum Blockchain package runtime."""

from __future__ import annotations

from typing import Dict

from . import db


def init_chain() -> Dict[str, object]:
    """Initialize DB, chain runtime, genesis state, and producer."""
    import asyncio
    import os
    import threading

    from .api import set_runtime
    from .chain import QuantumChain
    from .config import load_chain_config
    from .db import create_or_update_account, get_latest_block
    from .fees import calculate_fee, estimate_gas
    from .genesis import create_genesis_block, load_or_create_minter_wallet, load_or_create_system_wallet
    from .mempool import Mempool
    from .models import Account, Transaction, compute_tx_id
    from .p2p.node import P2PNode
    from .producer import BlockProducer
    from .staking import StakingManager
    from .wallet import sign_transaction

    try:
        from .spaces_storage import SpacesStorage, SnapshotScheduler
    except ImportError:
        SpacesStorage = None  # type: ignore[assignment,misc]
        SnapshotScheduler = None  # type: ignore[assignment,misc]

    db.init_db()
    cfg = load_chain_config()

    mempool = Mempool()
    chain = QuantumChain(mempool=mempool)
    system_wallet = load_or_create_system_wallet()

    system_account = db.get_account(system_wallet["address"])
    if system_account is None:
        system_account = Account(
            address=system_wallet["address"],
            balance=0.0,
            nonce=0,
            public_key=system_wallet["public_key"],
            is_validator=True,
            created_at=0.0,
        )
    else:
        system_account.is_validator = True
    create_or_update_account(system_account)

    if get_latest_block() is None:
        genesis = create_genesis_block(system_wallet)
        ok, msg = chain.validate_block(genesis, None)
        if not ok:
            raise RuntimeError(f"Invalid genesis block: {msg}")
        chain.apply_block(genesis)
        refreshed = db.get_account(system_wallet["address"])
        if refreshed:
            refreshed.is_validator = True
            create_or_update_account(refreshed)

    staking = StakingManager()
    system_stake = staking.get_stake(system_wallet["address"])
    if not system_stake:
        refreshed = db.get_account(system_wallet["address"])
        if refreshed:
            bootstrap_stake = min(refreshed.balance, staking.config.min_stake)
            if bootstrap_stake > 0:
                db.upsert_stake(
                    system_wallet["address"],
                    amount=bootstrap_stake,
                    status="active",
                )

    minter_wallet = load_or_create_minter_wallet()
    chain.set_authorized_minters([system_wallet["address"], minter_wallet["address"]])

    producer = BlockProducer(chain=chain, mempool=mempool, system_wallet=system_wallet)

    p2p_runtime = None
    if os.getenv("QCHAIN_ENABLE_P2P", "1") == "1":
        host = os.getenv("QCHAIN_P2P_HOST", "0.0.0.0")
        port = int(os.getenv("QCHAIN_P2P_PORT", str(cfg.p2p_port)))
        node = P2PNode(host=host, port=port, chain=chain, mempool=mempool)
        node.set_identity(system_wallet, role="writer")
        loop = asyncio.new_event_loop()

        def _run_p2p() -> None:
            asyncio.set_event_loop(loop)
            try:
                loop.run_until_complete(node.start())
                loop.run_forever()
            except Exception as exc:
                print(f"[QCHAIN][P2P] failed to start: {exc}")

        thread = threading.Thread(target=_run_p2p, daemon=True, name="qchain-p2p")
        thread.start()
        __import__("time").sleep(0.5)
        producer.p2p_node = node
        producer.p2p_loop = loop
        producer.on_block_produced = node.broadcast_block
        p2p_runtime = {"node": node, "loop": loop, "thread": thread}

    if os.getenv("QCHAIN_PRODUCER_ENABLED", "1") == "1":
        producer.start()

    snapshot_scheduler = None
    spaces = None
    if SpacesStorage is not None:
        try:
            spaces = SpacesStorage()
            if spaces.enabled and SnapshotScheduler is not None:
                # Chain state already lives in the SQLite DB. Gzip copies filled /tmp.
                interval = float(os.getenv("QCHAIN_SNAPSHOT_HOURS", "0"))
                if interval > 0:
                    snapshot_scheduler = SnapshotScheduler(spaces, interval_hours=interval)
                    snapshot_scheduler.start()
        except Exception:
            spaces = None

    set_runtime(
        chain=chain,
        mempool=mempool,
        system_wallet=system_wallet,
        minter_wallet=minter_wallet,
        runtime_info={
            "p2p_enabled": p2p_runtime is not None,
            "p2p_node": (p2p_runtime or {}).get("node") if p2p_runtime else None,
            "peer_count": 0,
            "spaces_enabled": spaces is not None and spaces.enabled,
        },
    )

    _fund_minter_pool(chain, system_wallet, minter_wallet)

    return {
        "chain": chain,
        "mempool": mempool,
        "producer": producer,
        "system_wallet": system_wallet,
        "minter_wallet": minter_wallet,
        "staking": staking,
        "p2p": p2p_runtime,
        "spaces": spaces,
        "snapshot_scheduler": snapshot_scheduler,
    }


def _fund_minter_pool(chain, system_wallet: Dict[str, str], minter_wallet: Dict[str, str]) -> None:
    """One-shot transfer from system wallet to minter if the pool is empty."""
    from .config import load_chain_config
    from .fees import calculate_fee, estimate_gas
    from .models import Transaction, compute_tx_id
    from .wallet import sign_transaction

    minter_acct = db.get_account(minter_wallet["address"])
    if minter_acct is not None and minter_acct.balance > 0:
        return
    system_acct = db.get_account(system_wallet["address"])
    if system_acct is None or system_acct.balance <= 0:
        print("[QCHAIN] minter fund skipped — system account empty")
        return
    cfg = load_chain_config()
    is_testnet = getattr(cfg, "network_name", "mainnet") == "testnet" or int(cfg.chain_id) == 7772
    amount = float(
        __import__("os").getenv("QCHAIN_MINTER_POOL", "10000000" if is_testnet else "1000000")
    )
    amount = min(amount, max(0.0, system_acct.balance - 1.0))
    if amount < 1:
        return
    now = __import__("time").time()
    tx = Transaction(
        tx_id="",
        sender=system_wallet["address"],
        recipient=minter_wallet["address"],
        value=round(amount, 6),
        data="minter-pool-fund",
        timestamp=now,
        nonce=system_acct.nonce,
        public_key=system_wallet["public_key"],
        signature="",
        tx_type="transfer",
        chain_id=cfg.chain_id,
    )
    tx.gas_limit = estimate_gas(tx)
    tx.fee = calculate_fee(tx)
    tx.tx_id = compute_tx_id(
        tx.sender, tx.recipient, tx.value, tx.data, tx.timestamp, tx.nonce,
        gas_limit=tx.gas_limit, gas_price=tx.gas_price, chain_id=tx.chain_id, tx_type=tx.tx_type,
    )
    tx.signature = sign_transaction(tx.tx_id, system_wallet["secret_key"])
    ok, msg = chain.submit_transaction(tx)
    print(f"[QCHAIN] minter pool fund queued={ok} {msg}")
