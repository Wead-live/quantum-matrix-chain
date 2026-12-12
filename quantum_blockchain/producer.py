"""Background block producer for the quantum chain."""

from __future__ import annotations

import asyncio
import json
import os
import threading
import time
import urllib.error
import urllib.request
from typing import Awaitable, Callable, Dict, List, Optional

from . import db
from .chain import QuantumChain
from .config import load_chain_config
from .consensus import (
    generate_quantum_proof,
    generate_quantum_seed,
    select_validator,
)
from .fees import calculate_fee, estimate_gas
from .genesis import load_or_create_validator_wallet
from .mempool import Mempool
from .models import Block, Transaction, compute_merkle_root, compute_tx_id
from .staking import StakingManager
from .wallet import sign_transaction

try:
    from .spaces_storage import SpacesStorage
except ImportError:
    SpacesStorage = None  # type: ignore[assignment,misc]


class BlockProducer:
    """Produces blocks at a fixed interval from mempool transactions."""

    def __init__(
        self,
        chain: QuantumChain,
        mempool: Mempool,
        system_wallet: Dict[str, str],
        on_block_produced: Optional[Callable[[Block], Awaitable[None]]] = None,
    ) -> None:
        self.chain = chain
        self.mempool = mempool
        self.system_wallet = system_wallet
        self.config = load_chain_config()
        self.block_interval = int(os.getenv("QCHAIN_BLOCK_INTERVAL", str(self.config.block_interval)))
        self.max_txs_per_block = int(
            os.getenv("QCHAIN_MAX_TX_PER_BLOCK", str(self.config.max_txs_per_block))
        )
        self.node_address = system_wallet["address"]
        self.staking = StakingManager()
        self.on_block_produced = on_block_produced
        self.p2p_node = None
        self.p2p_loop = None
        self.wukong_interval = int(os.getenv("QCHAIN_WUKONG_INTERVAL", "1500"))
        self._first_hw_done = False
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._spaces: Optional[object] = None
        self._bootstrap_done = False
        if SpacesStorage is not None:
            try:
                s = SpacesStorage()
                if s.enabled:
                    self._spaces = s
            except Exception:
                pass

    @property
    def running(self) -> bool:
        return self._running

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(target=self._loop, daemon=True, name="qchain-producer")
        self._thread.start()

    def stop(self) -> None:
        self._running = False

    def _loop(self) -> None:
        while self._running:
            try:
                self._maybe_bootstrap_quorum()
                self._produce_block()
            except Exception as exc:
                print(f"[QCHAIN] producer error: {exc}")
            time.sleep(self.block_interval)

    def _quorum_bootstrap_enabled(self) -> bool:
        raw = os.getenv("QCHAIN_QUORUM_BOOTSTRAP", "").strip()
        if raw:
            return raw == "1"
        return int(self.config.chain_id) == 7771

    def _voter_urls(self) -> List[str]:
        raw = os.getenv("QCHAIN_VOTER_URLS", "http://127.0.0.1:9911")
        return [item.strip().rstrip("/") for item in raw.split(",") if item.strip()]

    def _maybe_bootstrap_quorum(self) -> None:
        """Fund + stake two extra Dilithium validators. Does not block Flask boot."""
        if self._bootstrap_done or not self._quorum_bootstrap_enabled():
            return
        active = self.staking.get_active_validators()
        if len(active) >= 3:
            self._bootstrap_done = True
            return
        min_stake = float(self.config.min_stake)
        fund_amount = round(min_stake + 1.0, 6)
        pending = self.mempool.get_all()
        pending_data = {str(tx.data) for tx in pending}
        system_acct = db.get_account(self.system_wallet["address"])
        if system_acct is None:
            return
        nonce = int(system_acct.nonce) + sum(
            1 for tx in pending if tx.sender == self.system_wallet["address"]
        )
        for index in (1, 2):
            wallet = load_or_create_validator_wallet(index)
            addr = wallet["address"]
            marker = f"quorum-bootstrap-val{index}"
            account = db.get_account(addr)
            stake = self.staking.get_stake(addr)
            if account and float(account.balance) >= min_stake:
                if not stake or str(stake.get("status")) != "active":
                    ok, msg = self.staking.stake(addr, min_stake, public_key=wallet["public_key"])
                    print(f"[QCHAIN] quorum stake val{index}={addr} ok={ok} {msg}")
                continue
            if marker in pending_data:
                continue
            if system_acct.balance < fund_amount + 1.0:
                print("[QCHAIN] quorum bootstrap skipped — system liquid balance too low")
                return
            now = time.time()
            tx = Transaction(
                tx_id="",
                sender=self.system_wallet["address"],
                recipient=addr,
                value=fund_amount,
                data=marker,
                timestamp=now,
                nonce=nonce,
                public_key=self.system_wallet["public_key"],
                signature="",
                tx_type="transfer",
                chain_id=self.config.chain_id,
            )
            tx.gas_limit = estimate_gas(tx)
            tx.fee = calculate_fee(tx)
            tx.tx_id = compute_tx_id(
                tx.sender,
                tx.recipient,
                tx.value,
                tx.data,
                tx.timestamp,
                tx.nonce,
                gas_limit=tx.gas_limit,
                gas_price=tx.gas_price,
                chain_id=tx.chain_id,
                tx_type=tx.tx_type,
            )
            tx.signature = sign_transaction(tx.tx_id, self.system_wallet)
            ok, msg = self.chain.submit_transaction(tx)
            print(f"[QCHAIN] quorum fund val{index}={addr} queued={ok} {msg}")
            if ok:
                nonce += 1

    def _build_vote_proposal(self, block: Block) -> Dict[str, object]:
        return {
            "hash": block.hash,
            "height": int(block.height),
            "previous_hash": block.previous_hash,
            "chain_id": int(self.config.chain_id),
            "validator": block.validator,
            "validator_public_key": block.validator_public_key,
            "timestamp": float(block.timestamp),
            "merkle_root": block.merkle_root,
            "state_root": block.state_root or "",
            "total_fees": round(float(block.total_fees), 6),
            "gas_used": int(block.gas_used),
            "tx_count": int(block.tx_count),
            "quantum_seed": block.quantum_seed,
            "quantum_proof": block.quantum_proof,
        }

    def _collect_votes(self, block: Block) -> List[Dict[str, str]]:
        payload = json.dumps(
            self._build_vote_proposal(block),
            separators=(",", ":"),
        ).encode("utf-8")
        votes: List[Dict[str, str]] = []
        for url in self._voter_urls():
            req = urllib.request.Request(
                f"{url}/vote",
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=4) as resp:
                    data = json.loads(resp.read().decode("utf-8") or "{}")
            except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
                print(f"[QCHAIN] voter {url} failed: {exc}")
                continue
            vote = data.get("vote") if isinstance(data, dict) else None
            if isinstance(vote, dict) and vote.get("signature"):
                entry = {
                    "address": str(vote.get("address", "")),
                    "public_key": str(vote.get("public_key", "")),
                    "signature": str(vote.get("signature", "")),
                }
                if vote.get("algorithm"):
                    entry["algorithm"] = str(vote.get("algorithm")).strip().lower()
                votes.append(entry)
        return votes

    def _collect_p2p_votes(self, block: Block) -> List[Dict[str, str]]:
        node = self.p2p_node
        loop = self.p2p_loop
        if node is None or loop is None:
            return []
        try:
            if not loop.is_running():
                return []
        except Exception:
            return []
        proposal = self._build_vote_proposal(block)
        try:
            fut = asyncio.run_coroutine_threadsafe(
                node.collect_proposal_votes(proposal, timeout=3.0),
                loop,
            )
            raw = fut.result(timeout=6.0)
        except Exception as exc:
            print(f"[QCHAIN] p2p votes failed: {exc}")
            return []
        votes: List[Dict[str, str]] = []
        for vote in raw or []:
            if isinstance(vote, dict) and vote.get("signature"):
                entry = {
                    "address": str(vote.get("address", "")),
                    "public_key": str(vote.get("public_key", "")),
                    "signature": str(vote.get("signature", "")),
                }
                if vote.get("algorithm"):
                    entry["algorithm"] = str(vote.get("algorithm")).strip().lower()
                votes.append(entry)
        return votes

    def _produce_block(self) -> None:
        latest = db.get_latest_block()
        next_height = 0 if latest is None else latest.height + 1
        prev_hash = "0" * 64 if latest is None else latest.hash

        pending = self.mempool.get_pending(self.max_txs_per_block)
        txs: list[Transaction] = []
        if pending:
            # Per-sender nonce order + in-block state view. A stale or duplicate
            # tx leaves the mempool instead of skipping the whole height.
            txs, dropped = self.chain.select_block_transactions(pending)
            if dropped:
                self.mempool.remove(dropped)
                print(f"[QCHAIN] dropped {len(dropped)} stale/invalid mempool tx(s) at height {next_height}")

        seed = generate_quantum_seed()
        validators = self.staking.get_active_validators()
        quorum_mode = len(validators) >= 3
        if validators and not quorum_mode:
            selected = select_validator(seed, validators)
            if selected.address != self.node_address:
                return
        use_hw = False
        if self.wukong_interval > 0:
            if not self._first_hw_done or next_height % self.wukong_interval == 0:
                use_hw = True
                self._first_hw_done = True
        proof = generate_quantum_proof(seed, shots=1000, use_hardware=use_hw)

        block = Block(
            height=next_height,
            timestamp=time.time(),
            previous_hash=prev_hash,
            transactions=txs,
            quantum_seed=seed,
            quantum_proof=proof,
            validator=self.system_wallet["address"],
            validator_public_key=self.system_wallet["public_key"],
        )
        # WEAD_QMC_PHASE_C_QSM_V1 — matrix digest before hash. Votes still sign hash.
        block.tx_count = len(block.transactions)
        block.total_fees = round(sum(float(tx.fee) for tx in block.transactions), 6)
        block.gas_used = int(sum(int(tx.gas_limit or 0) for tx in block.transactions))
        block.merkle_root = compute_merkle_root([tx.tx_id for tx in block.transactions])
        spec = proof.get("spectral") if isinstance(proof.get("spectral"), dict) else {}
        ext = proof.get("extraction") if isinstance(proof.get("extraction"), dict) else {}
        from qsm_header import attach_qsm_header, previous_digest_from_block

        block.quantum_proof["qsm_header"] = attach_qsm_header(
            height=block.height,
            merkle_root=block.merkle_root,
            state_root=block.state_root or "",
            previous_digest=previous_digest_from_block(latest),
            validators=[item.address for item in validators] if validators else [block.validator],
            spectral_bind=str(spec.get("qsm_bind") or ""),
            extract_bind=str(ext.get("qsm_bind") or ""),
            chain_id=int(self.config.chain_id),
            secret_key=self.system_wallet["secret_key"],
        )
        block.finalize()
        block.signature = sign_transaction(block.hash, self.system_wallet)
        block.votes = [
            {
                "address": self.system_wallet["address"],
                "public_key": self.system_wallet["public_key"],
                "signature": block.signature,
                "algorithm": str(self.system_wallet.get("algorithm") or "dilithium").strip().lower(),
            }
        ]
        if quorum_mode:
            p2p_fut = None
            loop = self.p2p_loop
            if self.p2p_node is not None and loop is not None:
                try:
                    if loop.is_running():
                        p2p_fut = asyncio.run_coroutine_threadsafe(
                            self.p2p_node.collect_proposal_votes(
                                self._build_vote_proposal(block),
                                timeout=3.0,
                            ),
                            loop,
                        )
                except Exception as exc:
                    print(f"[QCHAIN] p2p propose failed: {exc}")
            http_votes = self._collect_votes(block)
            p2p_votes: List[Dict[str, str]] = []
            if p2p_fut is not None:
                try:
                    raw = p2p_fut.result(timeout=6.0)
                    for vote in raw or []:
                        if isinstance(vote, dict) and vote.get("signature"):
                            entry = {
                                "address": str(vote.get("address", "")),
                                "public_key": str(vote.get("public_key", "")),
                                "signature": str(vote.get("signature", "")),
                            }
                            if vote.get("algorithm"):
                                entry["algorithm"] = str(vote.get("algorithm")).strip().lower()
                            p2p_votes.append(entry)
                except Exception as exc:
                    print(f"[QCHAIN] p2p votes failed: {exc}")
            print(f"[QCHAIN] vote sources http={len(http_votes)} p2p={len(p2p_votes)}")
            block.votes.extend(http_votes)
            block.votes.extend(p2p_votes)
            from quantum_blockchain.consensus import votes_meet_quorum as _check_votes

            ok_votes, vote_msg = _check_votes(block.hash, block.votes, validators)
            print(
                f"[QCHAIN] quorum height {next_height} votes={len(block.votes)} {vote_msg}"
            )
            if not ok_votes:
                print(f"[QCHAIN] skip height {next_height}: {vote_msg}")
                return

        ok, msg = self.chain.validate_block(block, latest)
        if not ok:
            print(f"[QCHAIN] skip height {next_height}: validate failed: {msg}")
            return
        self.chain.apply_block(block)

        if self._spaces is not None and block.transactions:
            try:
                self._spaces.archive_block(block.to_dict())
            except Exception:
                pass

        if self.on_block_produced is not None:
            try:
                if self.p2p_loop is not None and self.p2p_loop.is_running():
                    asyncio.run_coroutine_threadsafe(self.on_block_produced(block), self.p2p_loop)
                else:
                    asyncio.run(self.on_block_produced(block))
            except Exception:
                pass
