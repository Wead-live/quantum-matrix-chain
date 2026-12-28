"""Chain state manager and validation logic."""

from __future__ import annotations

import threading
import json
import hashlib
from math import isfinite
from typing import Dict, Iterable, List, Optional, Tuple

from . import db
from .config import load_chain_config
from .fees import calculate_fee
from .mempool import Mempool
from .models import Account, Block, Transaction, compute_block_hash, compute_merkle_root, compute_tx_id
from .wallet import address_from_public_key, verify_transaction_signature
from .consensus import select_validator, verify_quantum_proof, votes_meet_quorum
from .staking import UNSTAKE_COOLDOWN_BLOCKS, StakingManager
from .bridge import BridgeService
from .vm.compiler import compile_contract
from .vm.engine import QuantumVM
from .vm.events import emit_event
from .vm.state import ContractState
from .vm.standards import QWD20Standard, call_error, deploy_error


class QuantumChain:
    """State manager for blockchain operations."""

    def __init__(self, mempool: Mempool):
        self.mempool = mempool
        self._lock = threading.Lock()
        self.config = load_chain_config()
        self.staking = StakingManager()
        self.bridge = BridgeService()
        self.qwd20 = QWD20Standard()
        self.vm = QuantumVM()
        self.authorized_minters: set[str] = set()

    def set_authorized_minters(self, addresses) -> None:
        self.authorized_minters = {str(a).strip() for a in (addresses or []) if str(a).strip()}

    def get_latest_block(self) -> Optional[Block]:
        return db.get_latest_block()

    # Types that debit value + fee from the sender when applied.
    _DEBIT_VALUE_TYPES = (
        "transfer",
        "data",
        "register_validator",
        "stake",
        "bridge_lock",
    )
    # Types that debit only the fee.
    _DEBIT_FEE_TYPES = ("unstake", "deploy_contract", "call_contract", "bridge_release")
    # Types that credit tx.value to the recipient.
    _CREDIT_TYPES = ("transfer", "data", "register_validator", "bridge_release")
    # Types that change the sender's stake record. One per address and block.
    _STAKE_TYPES = ("stake", "unstake")

    def _view_account(self, state_view: Dict[str, Tuple[int, float]], address: str) -> Tuple[int, float]:
        if address in state_view:
            return state_view[address]
        acct = db.get_account(address)
        row = (int(acct.nonce), float(acct.balance)) if acct is not None else (0, 0.0)
        state_view[address] = row
        return row

    def _view_apply(self, state_view: Dict[str, Tuple[int, float]], tx: Transaction) -> None:
        """Mirror _apply_transaction on the in-memory view (nonce + balance only)."""
        if tx.tx_type == "mint":
            rn, rb = self._view_account(state_view, tx.recipient)
            state_view[tx.recipient] = (rn, round(rb + tx.value, 6))
            return
        sn, sb = self._view_account(state_view, tx.sender)
        debit = 0.0
        if tx.tx_type in self._DEBIT_VALUE_TYPES:
            debit = tx.value + tx.fee
        elif tx.tx_type in self._DEBIT_FEE_TYPES:
            debit = tx.fee
        state_view[tx.sender] = (sn + 1, round(sb - debit, 6))
        if tx.tx_type in self._CREDIT_TYPES and tx.recipient:
            rn, rb = self._view_account(state_view, tx.recipient)
            state_view[tx.recipient] = (rn, round(rb + tx.value, 6))

    def pending_state_view(self, sender: str) -> Dict[str, Tuple[int, float]]:
        """State after applying this sender's pending mempool txs in nonce order."""
        view: Dict[str, Tuple[int, float]] = {}
        pending = [t for t in self.mempool.get_all() if t.sender == sender]
        for t in sorted(pending, key=lambda t: int(t.nonce)):
            self._view_apply(view, t)
        return view

    def validate_transaction(
        self,
        tx: Transaction,
        state_view: Optional[Dict[str, Tuple[int, float]]] = None,
    ) -> Tuple[bool, str]:
        """Validate transaction structure, signature, and account state.

        When state_view is given, nonce/balance are read from (and advanced in)
        that view so several txs from one sender validate in order.
        """
        if not tx.sender or not tx.recipient:
            return False, "Sender and recipient are required"
        if not isfinite(tx.value) or not isfinite(tx.fee):
            return False, "Value and fee must be finite numbers"
        if tx.value < 0:
            return False, "Value cannot be negative"
        if tx.tx_type not in (
            "transfer",
            "data",
            "register_validator",
            "mint",
            "stake",
            "unstake",
            "deploy_contract",
            "call_contract",
            "bridge_lock",
            "bridge_release",
        ):
            return False, "Unsupported transaction type"
        if int(tx.chain_id) != int(self.config.chain_id):
            return False, "Invalid chain id"
        if tx.tx_type == "call_contract" and not tx.contract_address:
            return False, "contract_address is required for call_contract"

        expected_id = compute_tx_id(
            sender=tx.sender,
            recipient=tx.recipient,
            value=tx.value,
            data=tx.data,
            timestamp=tx.timestamp,
            nonce=tx.nonce,
            gas_limit=tx.gas_limit,
            gas_price=tx.gas_price,
            chain_id=tx.chain_id,
            tx_type=tx.tx_type,
        )
        if tx.tx_id != expected_id:
            return False, "Transaction hash mismatch"

        derived = address_from_public_key(tx.public_key)
        if tx.sender != derived:
            return False, "Sender does not match public key"

        valid_sig = verify_transaction_signature(tx.tx_id, tx.signature, tx.public_key)
        if not valid_sig:
            return False, "Invalid transaction signature"

        if tx.tx_type == "mint":
            allowed = set(self.authorized_minters or [])
            # Fail closed: no minter set means nobody may mint.
            if not allowed or tx.sender not in allowed:
                return False, "mint is restricted to the authorized minter"
            # A mint debits nobody, so a fee on it would be paid out of nothing.
            if tx.fee:
                return False, "mint cannot carry a fee"
            return True, "ok"

        if tx.tx_type == "bridge_release":
            # Release is relayer/system only. The Soneium -> QMC return path is
            # not live; a release can only refund a lock that never minted.
            allowed = set(self.authorized_minters or [])
            if not allowed or tx.sender not in allowed:
                return False, "bridge_release is restricted to the bridge relayer"

        if True:
            expected_fee = calculate_fee(tx)
            if tx.fee <= 0:
                return False, "Transaction fee required"
            if tx.fee + 0.0001 < expected_fee:
                return False, f"Insufficient witness fee: expected at least {expected_fee:.6f} QWD"
            if tx.fee - expected_fee > 0.05:
                return False, "Fee mismatch"
            if tx.gas_limit < 0 or tx.gas_price < 0:
                return False, "Invalid gas values"
            if tx.tx_type == "deploy_contract":
                error = deploy_error(tx.data)
                if error:
                    return False, error
                standard = str(json.loads(tx.data or "{}").get("standard", "qwd20")).lower()
                if standard not in ("qwd20", "custom"):
                    return False, "Unsupported contract standard"
            if tx.tx_type == "call_contract":
                # The signature covers recipient but not contract_address.
                if tx.contract_address != tx.recipient:
                    return False, "contract_address must be the same as recipient"
                standard = db.get_contract_state(tx.contract_address, "meta:standard")
                if not standard:
                    return False, "Contract not found"
                error = call_error(tx.data) if standard == "qwd20" else ""
                if error:
                    return False, error
            if tx.tx_type == "bridge_lock":
                try:
                    payload = json.loads(tx.data or "{}")
                except Exception:
                    return False, "Invalid bridge_lock payload JSON"
                evm_recipient = str(payload.get("evm_recipient", "")).strip() or str(
                    payload.get("bsc_recipient", "")
                ).strip()
                if not evm_recipient:
                    return False, "evm_recipient is required for bridge_lock"
                if not self.bridge.is_valid_evm_address(evm_recipient):
                    return False, "evm_recipient must be a valid EVM address (0x + 40 hex chars)"
                to_chain = str(payload.get("to_chain", "bnb")).strip().lower()
                if not self.bridge.is_supported_chain(to_chain):
                    return False, "Unsupported bridge target chain"
            if tx.tx_type == "bridge_release":
                try:
                    payload = json.loads(tx.data or "{}")
                except Exception:
                    return False, "Invalid bridge_release payload JSON"
                proof_ref = str(payload.get("proof_ref", "")).strip()
                if not proof_ref:
                    return False, "proof_ref is required for bridge_release"
                release_ok, release_err = self.bridge.validate_release(
                    tx.value, proof_ref, recipient=tx.recipient
                )
                if not release_ok:
                    return False, release_err

        account = db.get_account(tx.sender)
        if tx.tx_type != "mint":
            if account is None:
                return False, "Sender account not found"
            nonce, balance = int(account.nonce), float(account.balance)
            if state_view is not None:
                nonce, balance = self._view_account(state_view, tx.sender)
            if nonce != tx.nonce:
                return False, "Invalid sender nonce"
            if tx.tx_type in self._STAKE_TYPES:
                stake_err = self._stake_error(tx)
                if stake_err:
                    return False, stake_err
            if tx.tx_type in self._DEBIT_FEE_TYPES and balance < tx.fee:
                return False, "Insufficient balance for fee"
            required_balance = tx.value + tx.fee
            if tx.tx_type in (
                "transfer",
                "data",
                "register_validator",
                "stake",
                "deploy_contract",
                "call_contract",
                "bridge_lock",
            ) and balance < required_balance:
                return False, "Insufficient balance"

        if state_view is not None:
            self._view_apply(state_view, tx)
        return True, "ok"

    def _stake_error(self, tx: Transaction) -> str:
        """Why this stake or unstake cannot apply to the saved stake record, or an empty string."""
        record = db.get_stake(tx.sender)
        if tx.tx_type == "stake":
            if tx.value < self.config.min_stake:
                return f"Minimum stake is {self.config.min_stake} {self.config.native_token}"
            # The record holds one amount. A second stake would overwrite it and lose the first.
            if record and float(record["amount"]) > 0:
                return "Existing stake must be claimed first"
            return ""
        if not record or record["status"] != "active" or float(record["amount"]) <= 0:
            return "No active stake"
        return ""

    def validate_block(self, block: Block, previous_block: Optional[Block]) -> Tuple[bool, str]:
        """Validate block continuity, integrity, and contents."""
        if previous_block is None:
            if block.height != 0:
                return False, "First block must be genesis"
        else:
            if block.height != previous_block.height + 1:
                return False, "Invalid block height"
            if block.previous_hash != previous_block.hash:
                return False, "Previous hash mismatch"

        expected_merkle = compute_merkle_root([tx.tx_id for tx in block.transactions])
        if expected_merkle != block.merkle_root:
            return False, "Merkle root mismatch"

        expected_hash = compute_block_hash(
            height=block.height,
            timestamp=block.timestamp,
            previous_hash=block.previous_hash,
            merkle_root=block.merkle_root,
            quantum_seed=block.quantum_seed,
            quantum_proof=block.quantum_proof,
            validator=block.validator,
            total_fees=block.total_fees,
            gas_used=block.gas_used,
            state_root=block.state_root,
        )
        if expected_hash != block.hash:
            return False, "Block hash mismatch"

        if block.validator != address_from_public_key(block.validator_public_key):
            return False, "Validator address mismatch"

        valid_block_sig = verify_transaction_signature(
            block.hash, block.signature, block.validator_public_key
        )
        if not valid_block_sig:
            return False, "Invalid block signature"

        validator_account = db.get_account(block.validator)
        if validator_account is None or not validator_account.is_validator:
            return False, "Validator not registered"

        active_validators = self.staking.get_active_validators()
        if len(active_validators) >= 3:
            active_addrs = {item.address for item in active_validators}
            if block.validator not in active_addrs:
                return False, "Proposer is not an active staked validator"
            ok_votes, vote_msg = votes_meet_quorum(block.hash, block.votes or [], active_validators)
            if not ok_votes:
                return False, vote_msg
        elif active_validators:
            expected_validator = select_validator(block.quantum_seed, active_validators)
            if expected_validator.address != block.validator:
                return False, "Validator is not selected for this quantum seed"

        proof_valid, proof_msg = verify_quantum_proof(
            block.quantum_seed, block.quantum_proof, height=int(block.height)
        )
        if not proof_valid:
            return False, f"Quantum proof invalid: {proof_msg}"

        from qsm_header import previous_digest_from_block, verify_qsm_header_on_block
        from .consensus import seal_required

        header_vals = [item.address for item in active_validators] if active_validators else [block.validator]
        proof_dict = block.quantum_proof if isinstance(block.quantum_proof, dict) else {}
        if seal_required("qsm_header", int(block.height)) or proof_dict.get("qsm_header"):
            ok_h, msg_h = verify_qsm_header_on_block(
                block,
                public_key=block.validator_public_key,
                expected_validators=header_vals,
                chain_id=int(self.config.chain_id),
                previous_digest=previous_digest_from_block(previous_block),
            )
            if not ok_h:
                return False, msg_h

        # Validate txs in order against an in-block view so N, N+1 from one
        # sender both pass and a duplicate nonce or overspend is caught.
        state_view: Dict[str, Tuple[int, float]] = {}
        seen_nonce: set[Tuple[str, int]] = set()
        stake_changes: set[str] = set()
        for tx in block.transactions:
            key = (tx.sender, int(tx.nonce))
            if tx.tx_type != "mint" and key in seen_nonce:
                return False, f"Invalid tx {tx.tx_id}: duplicate sender nonce in block"
            seen_nonce.add(key)
            if tx.tx_type in self._STAKE_TYPES:
                if tx.sender in stake_changes:
                    return False, f"Invalid tx {tx.tx_id}: second stake change for one address in block"
                stake_changes.add(tx.sender)
            ok, msg = self.validate_transaction(tx, state_view=state_view)
            if not ok:
                return False, f"Invalid tx {tx.tx_id}: {msg}"
            # The fee is outside the signature. The proposer receives it, so it may not be above the calculated fee.
            if tx.tx_type != "mint" and tx.fee > calculate_fee(tx):
                return False, f"Invalid tx {tx.tx_id}: fee is above the calculated fee"

        # The proposer is paid total_fees, so it must be exactly what the senders pay.
        if block.total_fees != round(sum(float(tx.fee) for tx in block.transactions), 6):
            return False, "Block fees do not match its transactions"

        return True, "ok"

    def select_block_transactions(self, candidates: List[Transaction]) -> Tuple[List[Transaction], List[str]]:
        """Order per-sender by nonce, keep txs that validate in sequence.

        Returns (kept, dropped_tx_ids). Dropped txs are stale or invalid and
        should leave the mempool instead of stalling the height.
        """
        by_sender: Dict[str, List[Transaction]] = {}
        order: List[str] = []
        for tx in candidates:
            if tx.sender not in by_sender:
                order.append(tx.sender)
            by_sender.setdefault(tx.sender, []).append(tx)
        state_view: Dict[str, Tuple[int, float]] = {}
        kept: List[Transaction] = []
        dropped: List[str] = []
        stake_changes: set[str] = set()
        for sender in order:
            for tx in sorted(by_sender[sender], key=lambda t: int(t.nonce)):
                changes_stake = tx.tx_type in self._STAKE_TYPES
                if changes_stake and sender in stake_changes:
                    dropped.append(tx.tx_id)
                    continue
                ok, _msg = self.validate_transaction(tx, state_view=state_view)
                if ok:
                    kept.append(tx)
                    if changes_stake:
                        stake_changes.add(sender)
                else:
                    dropped.append(tx.tx_id)
        return kept, dropped

    def apply_block(self, block: Block) -> None:
        """Apply transactions, credit fees to validator, persist state, and clear mempool."""
        with self._lock:
            for tx in block.transactions:
                self._apply_transaction(tx, height=int(block.height))

            if block.total_fees > 0 and block.validator:
                validator_account = db.get_account(block.validator)
                if validator_account is not None:
                    validator_account.balance = round(
                        validator_account.balance + block.total_fees, 6
                    )
                    db.create_or_update_account(validator_account)

            db.insert_block(block)
            self.mempool.remove([tx.tx_id for tx in block.transactions])

    def _apply_transaction(self, tx: Transaction, height: int) -> None:
        if tx.tx_type == "mint":
            recipient = db.get_account(tx.recipient)
            if recipient is None:
                recipient = Account(
                    address=tx.recipient,
                    balance=0.0,
                    nonce=0,
                    public_key=tx.public_key,
                    is_validator=False,
                    created_at=tx.timestamp,
                )
            recipient.balance = round(recipient.balance + tx.value, 6)
            db.create_or_update_account(recipient)
            return

        sender = db.get_account(tx.sender)
        if sender is None:
            sender = Account(
                address=tx.sender,
                balance=0.0,
                nonce=0,
                public_key=tx.public_key,
                is_validator=False,
                created_at=tx.timestamp,
            )
        # One object per address. With two copies of the same account, the second write
        # would undo the debit and the nonce of the first.
        recipient = sender if tx.recipient == tx.sender else db.get_account(tx.recipient)
        if recipient is None:
            recipient = Account(
                address=tx.recipient,
                balance=0.0,
                nonce=0,
                public_key=tx.public_key,
                is_validator=False,
                created_at=tx.timestamp,
            )

        if tx.tx_type in ("transfer", "data", "register_validator"):
            sender.balance = round(sender.balance - tx.value - tx.fee, 6)
            sender.nonce += 1
            recipient.balance = round(recipient.balance + tx.value, 6)
            if tx.tx_type == "register_validator":
                sender.is_validator = True
        elif tx.tx_type == "stake":
            sender.balance = round(sender.balance - tx.value - tx.fee, 6)
            sender.nonce += 1
            sender.is_validator = True
            db.upsert_stake(sender.address, tx.value, status="active")
        elif tx.tx_type == "unstake":
            sender.balance = round(sender.balance - tx.fee, 6)
            sender.nonce += 1
            sender.is_validator = False
            existing = db.get_stake(sender.address)
            if existing:
                db.upsert_stake(
                    sender.address,
                    existing["amount"],
                    status="cooldown",
                    staked_at=existing["staked_at"],
                    unstake_available_at=height + UNSTAKE_COOLDOWN_BLOCKS,
                )
        elif tx.tx_type in ("deploy_contract", "call_contract"):
            sender.balance = round(sender.balance - tx.fee, 6)
            sender.nonce += 1
            if tx.tx_type == "deploy_contract":
                payload = json.loads(tx.data or "{}")
                standard = str(payload.get("standard", "qwd20")).lower()
                args = dict(payload.get("args", {}) or {})
                if standard == "qwd20":
                    contract_address = self.qwd20.deploy(
                        deployer=tx.sender,
                        name=str(args.get("name", "Token")),
                        symbol=str(args.get("symbol", "TKN")),
                        total_supply=float(args.get("total_supply", 0)),
                        tx_id=tx.tx_id,
                    )
                else:
                    source = dict(payload.get("source", {}) or {})
                    bytecode = compile_contract(source)
                    raw = f"{tx.sender}:{tx.timestamp}:{tx.tx_id}:custom"
                    contract_address = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:40]
                    ContractState.set(contract_address, "meta:standard", "custom")
                    ContractState.set(contract_address, "meta:name", str(source.get("name", "Custom Contract")))
                    ContractState.set(contract_address, "meta:symbol", str(source.get("symbol", "CSTM")))
                    ContractState.set(contract_address, "code:bytecode", json.dumps(bytecode, separators=(",", ":")))
                    emit_event(
                        contract_address,
                        "DeployCustom",
                        {"deployer": tx.sender, "tx_id": tx.tx_id},
                        tx_id=tx.tx_id,
                    )
                tx.contract_address = contract_address
            else:
                standard = db.get_contract_state(tx.contract_address, "meta:standard") or "qwd20"
                if standard == "qwd20":
                    payload = json.loads(tx.data or "{}")
                    args = dict(payload.get("args", {}) or {})
                    args["_tx_id"] = tx.tx_id
                    args["_block_height"] = -1
                    payload["args"] = args
                    self.qwd20.call(tx.contract_address, tx.sender, json.dumps(payload, separators=(",", ":")))
                else:
                    bytecode_raw = db.get_contract_state(tx.contract_address, "code:bytecode") or "[]"
                    try:
                        bytecode = json.loads(bytecode_raw)
                    except Exception:
                        bytecode = [{"op": "STOP"}]
                    result = self.vm.execute(
                        bytecode=bytecode,
                        gas_limit=max(1, tx.gas_limit or 50000),
                        contract_address=tx.contract_address,
                        caller=tx.sender,
                        block_context={"timestamp": tx.timestamp, "block_hash": ""},
                    )
                    if not result.success:
                        raise ValueError(result.error or "custom contract execution failed")
                    for item in result.logs:
                        emit_event(
                            tx.contract_address,
                            str(item.get("event", "Log")),
                            {"value": item.get("value"), "caller": tx.sender},
                            tx_id=tx.tx_id,
                        )
        elif tx.tx_type == "bridge_lock":
            sender.balance = round(sender.balance - tx.value - tx.fee, 6)
            sender.nonce += 1
            payload = json.loads(tx.data or "{}")
            evm_recipient = str(payload.get("evm_recipient", "")).strip() or str(
                payload.get("bsc_recipient", "")
            ).strip()
            self.bridge.record_lock(
                sender=tx.sender,
                amount=tx.value,
                evm_recipient=evm_recipient,
                source_tx_id=tx.tx_id,
                to_chain=str(payload.get("to_chain", "bnb")),
            )
        elif tx.tx_type == "bridge_release":
            sender.balance = round(sender.balance - tx.fee, 6)
            sender.nonce += 1
            recipient.balance = round(recipient.balance + tx.value, 6)
            payload = json.loads(tx.data or "{}")
            self.bridge.record_release(
                recipient=tx.recipient,
                amount=tx.value,
                proof_ref=str(payload.get("proof_ref", "")),
                release_tx_id=tx.tx_id,
            )

        db.create_or_update_account(sender)
        db.create_or_update_account(recipient)

    def get_chain_info(self) -> Dict[str, object]:
        stats = db.get_chain_stats()
        latest = db.get_latest_block()
        return {
            "height": stats["height"],
            "total_transactions": stats["total_transactions"],
            "total_accounts": stats["total_accounts"],
            "total_validators": stats["total_validators"],
            "latest_block_hash": latest.hash if latest else "",
            "latest_block_time": latest.timestamp if latest else None,
        }

    def _queue_conflict(self, tx: Transaction, waiting: Iterable[Transaction]) -> str:
        """Why tx cannot wait beside these pending transactions, or an empty string."""
        if tx.tx_type == "mint":
            return ""
        for pending in waiting:
            if pending.sender != tx.sender:
                continue
            if tx.tx_type in self._STAKE_TYPES and pending.tx_type in self._STAKE_TYPES:
                return "Stake change already pending"
            if int(pending.nonce) == int(tx.nonce):
                return "A transaction with this sender nonce is already pending"
        return ""

    def _refuse_at_queue(self, tx: Transaction, waiting: Iterable[Transaction]) -> str:
        """Last look, under the mempool lock: a rival may have arrived or been mined during validation."""
        conflict = self._queue_conflict(tx, waiting)
        if conflict or tx.tx_type == "mint":
            return conflict
        account = db.get_account(tx.sender)
        if account is not None and int(account.nonce) > int(tx.nonce):
            return "Invalid sender nonce"
        return ""

    def submit_transaction(self, tx: Transaction) -> Tuple[bool, str]:
        conflict = self._queue_conflict(tx, self.mempool.get_all())
        if conflict:
            return False, conflict
        ok, msg = self.validate_transaction(tx, state_view=self.pending_state_view(tx.sender))
        if not ok:
            return False, msg
        if tx.tx_type != "mint":
            # The fee is outside the signature, so nobody is charged more than the calculated fee.
            tx.fee = min(tx.fee, calculate_fee(tx))
        return self.mempool.add(tx, lambda waiting: self._refuse_at_queue(tx, waiting))
