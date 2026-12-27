"""Native QWD-20 contract standard implementation."""

from __future__ import annotations

import hashlib
import json
import math
import time
from typing import Dict

from .events import emit_event
from .state import ContractState


def _num(v: str | None) -> float:
    """A stored amount. Anything that is not a finite number counts as zero."""
    try:
        value = round(float(v or "0"), 6)
    except Exception:
        return 0.0
    return value if math.isfinite(value) else 0.0


def _amount(v: object) -> float | None:
    """A token amount from untrusted input, or None when it is not a finite number."""
    try:
        value = round(float(v), 6)
    except (TypeError, ValueError, OverflowError):
        return None
    return value if math.isfinite(value) else None


def _json_object(data: str) -> Dict[str, object] | None:
    try:
        payload = json.loads(data or "{}")
    except (ValueError, RecursionError):
        return None
    return payload if isinstance(payload, dict) else None


def _recipient(args: Dict[str, object]) -> str:
    # The public docs call this field "to".
    return str(args.get("recipient") or args.get("to") or "").strip()


READ_METHODS = frozenset(("balance_of", "allowance", "metadata"))
WRITE_METHODS = frozenset(("transfer", "approve", "transfer_from"))


def deploy_error(data: str) -> str:
    """Why a deploy_contract payload cannot run, or an empty string."""
    payload = _json_object(data)
    if payload is None:
        return "Invalid deploy payload JSON"
    if str(payload.get("standard", "qwd20")).lower() == "custom":
        if not isinstance(payload.get("source") or {}, dict):
            return "source must be an object"
        return ""
    args = payload.get("args") or {}
    if not isinstance(args, dict):
        return "args must be an object"
    supply = _amount(args.get("total_supply", 0))
    if supply is None or supply < 0:
        return "total_supply must be a number of zero or more"
    return ""


def call_error(data: str) -> str:
    """Why a QWD-20 call_contract payload cannot run, or an empty string."""
    payload = _json_object(data)
    if payload is None:
        return "Invalid call payload JSON"
    args = payload.get("args") or {}
    if not isinstance(args, dict):
        return "args must be an object"
    method = str(payload.get("method", "")).strip().lower()
    if method not in READ_METHODS | WRITE_METHODS:
        return "Unsupported contract method"
    if method in WRITE_METHODS:
        amount = _amount(args.get("amount", 0))
        if amount is None or amount < 0 or (amount == 0 and method != "approve"):
            return "Amount must be positive"
        if method == "approve" and not str(args.get("spender", "")).strip():
            return "spender is required"
        if method != "approve" and not _recipient(args):
            return "recipient is required"
        if method == "transfer_from" and not str(args.get("owner", "")).strip():
            return "owner is required"
    return ""


class QWD20Standard:
    """Native token standard backed by contract_state entries."""

    PREFIX_META = "meta:"
    PREFIX_BAL = "bal:"
    PREFIX_ALLOW = "allow:"

    def deploy(
        self,
        deployer: str,
        name: str,
        symbol: str,
        total_supply: float,
        block_height: int = -1,
        tx_id: str = "",
    ) -> str:
        raw = f"{deployer}:{name}:{symbol}:{total_supply}:{time.time()}"
        contract_address = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:40]
        ContractState.set(contract_address, f"{self.PREFIX_META}name", name)
        ContractState.set(contract_address, f"{self.PREFIX_META}symbol", symbol)
        ContractState.set(contract_address, f"{self.PREFIX_META}supply", str(round(total_supply, 6)))
        ContractState.set(contract_address, f"{self.PREFIX_META}standard", "qwd20")
        ContractState.set(contract_address, f"{self.PREFIX_BAL}{deployer}", str(round(total_supply, 6)))
        emit_event(
            contract_address,
            "Deploy",
            {"deployer": deployer, "name": name, "symbol": symbol, "total_supply": round(total_supply, 6)},
            block_height=block_height,
            tx_id=tx_id,
        )
        return contract_address

    def balance_of(self, contract_address: str, address: str) -> float:
        return _num(ContractState.get(contract_address, f"{self.PREFIX_BAL}{address}"))

    def _move(self, contract_address: str, source: str, target: str, amount: float) -> None:
        # Read the target after the debit, so moving tokens to yourself changes nothing.
        debited = round(self.balance_of(contract_address, source) - amount, 6)
        ContractState.set(contract_address, f"{self.PREFIX_BAL}{source}", str(debited))
        credited = round(self.balance_of(contract_address, target) + amount, 6)
        ContractState.set(contract_address, f"{self.PREFIX_BAL}{target}", str(credited))

    def transfer(
        self,
        contract_address: str,
        sender: str,
        recipient: str,
        amount: float,
        block_height: int = -1,
        tx_id: str = "",
    ) -> Dict[str, object]:
        amount = _amount(amount)
        if amount is None or amount <= 0:
            return {"success": False, "error": "Amount must be positive"}
        sender_bal = self.balance_of(contract_address, sender)
        if sender_bal < amount:
            return {"success": False, "error": "Insufficient token balance"}
        self._move(contract_address, sender, recipient, amount)
        emit_event(
            contract_address,
            "Transfer",
            {"from": sender, "to": recipient, "amount": round(amount, 6)},
            block_height=block_height,
            tx_id=tx_id,
        )
        return {"success": True}

    def approve(
        self,
        contract_address: str,
        owner: str,
        spender: str,
        amount: float,
        block_height: int = -1,
        tx_id: str = "",
    ) -> Dict[str, object]:
        amount = _amount(amount)
        if amount is None:
            return {"success": False, "error": "Amount must be a number"}
        ContractState.set(
            contract_address,
            f"{self.PREFIX_ALLOW}{owner}:{spender}",
            str(max(0.0, amount)),
        )
        emit_event(
            contract_address,
            "Approval",
            {"owner": owner, "spender": spender, "amount": round(max(0.0, amount), 6)},
            block_height=block_height,
            tx_id=tx_id,
        )
        return {"success": True}

    def allowance(self, contract_address: str, owner: str, spender: str) -> float:
        return _num(ContractState.get(contract_address, f"{self.PREFIX_ALLOW}{owner}:{spender}"))

    def transfer_from(
        self,
        contract_address: str,
        spender: str,
        owner: str,
        recipient: str,
        amount: float,
        block_height: int = -1,
        tx_id: str = "",
    ) -> Dict[str, object]:
        amount = _amount(amount)
        if amount is None or amount <= 0:
            return {"success": False, "error": "Amount must be positive"}
        allow = self.allowance(contract_address, owner, spender)
        if allow < amount:
            return {"success": False, "error": "Allowance exceeded"}
        owner_bal = self.balance_of(contract_address, owner)
        if owner_bal < amount:
            return {"success": False, "error": "Owner balance too low"}
        ContractState.set(contract_address, f"{self.PREFIX_ALLOW}{owner}:{spender}", str(round(allow - amount, 6)))
        self._move(contract_address, owner, recipient, amount)
        emit_event(
            contract_address,
            "Transfer",
            {"from": owner, "to": recipient, "amount": round(amount, 6), "spender": spender},
            block_height=block_height,
            tx_id=tx_id,
        )
        return {"success": True}

    def metadata(self, contract_address: str) -> Dict[str, object]:
        return {
            "name": ContractState.get(contract_address, f"{self.PREFIX_META}name") or "",
            "symbol": ContractState.get(contract_address, f"{self.PREFIX_META}symbol") or "",
            "total_supply": _num(ContractState.get(contract_address, f"{self.PREFIX_META}supply")),
        }

    def call(self, contract_address: str, caller: str, data: str) -> Dict[str, object]:
        error = call_error(data)
        if error:
            return {"success": False, "error": error}
        payload = _json_object(data) or {}
        method = str(payload.get("method", "")).strip().lower()
        args = dict(payload.get("args", {}) or {})
        block_height = int(args.get("_block_height", -1))
        tx_id = str(args.get("_tx_id", ""))
        if method == "balance_of":
            address = str(args.get("address", caller))
            return {"success": True, "result": self.balance_of(contract_address, address)}
        if method == "transfer":
            return self.transfer(
                contract_address,
                sender=caller,
                recipient=_recipient(args),
                amount=args.get("amount", 0),
                block_height=block_height,
                tx_id=tx_id,
            )
        if method == "approve":
            return self.approve(
                contract_address,
                owner=caller,
                spender=str(args.get("spender", "")),
                amount=args.get("amount", 0),
                block_height=block_height,
                tx_id=tx_id,
            )
        if method == "allowance":
            return {
                "success": True,
                "result": self.allowance(
                    contract_address,
                    owner=str(args.get("owner", caller)),
                    spender=str(args.get("spender", "")),
                ),
            }
        if method == "transfer_from":
            return self.transfer_from(
                contract_address,
                spender=caller,
                owner=str(args.get("owner", "")),
                recipient=_recipient(args),
                amount=args.get("amount", 0),
                block_height=block_height,
                tx_id=tx_id,
            )
        if method == "metadata":
            return {"success": True, "result": self.metadata(contract_address)}
        return {"success": False, "error": "Unsupported contract method"}

