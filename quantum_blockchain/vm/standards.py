"""Native QWD-20 contract standard implementation."""

from __future__ import annotations

import hashlib
import json
import time
from typing import Dict

from .events import emit_event
from .state import ContractState


def _num(v: str | None) -> float:
    try:
        return round(float(v or "0"), 6)
    except Exception:
        return 0.0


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

    def transfer(
        self,
        contract_address: str,
        sender: str,
        recipient: str,
        amount: float,
        block_height: int = -1,
        tx_id: str = "",
    ) -> Dict[str, object]:
        amount = round(float(amount), 6)
        if amount <= 0:
            return {"success": False, "error": "Amount must be positive"}
        sender_bal = self.balance_of(contract_address, sender)
        if sender_bal < amount:
            return {"success": False, "error": "Insufficient token balance"}
        recipient_bal = self.balance_of(contract_address, recipient)
        ContractState.set(contract_address, f"{self.PREFIX_BAL}{sender}", str(round(sender_bal - amount, 6)))
        ContractState.set(
            contract_address,
            f"{self.PREFIX_BAL}{recipient}",
            str(round(recipient_bal + amount, 6)),
        )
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
        amount = round(float(amount), 6)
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
        amount = round(float(amount), 6)
        allow = self.allowance(contract_address, owner, spender)
        if allow < amount:
            return {"success": False, "error": "Allowance exceeded"}
        owner_bal = self.balance_of(contract_address, owner)
        if owner_bal < amount:
            return {"success": False, "error": "Owner balance too low"}
        recipient_bal = self.balance_of(contract_address, recipient)
        ContractState.set(contract_address, f"{self.PREFIX_ALLOW}{owner}:{spender}", str(round(allow - amount, 6)))
        ContractState.set(contract_address, f"{self.PREFIX_BAL}{owner}", str(round(owner_bal - amount, 6)))
        ContractState.set(
            contract_address,
            f"{self.PREFIX_BAL}{recipient}",
            str(round(recipient_bal + amount, 6)),
        )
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
        try:
            payload = json.loads(data or "{}")
        except Exception:
            return {"success": False, "error": "Invalid call payload JSON"}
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
                recipient=str(args.get("recipient", "")),
                amount=float(args.get("amount", 0)),
                block_height=block_height,
                tx_id=tx_id,
            )
        if method == "approve":
            return self.approve(
                contract_address,
                owner=caller,
                spender=str(args.get("spender", "")),
                amount=float(args.get("amount", 0)),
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
                recipient=str(args.get("recipient", "")),
                amount=float(args.get("amount", 0)),
                block_height=block_height,
                tx_id=tx_id,
            )
        if method == "metadata":
            return {"success": True, "result": self.metadata(contract_address)}
        return {"success": False, "error": "Unsupported contract method"}

