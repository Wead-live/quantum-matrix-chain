"""Bridge state management for QMC multi-chain flows."""

from __future__ import annotations

import hashlib
import json
import re
import time
from types import MappingProxyType
from typing import Dict, List

from .vm.state import ContractState

_EVM_ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")


class BridgeService:
    PREFIX_LOCK = "bridge:lock:"
    PREFIX_RELEASE = "bridge:release:"
    PREFIX_USED_PROOF = "bridge:used_proof:"
    INDEX_LOCKS = "bridge:index:locks"
    INDEX_RELEASES = "bridge:index:releases"
    SUPPORTED_CHAINS: MappingProxyType = MappingProxyType({
        # WEAD_QMC_PHASE_A_CHAINS_V1 — Soneium is the only live mint.
        # Base + BNB stay in the table, status=off, until those teams
        # collaborate. Do not mint onto an off chain.
        "soneium": {
            "key": "soneium",
            "name": "Soneium",
            "symbol": "ETH",
            "chain_id": 1868,
            "status": "active",
            "rpc_url": "https://rpc.soneium.org/",
            "bridge_contract": "0xeE6dF64BBa8DCC6E5B5b526832C133C3f0F14306",
            "token_contract": "0x017E69300B0Bc1eaba5eec346798E05b168DCD58",
            "explorer": "https://soneium.blockscout.com",
        },
        "base": {
            "key": "base",
            "name": "Base",
            "symbol": "ETH",
            "chain_id": 8453,
            "status": "off",
            "rpc_url": "",
            "bridge_contract": "",
            "token_contract": "",
            "explorer": "",
            "note": "Kept for a later collaboration. Not a live mint.",
        },
        "bnb": {
            "key": "bnb",
            "name": "BNB Chain",
            "symbol": "BNB",
            "chain_id": 56,
            "status": "off",
            "rpc_url": "",
            "bridge_contract": "",
            "token_contract": "",
            "explorer": "",
            "note": "Kept for a later collaboration. Not a live mint.",
        },
    })

    def get_supported_chains(self) -> List[Dict[str, object]]:
        """Public list: active mint targets only (Soneium now)."""
        return [
            dict(v)
            for v in self.SUPPORTED_CHAINS.values()
            if str(v.get("status") or "") == "active"
        ]

    def is_supported_chain(self, chain: str) -> bool:
        row = self.SUPPORTED_CHAINS.get((chain or "").lower())
        return bool(row) and str(row.get("status") or "") == "active"

    @staticmethod
    def is_valid_evm_address(addr: str) -> bool:
        return bool(_EVM_ADDRESS_RE.match(addr))

    # ------------------------------------------------------------------
    # Proof-ref replay protection
    # ------------------------------------------------------------------

    def is_proof_used(self, proof_ref: str) -> bool:
        """Return True if this proof_ref has already been consumed."""
        return ContractState.get("bridge", f"{self.PREFIX_USED_PROOF}{proof_ref}") is not None

    def _mark_proof_used(self, proof_ref: str) -> None:
        ContractState.set(
            "bridge",
            f"{self.PREFIX_USED_PROOF}{proof_ref}",
            json.dumps({"used_at": time.time()}, separators=(",", ":")),
        )

    def get_lock_by_id(self, bridge_id: str) -> Dict[str, object] | None:
        raw = ContractState.get("bridge", f"{self.PREFIX_LOCK}{bridge_id}")
        if raw is None:
            return None
        try:
            return json.loads(raw)
        except Exception:
            return None

    def _append_index(self, key: str, item_id: str) -> None:
        raw = ContractState.get("bridge", key) or "[]"
        try:
            items = json.loads(raw)
        except Exception:
            items = []
        if item_id not in items:
            items.append(item_id)
        ContractState.set("bridge", key, json.dumps(items[-500:], separators=(",", ":")))

    def _read_index(self, key: str) -> List[str]:
        raw = ContractState.get("bridge", key) or "[]"
        try:
            return [str(item) for item in json.loads(raw)]
        except Exception:
            return []

    def record_lock(
        self,
        sender: str,
        amount: float,
        evm_recipient: str,
        source_tx_id: str,
        to_chain: str = "soneium",
    ) -> Dict[str, object]:
        to_chain = (to_chain or "soneium").lower()
        if to_chain in ("soneum", "sony"):
            to_chain = "soneium"
        # Off / stale names (base, bnb, bsc) are not live. Lock on Soneium.
        if not self.is_supported_chain(to_chain):
            to_chain = "soneium"
        bridge_id = hashlib.sha256(
            f"lock:{sender}:{amount}:{evm_recipient}:{source_tx_id}:{to_chain}".encode("utf-8")
        ).hexdigest()[:40]
        payload = {
            "bridge_id": bridge_id,
            "type": "lock",
            "sender": sender,
            "amount": round(float(amount), 6),
            "evm_recipient": evm_recipient,
            "bsc_recipient": evm_recipient if to_chain == "bnb" else "",
            "to_chain": to_chain,
            "source_tx_id": source_tx_id,
            "status": "pending_relayer",
            "created_at": time.time(),
        }
        ContractState.set("bridge", f"{self.PREFIX_LOCK}{bridge_id}", json.dumps(payload, separators=(",", ":")))
        self._append_index(self.INDEX_LOCKS, bridge_id)
        return payload

    def validate_release(
        self,
        amount: float,
        proof_ref: str,
        recipient: str | None = None,
    ) -> tuple[bool, str]:
        """Pre-flight check for bridge_release. Returns (ok, error_msg).

        A release today is a refund of a QMC lock that never minted on
        Soneium. A lock that already minted is consumed: the wrapped QWD
        exists, so native QWD must not be handed back. The Soneium -> QMC
        burn path is not live.
        """
        if not proof_ref:
            return False, "proof_ref is required for bridge_release"
        if self.is_proof_used(proof_ref):
            return False, "proof_ref has already been consumed (replay rejected)"
        lock = self.get_lock_by_id(proof_ref)
        if lock is None:
            return False, "proof_ref does not reference a known bridge lock"
        status = str(lock.get("status") or "")
        if status == "completed" or lock.get("soneium_tx"):
            return False, "lock already minted on Soneium; release refused (return path not live)"
        if recipient is not None and str(recipient) != str(lock.get("sender") or ""):
            return False, "release recipient must be the original locker"
        lock_amount = round(float(lock.get("amount", 0)), 6)
        if round(float(amount), 6) != lock_amount:
            return False, f"Release amount {amount} does not match lock amount {lock_amount}"
        return True, ""

    def mark_lock_minted(self, bridge_id: str, soneium_tx: str) -> None:
        """Called by the relayer after a Soneium mint; consumes the proof."""
        raw = ContractState.get("bridge", f"{self.PREFIX_LOCK}{bridge_id}")
        if raw:
            try:
                data = json.loads(raw)
            except Exception:
                data = {"bridge_id": bridge_id}
            data["status"] = "completed"
            data["soneium_tx"] = soneium_tx
            data["completed_at"] = time.time()
            ContractState.set("bridge", f"{self.PREFIX_LOCK}{bridge_id}", json.dumps(data, separators=(",", ":")))
        self._mark_proof_used(bridge_id)

    PREFIX_RETURN = "bridge:return:"
    INDEX_RETURNS = "bridge:index:returns"

    def record_return_request(
        self,
        lock_id: str,
        evm_user: str,
        amount: float,
        qmc_recipient: str,
        soneium_tx: str,
    ) -> Dict[str, object]:
        """Book a Soneium Locked event without crediting QWD (return path not live)."""
        key = f"{self.PREFIX_RETURN}{lock_id}"
        existing = ContractState.get("bridge", key)
        if existing:
            try:
                return json.loads(existing)
            except Exception:
                pass
        payload = {
            "lock_id": lock_id,
            "type": "return_request",
            "evm_user": evm_user,
            "amount": round(float(amount), 6),
            "qmc_recipient": qmc_recipient,
            "soneium_tx": soneium_tx,
            "status": "pending_manual",
            "note": "Soneium -> QMC return path is not live. No QWD credited.",
            "created_at": time.time(),
        }
        ContractState.set("bridge", key, json.dumps(payload, separators=(",", ":")))
        self._append_index(self.INDEX_RETURNS, lock_id)
        return payload

    def get_return_requests(self, limit: int = 50) -> List[Dict[str, object]]:
        ids = self._read_index(self.INDEX_RETURNS)[-max(1, min(limit, 500)) :]
        result: List[Dict[str, object]] = []
        for item_id in reversed(ids):
            raw = ContractState.get("bridge", f"{self.PREFIX_RETURN}{item_id}") or "{}"
            try:
                result.append(json.loads(raw))
            except Exception:
                continue
        return result

    def record_release(
        self,
        recipient: str,
        amount: float,
        proof_ref: str,
        release_tx_id: str,
    ) -> Dict[str, object]:
        ok, err = self.validate_release(amount, proof_ref, recipient=recipient)
        if not ok:
            raise ValueError(err)

        self._mark_proof_used(proof_ref)

        release_id = hashlib.sha256(f"release:{recipient}:{amount}:{proof_ref}:{release_tx_id}".encode("utf-8")).hexdigest()[:40]
        payload = {
            "release_id": release_id,
            "type": "release",
            "recipient": recipient,
            "amount": round(float(amount), 6),
            "proof_ref": proof_ref,
            "release_tx_id": release_tx_id,
            "status": "released",
            "created_at": time.time(),
        }
        ContractState.set("bridge", f"{self.PREFIX_RELEASE}{release_id}", json.dumps(payload, separators=(",", ":")))
        self._append_index(self.INDEX_RELEASES, release_id)
        return payload

    def get_locks(self, limit: int = 50, to_chain: str | None = None) -> List[Dict[str, object]]:
        ids = self._read_index(self.INDEX_LOCKS)[-max(1, min(limit, 500)) :]
        result: List[Dict[str, object]] = []
        chain_filter = (to_chain or "").strip().lower()
        for item_id in reversed(ids):
            raw = ContractState.get("bridge", f"{self.PREFIX_LOCK}{item_id}") or "{}"
            try:
                item = json.loads(raw)
                if chain_filter and str(item.get("to_chain", "")).lower() != chain_filter:
                    continue
                result.append(item)
            except Exception:
                continue
        return result

    def get_releases(self, limit: int = 50) -> List[Dict[str, object]]:
        ids = self._read_index(self.INDEX_RELEASES)[-max(1, min(limit, 500)) :]
        result: List[Dict[str, object]] = []
        for item_id in reversed(ids):
            raw = ContractState.get("bridge", f"{self.PREFIX_RELEASE}{item_id}") or "{}"
            try:
                result.append(json.loads(raw))
            except Exception:
                continue
        return result
