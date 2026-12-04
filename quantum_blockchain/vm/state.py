"""Contract state storage wrappers."""

from __future__ import annotations

from typing import Optional

from .. import db


class ContractState:
    """Simple key-value storage for contract state."""

    @staticmethod
    def get(contract_address: str, key: str) -> Optional[str]:
        return db.get_contract_state(contract_address, key)

    @staticmethod
    def set(contract_address: str, key: str, value: str) -> None:
        db.set_contract_state(contract_address, key, value)

