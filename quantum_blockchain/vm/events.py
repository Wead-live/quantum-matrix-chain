"""Contract event helpers."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List

from .. import db


@dataclass
class ContractEvent:
    contract_address: str
    event_name: str
    event_data: Dict[str, object]
    block_height: int = -1
    tx_id: str = ""


def emit_event(
    contract_address: str,
    event_name: str,
    event_data: Dict[str, object],
    block_height: int = -1,
    tx_id: str = "",
) -> None:
    db.insert_contract_event(
        contract_address=contract_address,
        event_name=event_name,
        event_data=event_data,
        block_height=block_height,
        tx_id=tx_id,
    )


def get_events(
    contract_address: str = "",
    from_block: int = 0,
    to_block: int = 2**31 - 1,
    event_name: str = "",
    limit: int = 200,
) -> List[Dict[str, object]]:
    return db.get_contract_events(
        contract_address=contract_address,
        from_block=from_block,
        to_block=to_block,
        event_name=event_name,
        limit=limit,
    )
