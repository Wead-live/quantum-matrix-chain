"""Chain synchronization helper."""

from __future__ import annotations

from typing import List

from ..chain import QuantumChain
from ..models import Block


class ChainSync:
    """Applies remote block batches safely."""

    def __init__(self, chain: QuantumChain) -> None:
        self.chain = chain

    def apply_blocks(self, blocks: List[Block]) -> int:
        applied = 0
        for block in sorted(blocks, key=lambda item: item.height):
            latest = self.chain.get_latest_block()
            ok, _ = self.chain.validate_block(block, latest)
            if not ok:
                continue
            self.chain.apply_block(block)
            applied += 1
        return applied

