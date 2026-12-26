"""Validator staking management."""

from __future__ import annotations

import time
from typing import List, Optional, Tuple

from . import db
from .config import load_chain_config
from .models import Account

# Blocks between an unstake and the moment the principal can be claimed.
UNSTAKE_COOLDOWN_BLOCKS = 100


class StakingManager:
    """Manage validator staking state and account flags."""

    def __init__(self) -> None:
        self.config = load_chain_config()

    def stake(self, address: str, amount: float, public_key: str = "") -> Tuple[bool, str]:
        amount = round(float(amount), 6)
        if amount < self.config.min_stake:
            return False, f"Minimum stake is {self.config.min_stake} {self.config.native_token}"

        account = db.get_account(address)
        if account is None:
            return False, "Account not found"
        if account.balance < amount:
            return False, "Insufficient balance"

        account.balance = round(account.balance - amount, 6)
        account.is_validator = True
        if public_key and not account.public_key:
            account.public_key = public_key
        db.create_or_update_account(account)
        db.upsert_stake(address, amount, status="active", staked_at=time.time())
        return True, "Stake activated"

    def unstake(self, address: str, cooldown_blocks: int = UNSTAKE_COOLDOWN_BLOCKS) -> Tuple[bool, str]:
        record = db.get_stake(address)
        if not record:
            return False, "No active stake"
        if record["status"] != "active":
            return False, "Stake already inactive"

        account = db.get_account(address)
        if account is None:
            return False, "Account not found"

        latest = db.get_latest_block()
        current_height = latest.height if latest else 0
        release_height = current_height + max(1, int(cooldown_blocks))
        db.upsert_stake(
            address=address,
            amount=float(record["amount"]),
            status="cooldown",
            staked_at=float(record["staked_at"]),
            unstake_available_at=float(release_height),
        )
        account.is_validator = False
        db.create_or_update_account(account)
        return True, f"Unstake requested. Funds release at block {release_height}"

    def claim_unstaked(self, address: str) -> Tuple[bool, str]:
        record = db.get_stake(address)
        if not record:
            return False, "No stake record found"
        if record["status"] != "cooldown":
            return False, "Stake is not in cooldown"

        latest = db.get_latest_block()
        current_height = latest.height if latest else 0
        if current_height < int(record["unstake_available_at"]):
            return False, "Cooldown not finished"

        account = db.get_account(address)
        if account is None:
            return False, "Account not found"
        account.balance = round(account.balance + float(record["amount"]), 6)
        db.create_or_update_account(account)
        db.upsert_stake(
            address=address,
            amount=0.0,
            status="inactive",
            staked_at=float(record["staked_at"]),
            unstake_available_at=float(record["unstake_available_at"]),
        )
        return True, "Unstaked balance claimed"

    def get_active_validators(self) -> List[Account]:
        stakes = db.get_all_stakes(active_only=True)
        validators: List[Account] = []
        for stake in stakes:
            if float(stake["amount"]) < self.config.min_stake:
                continue
            account = db.get_account(str(stake["address"]))
            if account and account.is_validator:
                validators.append(account)
        return validators

    def get_stake(self, address: str) -> Optional[dict]:
        return db.get_stake(address)

