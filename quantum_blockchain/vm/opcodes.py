"""Opcode constants and gas costs."""

from __future__ import annotations

GAS_COSTS = {
    "PUSH": 2,
    "POP": 2,
    "DUP": 2,
    "SWAP": 2,
    "ADD": 3,
    "SUB": 3,
    "MUL": 5,
    "DIV": 5,
    "MOD": 5,
    "EQ": 3,
    "LT": 3,
    "GT": 3,
    "AND": 3,
    "OR": 3,
    "NOT": 3,
    "JUMP": 8,
    "JUMPI": 10,
    "SLOAD": 30,
    "SSTORE": 80,
    "CALLER": 2,
    "BALANCE": 20,
    "TIMESTAMP": 2,
    "BLOCKHASH": 20,
    "LOG": 25,
    "CALL": 40,
    "RETURN": 0,
    "IF": 2,
    "ELSE": 1,
    "ENDIF": 1,
    "STOP": 0,
    "REVERT": 0,
}

