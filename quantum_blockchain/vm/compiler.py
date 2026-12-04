"""Simple compiler for custom VM contracts."""

from __future__ import annotations

from typing import Dict, List


def compile_contract(source: Dict[str, object]) -> List[Dict[str, object]]:
    """
    Compile a simple JSON source format to VM bytecode.

    Supported source format:
    {
        "bytecode": [{"op": "PUSH", "value": 1}, {"op": "STOP"}]
    }

    If not provided, compile to STOP-only bytecode.
    """
    if not isinstance(source, dict):
        return [{"op": "STOP"}]
    bytecode = source.get("bytecode")
    if not isinstance(bytecode, list):
        return [{"op": "STOP"}]
    compiled: List[Dict[str, object]] = []
    for item in bytecode:
        if not isinstance(item, dict):
            continue
        op = str(item.get("op", "STOP")).upper().strip()
        instr: Dict[str, object] = {"op": op}
        if "value" in item:
            instr["value"] = item.get("value")
        if "key" in item:
            instr["key"] = str(item.get("key", ""))
        if "name" in item:
            instr["name"] = str(item.get("name", ""))
        compiled.append(instr)
    if not compiled:
        compiled.append({"op": "STOP"})
    return compiled
