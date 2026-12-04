"""Minimal stack VM facade for contract execution."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional

from .opcodes import GAS_COSTS
from .state import ContractState


@dataclass
class ExecutionResult:
    success: bool
    gas_used: int
    stack: List[object] = field(default_factory=list)
    error: str = ""
    return_data: object = None
    logs: List[Dict[str, object]] = field(default_factory=list)


class QuantumVM:
    """Very small interpreter for simple stack bytecode operations."""

    def execute(
        self,
        bytecode: List[Dict[str, object]],
        gas_limit: int,
        contract_address: str = "",
        caller: str = "",
        block_context: Optional[Dict[str, object]] = None,
    ) -> ExecutionResult:
        stack: List[object] = []
        logs: List[Dict[str, object]] = []
        gas_used = 0
        pc = 0
        return_data = None
        context = dict(block_context or {})
        try:
            while pc < len(bytecode):
                instr = dict(bytecode[pc] or {})
                op = str(instr.get("op", "STOP")).upper()
                gas_used += int(GAS_COSTS.get(op, 1))
                if gas_used > int(gas_limit):
                    return ExecutionResult(success=False, gas_used=gas_used, stack=stack, error="out of gas")

                if op == "STOP":
                    break
                if op == "PUSH":
                    stack.append(instr.get("value"))
                elif op == "POP":
                    if not stack:
                        return ExecutionResult(False, gas_used, stack, "stack underflow")
                    stack.pop()
                elif op == "ADD":
                    b = float(stack.pop())
                    a = float(stack.pop())
                    stack.append(a + b)
                elif op == "SUB":
                    b = float(stack.pop())
                    a = float(stack.pop())
                    stack.append(a - b)
                elif op == "MUL":
                    b = float(stack.pop())
                    a = float(stack.pop())
                    stack.append(a * b)
                elif op == "DIV":
                    b = float(stack.pop())
                    a = float(stack.pop())
                    stack.append(0 if b == 0 else a / b)
                elif op == "MOD":
                    b = int(stack.pop())
                    a = int(stack.pop())
                    stack.append(0 if b == 0 else a % b)
                elif op == "EQ":
                    b = stack.pop()
                    a = stack.pop()
                    stack.append(1 if a == b else 0)
                elif op == "LT":
                    b = float(stack.pop())
                    a = float(stack.pop())
                    stack.append(1 if a < b else 0)
                elif op == "GT":
                    b = float(stack.pop())
                    a = float(stack.pop())
                    stack.append(1 if a > b else 0)
                elif op == "AND":
                    b = int(stack.pop())
                    a = int(stack.pop())
                    stack.append(a & b)
                elif op == "OR":
                    b = int(stack.pop())
                    a = int(stack.pop())
                    stack.append(a | b)
                elif op == "NOT":
                    a = int(stack.pop())
                    stack.append(~a)
                elif op == "DUP":
                    if not stack:
                        return ExecutionResult(False, gas_used, stack, "stack underflow")
                    stack.append(stack[-1])
                elif op == "SWAP":
                    if len(stack) < 2:
                        return ExecutionResult(False, gas_used, stack, "stack underflow")
                    stack[-1], stack[-2] = stack[-2], stack[-1]
                elif op == "SLOAD":
                    key = str(instr.get("key", stack.pop() if stack else ""))
                    value = ContractState.get(contract_address, key)
                    stack.append(value if value is not None else "")
                elif op == "SSTORE":
                    key = str(instr.get("key", stack.pop() if stack else ""))
                    value = str(instr.get("value", stack.pop() if stack else ""))
                    ContractState.set(contract_address, key, value)
                elif op == "CALLER":
                    stack.append(caller)
                elif op == "BALANCE":
                    # Placeholder opcode for future account balance integration.
                    stack.append(0)
                elif op == "TIMESTAMP":
                    stack.append(context.get("timestamp", 0))
                elif op == "BLOCKHASH":
                    stack.append(context.get("block_hash", ""))
                elif op == "LOG":
                    event_name = str(instr.get("name", "Log"))
                    value = instr.get("value", stack[-1] if stack else None)
                    logs.append({"event": event_name, "value": value})
                elif op == "CALL":
                    # Cross-contract call placeholder for future expansion.
                    stack.append(1)
                elif op == "RETURN":
                    return_data = instr.get("value", stack[-1] if stack else None)
                    break
                elif op == "IF":
                    cond = int(stack.pop() if stack else 0)
                    if cond == 0:
                        depth = 1
                        while pc + 1 < len(bytecode) and depth > 0:
                            pc += 1
                            next_op = str(dict(bytecode[pc] or {}).get("op", "")).upper()
                            if next_op == "IF":
                                depth += 1
                            elif next_op in ("ENDIF", "ELSE"):
                                depth -= 1
                elif op == "ELSE":
                    depth = 1
                    while pc + 1 < len(bytecode) and depth > 0:
                        pc += 1
                        next_op = str(dict(bytecode[pc] or {}).get("op", "")).upper()
                        if next_op == "IF":
                            depth += 1
                        elif next_op == "ENDIF":
                            depth -= 1
                elif op == "ENDIF":
                    pass
                elif op == "REVERT":
                    return ExecutionResult(False, gas_used, stack, "execution reverted", return_data, logs)
                else:
                    return ExecutionResult(
                        False, gas_used, stack, f"unsupported opcode {op}", return_data, logs
                    )
                pc += 1
            return ExecutionResult(True, gas_used, stack, "", return_data, logs)
        except Exception as exc:
            return ExecutionResult(False, gas_used, stack, str(exc), return_data, logs)

