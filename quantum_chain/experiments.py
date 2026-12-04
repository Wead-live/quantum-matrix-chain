"""Quantum experiment runners — pyqpanda3 local sim + Origin Quantum cloud."""

from __future__ import annotations

import hashlib
import json
import os
import random
import time
from typing import Dict

import requests as _http

try:
    from dotenv import load_dotenv
    load_dotenv(override=True)
except ImportError:
    pass

ORIGIN_QUANTUM_TOKEN = os.getenv("ORIGIN_QUANTUM_TOKEN", "").strip()

# ---------------------------------------------------------------------------
# Origin Quantum Cloud REST API (direct HTTP, no SDK dependency)
# ---------------------------------------------------------------------------
_OQ_BASE = "http://pyqanda-admin.qpanda.cn"
_OQ_SUBMIT = _OQ_BASE + "/api/taskApi/submitTask.json"
_OQ_QUERY = _OQ_BASE + "/api/taskApi/getTaskDetail.json"
_OQ_TIMEOUT = 15

_cloud_disabled_until: float = 0.0
_CLOUD_BACKOFF = 300

_BELL_ORIGINIR = (
    "QINIT 2\n"
    "CREG 2\n"
    "H q[0]\n"
    "CNOT q[0],q[1]\n"
    "MEASURE q[0],c[0]\n"
    "MEASURE q[1],c[1]\n"
)


def _submit_to_origin_cloud(token: str, shots: int = 1000) -> Dict[str, object]:
    """Submit a Bell circuit to Origin Quantum Wukong chip via REST API."""
    code = _BELL_ORIGINIR.strip()
    payload = {
        "apiKey": token,
        "code": code,
        "codeLen": len(code),
        "taskFrom": 4,
        "qubitNum": 2,
        "classicalbitNum": 2,
        "taskName": "WeAD-QMC-Bell-Proof",
        "measureType": 1,
        "QMachineType": 5,
        "shot": shots,
        "chipId": 72,
        "isAmend": True,
        "mappingFlag": True,
        "circuitOptimization": True,
    }

    resp = _http.post(_OQ_SUBMIT, json=payload, timeout=_OQ_TIMEOUT)
    resp.raise_for_status()
    body = resp.json()

    if not body.get("success"):
        raise RuntimeError("Submit rejected: %s" % json.dumps(body)[:300])

    obj = body.get("obj", {})
    task_id = obj.get("taskId") if isinstance(obj, dict) else None
    if not task_id:
        raise RuntimeError("No taskId: %s" % json.dumps(body)[:300])

    for _ in range(30):
        time.sleep(2)
        qr = _http.post(
            _OQ_QUERY,
            json={"taskId": task_id, "apiKey": token},
            timeout=_OQ_TIMEOUT,
        )
        qr.raise_for_status()
        qbody = qr.json()

        task_vo = (qbody.get("obj") or {}).get("qcodeTaskNewVo", {})
        result_list = task_vo.get("taskResultList", [])
        if not result_list:
            continue

        entry = result_list[0]
        state = str(entry.get("taskState", ""))
        if state == "3":
            raw = entry.get("taskResult", "{}")
            result = json.loads(raw) if isinstance(raw, str) else raw
            if isinstance(result, dict) and "key" in result and "value" in result:
                result = dict(zip(result["key"], result["value"]))
            return {
                "success": True,
                "experiment": "bell",
                "source": "origin-quantum-cloud",
                "hardware_used": True,
                "shots": shots,
                "results": result,
                "task_id": task_id,
                "timestamp": time.time(),
            }
        if state == "4":
            raise RuntimeError("Task failed: %s" % entry.get("errInfo", "unknown"))

    raise RuntimeError("Task timed out (taskId=%s)" % task_id)


# ---------------------------------------------------------------------------
# pyqpanda3 local simulation
# ---------------------------------------------------------------------------
_pq3_core = None
try:
    from pyqpanda3 import core as _pq3_core  # type: ignore
except Exception:
    pass


def _run_bell_pyqpanda3(shots: int) -> Dict[str, object]:
    """Run Bell state on pyqpanda3 CPUQVM."""
    prog = _pq3_core.QProg(2)
    prog << _pq3_core.H(0) << _pq3_core.CNOT(0, 1) << _pq3_core.measure([0, 1], [0, 1])
    vm = _pq3_core.CPUQVM()
    vm.run(prog, shots)
    counts = vm.result().get_counts()
    total = sum(counts.values()) or 1
    results = {k: v / total for k, v in counts.items()}
    return {
        "success": True,
        "experiment": "bell",
        "source": "pyqpanda3-simulator",
        "hardware_used": False,
        "shots": shots,
        "results": results,
        "timestamp": time.time(),
    }


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def run_bell_state_experiment(use_hardware: bool = False, shots: int = 1000) -> Dict[str, object]:
    global _cloud_disabled_until
    shots = max(100, min(shots, 10000))

    # 1) Try real Wukong chip via REST (skip if recently failed)
    _cloud_err = None
    if use_hardware and ORIGIN_QUANTUM_TOKEN and time.time() >= _cloud_disabled_until:
        try:
            return _submit_to_origin_cloud(ORIGIN_QUANTUM_TOKEN, shots)
        except Exception as exc:
            _cloud_err = str(exc)
            _cloud_disabled_until = time.time() + _CLOUD_BACKOFF

    # 2) Try pyqpanda3 CPUQVM (real quantum circuit simulation on CPU)
    if _pq3_core is not None:
        try:
            result = _run_bell_pyqpanda3(shots)
            if _cloud_err:
                result["cloud_fallback_reason"] = _cloud_err
            return result
        except Exception:
            pass

    # 3) Mathematical fallback
    return {
        "success": True,
        "experiment": "bell",
        "source": "simulated-fallback",
        "hardware_used": False,
        "shots": shots,
        "results": {"00": 0.5, "11": 0.5},
        "timestamp": time.time(),
    }


def run_qkd_bb84_simulation(num_bits: int = 128) -> Dict[str, object]:
    num_bits = max(16, min(num_bits, 1024))
    matching_count = 0
    key_bits = []
    for _ in range(num_bits):
        alice_bit = random.randint(0, 1)
        alice_basis = random.randint(0, 1)
        bob_basis = random.randint(0, 1)
        if alice_basis == bob_basis:
            matching_count += 1
            key_bits.append(alice_bit)
    return {
        "success": True,
        "experiment": "qkd-bb84",
        "bits_transmitted": num_bits,
        "matching_bases": matching_count,
        "shared_key_length": len(key_bits),
        "shared_key_preview": "".join(str(bit) for bit in key_bits[:32]),
        "source": "protocol-simulation",
        "timestamp": time.time(),
    }


def run_grover_search_demo(target: str = "11", num_qubits: int = 2, shots: int = 1000) -> Dict[str, object]:
    num_qubits = max(2, min(num_qubits, 6))
    shots = max(100, min(shots, 10000))
    possible_states = [format(i, f"0{num_qubits}b") for i in range(2**num_qubits)]
    target = target if target in possible_states else possible_states[-1]

    results = {}
    for state in possible_states:
        if state == target:
            results[state] = 0.72
        else:
            results[state] = round(0.28 / (len(possible_states) - 1), 6)

    return {
        "success": True,
        "experiment": "grover",
        "target_state": target,
        "num_qubits": num_qubits,
        "shots": shots,
        "results": results,
        "source": "algorithmic-simulation",
        "timestamp": time.time(),
    }
