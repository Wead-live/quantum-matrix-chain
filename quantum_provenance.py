"""Cryptographic PQC + GUE Provenance Receipts & Async Hardware Epoch Probe (Item #1)."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import threading
import time
import urllib.request
from pathlib import Path
from typing import Any, Dict, Optional

DATA_DIR = Path(os.getenv("QMC_DATA_DIR", str(Path(__file__).resolve().parent / "data")))
KEY_PATH = DATA_DIR / "qmc_provenance_key.json"
HW_EPOCH_PATH = DATA_DIR / "qmc_hardware_epochs.json"

_LOCK = threading.Lock()
_CACHED_KEY: Optional[Dict[str, str]] = None
_HW_PROBE_CACHE: Dict[str, Any] = {"ts": 0.0, "data": None}
_RECEIPT_CACHE: Dict[str, Dict[str, Any]] = {}
_RECEIPT_CACHE_MAX = 256
_SIGN_SEM = threading.BoundedSemaphore(2)


def _get_provenance_key() -> Dict[str, str]:
    global _CACHED_KEY
    if _CACHED_KEY is not None:
        return _CACHED_KEY
    with _LOCK:
        if _CACHED_KEY is not None:
            return _CACHED_KEY
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        if KEY_PATH.is_file():
            try:
                loaded = json.loads(KEY_PATH.read_text(encoding="utf-8"))
                if loaded.get("public_key") and loaded.get("secret_key") and loaded.get("address"):
                    _CACHED_KEY = loaded
                    return _CACHED_KEY
            except Exception:
                pass
        from quantum_blockchain.wallet import create_wallet

        wallet = create_wallet(algorithm="slh-dsa-128s")
        tmp = KEY_PATH.with_suffix(".tmp")
        tmp.write_text(json.dumps(wallet, indent=2), encoding="utf-8")
        try:
            os.chmod(tmp, 0o600)
        except Exception:
            pass
        tmp.replace(KEY_PATH)
        try:
            os.chmod(KEY_PATH, 0o600)
        except Exception:
            pass
        _CACHED_KEY = wallet
        return _CACHED_KEY


def provenance_public_identity() -> Dict[str, Any]:
    key = _get_provenance_key()
    return {
        "algorithm": "slh-dsa-128s",
        "standard": "NIST FIPS 205 (pure SHA-256 hash-based, zero lattice)",
        "signer_address": key["address"],
        "public_key": key["public_key"],
    }


def _canonical_payload_hash(payload: Dict[str, Any]) -> str:
    clean = {k: v for k, v in payload.items() if k != "provenance_receipt"}
    raw = json.dumps(clean, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _compute_spectral_bind(payload_sha256: str) -> Dict[str, Any]:
    import riemann_spectral

    seed = payload_sha256[:32]
    gue = riemann_spectral.run_mode("gue", seed=seed)
    ks_gue = float(gue.get("ks_gue", 0.0) or 0.0)
    eigs_sha256 = str(gue.get("eigs_sha256", "") or "")
    digest_input = f"{ks_gue:.6f}|{eigs_sha256}|{payload_sha256}".encode("utf-8")
    spectral_digest = hashlib.sha256(digest_input).hexdigest()
    return {
        "model": str(gue.get("model", "riemann-gue-wigner-v1")),
        "backend": "spectral-cpu",
        "hardware_poq": False,
        "seed": seed,
        "ks_gue": round(ks_gue, 6),
        "eigs_sha256": eigs_sha256,
        "spectral_digest": spectral_digest,
    }


def _receipt_message(app_name: str, operation: str, payload_sha256: str, spectral_digest: str) -> str:
    return f"qmc-receipt-v1|{str(app_name).strip()}|{str(operation).strip()}|{payload_sha256}|{spectral_digest}"


def build_provenance_receipt(app_name: str, operation: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    from quantum_chain.pqc import sign_message

    payload_sha256 = _canonical_payload_hash(payload)
    cache_key = f"{app_name}|{operation}|{payload_sha256}"
    with _LOCK:
        cached = _RECEIPT_CACHE.get(cache_key)
        if cached is not None:
            return dict(cached)

    if not _SIGN_SEM.acquire(timeout=1.5):
        raise RuntimeError("provenance signer busy")
    try:
        with _LOCK:
            cached = _RECEIPT_CACHE.get(cache_key)
            if cached is not None:
                return dict(cached)
        key = _get_provenance_key()
        spectral_bind = _compute_spectral_bind(payload_sha256)
        msg = _receipt_message(app_name, operation, payload_sha256, spectral_bind["spectral_digest"])
        signed = sign_message(msg, key["secret_key"], algorithm="slh-dsa-128s")
        sig_b64 = str(signed["signature"])
        sig_bytes = len(base64.b64decode(sig_b64.encode("utf-8")))
        receipt = {
            "receipt_version": "qmc-receipt-v1",
            "app": str(app_name),
            "operation": str(operation),
            "algorithm": "slh-dsa-128s",
            "standard": "NIST FIPS 205 (zero lattice)",
            "provider": str(signed.get("provider", "slhdsa-fips205")),
            "signer_address": key["address"],
            "public_key": key["public_key"],
            "payload_sha256": payload_sha256,
            "spectral_bind": spectral_bind,
            "signature": sig_b64,
            "sig_bytes": sig_bytes,
            "issued_at": round(time.time(), 3),
        }
        with _LOCK:
            if len(_RECEIPT_CACHE) >= _RECEIPT_CACHE_MAX:
                _RECEIPT_CACHE.pop(next(iter(_RECEIPT_CACHE)))
            _RECEIPT_CACHE[cache_key] = dict(receipt)
        return receipt
    finally:
        _SIGN_SEM.release()


def verify_provenance_receipt(
    receipt: Dict[str, Any],
    payload: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    from quantum_blockchain.wallet import address_from_public_key
    from quantum_chain.pqc import verify_signature

    if not isinstance(receipt, dict):
        return {"success": False, "valid": False, "error": "receipt object required"}
    app_name = str(receipt.get("app", "") or "").strip()
    operation = str(receipt.get("operation", "") or "").strip()
    payload_sha256 = str(receipt.get("payload_sha256", "") or "").strip().lower()
    sb = receipt.get("spectral_bind") if isinstance(receipt.get("spectral_bind"), dict) else {}
    spectral_digest = str(sb.get("spectral_digest", "") or "").strip().lower()
    sig_b64 = str(receipt.get("signature", "") or "").strip()
    pk_b64 = str(receipt.get("public_key", "") or "").strip()
    signer_addr = str(receipt.get("signer_address", "") or "").strip().lower()

    if not (app_name and operation and payload_sha256 and spectral_digest and sig_b64 and pk_b64):
        return {"success": True, "valid": False, "reason": "missing receipt fields"}

    try:
        derived_addr = address_from_public_key(pk_b64)
    except Exception:
        return {"success": True, "valid": False, "reason": "invalid public key"}
    if signer_addr and derived_addr != signer_addr:
        return {"success": True, "valid": False, "reason": "signer_address mismatch"}

    if payload is not None:
        if not isinstance(payload, dict):
            return {"success": True, "valid": False, "reason": "invalid payload"}
        expected_sha = _canonical_payload_hash(payload)
        if expected_sha != payload_sha256:
            return {"success": True, "valid": False, "reason": "payload_sha256 mismatch"}

    try:
        recomputed_sb = _compute_spectral_bind(payload_sha256)
    except Exception as exc:
        return {"success": True, "valid": False, "reason": f"spectral bind error: {exc}"}
    if recomputed_sb["spectral_digest"] != spectral_digest:
        return {"success": True, "valid": False, "reason": "spectral_digest mismatch"}

    msg = _receipt_message(app_name, operation, payload_sha256, spectral_digest)
    sig_res = verify_signature(msg, sig_b64, pk_b64, algorithm=str(receipt.get("algorithm") or "slh-dsa-128s"))
    valid = bool(sig_res.get("valid", False))
    try:
        sig_bytes = len(base64.b64decode(sig_b64.encode("utf-8")))
    except Exception:
        sig_bytes = 0
    return {
        "success": True,
        "valid": valid,
        "algorithm": sig_res.get("algorithm", "slh-dsa-128s"),
        "provider": sig_res.get("provider", "slhdsa-fips205"),
        "signer_address": derived_addr,
        "sig_bytes": sig_bytes,
        "payload_sha256": payload_sha256,
        "spectral_digest": spectral_digest,
        "reason": "verified" if valid else "signature verification failed",
    }


def hardware_epoch_status() -> Dict[str, Any]:
    """Honest async QPU hardware epoch status; never stamps hardware_poq=True on simulator runs."""
    now = time.time()
    persisted: Dict[str, Any] = {}
    if HW_EPOCH_PATH.is_file():
        try:
            persisted = json.loads(HW_EPOCH_PATH.read_text(encoding="utf-8"))
        except Exception:
            persisted = {}

    ionq_configured = bool((os.getenv("IONQ_API_KEY") or "").strip())
    ionq_probe: Dict[str, Any]
    if _HW_PROBE_CACHE["data"] is not None and (now - float(_HW_PROBE_CACHE["ts"])) < 120.0:
        ionq_probe = _HW_PROBE_CACHE["data"]
    elif not ionq_configured:
        ionq_probe = {"configured": False, "reachable": False, "hardware_backends": []}
        _HW_PROBE_CACHE.update({"ts": now, "data": ionq_probe})
    else:
        try:
            req = urllib.request.Request(
                "https://api.ionq.co/v0.3/backends",
                headers={
                    "Authorization": f"apiKey {os.getenv('IONQ_API_KEY', '').strip()}",
                    "Accept": "application/json",
                },
            )
            with urllib.request.urlopen(req, timeout=4) as resp:
                raw = json.loads(resp.read().decode("utf-8") or "[]")
            qpus = []
            if isinstance(raw, list):
                for b in raw:
                    if isinstance(b, dict) and str(b.get("backend", "")).startswith("qpu"):
                        qpus.append({"backend": b.get("backend"), "status": b.get("status")})
            ionq_probe = {"configured": True, "reachable": True, "hardware_backends": qpus}
        except Exception as exc:
            ionq_probe = {"configured": True, "reachable": False, "error": str(exc)[:120], "hardware_backends": []}
        _HW_PROBE_CACHE.update({"ts": now, "data": ionq_probe})

    measured_epochs = list(persisted.get("epochs") or []) if isinstance(persisted, dict) else []
    latest_hw = measured_epochs[-1] if measured_epochs else None
    return {
        "success": True,
        "mode": "async_epoch_checkpointer",
        "cadence_blocks": 1000,
        "hardware_poq": bool(latest_hw and latest_hw.get("hardware_poq") is True),
        "latest_hardware_epoch_height": (latest_hw or {}).get("height"),
        "latest_hardware_epoch": latest_hw,
        "measured_hardware_epoch_count": len(measured_epochs),
        "ionq": ionq_probe,
        "note": (
            "30s blocks stay non-blocking on Deterministic Spectral (spectral-cpu; active simulator block field quantum-sim) so QPU queues never stall L1 consensus. "
            "hardware_poq stays false unless a measured QPU hardware job receipt is anchored."
        ),
        "checked_at": round(now, 3),
    }
