"""Hybrid classical-quantum bridge helpers."""

from __future__ import annotations

import time
from typing import Dict

from .pqc import generate_keypair, sign_message


def get_bridge_status() -> Dict[str, object]:
    return {
        "success": True,
        "bridge_mode": "hybrid",
        "classical_chain": {
            "network": "Soneium",
            "chain_id": 1868,
            "status": "active",
        },
        "quantum_layer": {
            "pqc": "enabled",
            "qrng": "enabled",
            "hardware": "origin-ready",
        },
        "protected_services": [
            "WEAD token signatures",
            "Proof of Display",
            "RWA asset verification",
            "Microtiser device authentication",
        ],
        "timestamp": time.time(),
    }


def quantum_sign_ad_view(ad_id: str, device_id: str, viewer_id: str, algorithm: str = "dilithium") -> Dict[str, object]:
    message = f"ad_view:{ad_id}:{device_id}:{viewer_id}:{int(time.time())}"
    keypair = generate_keypair(algorithm=algorithm)
    signature_data = sign_message(message, keypair["secret_key"], algorithm=keypair["algorithm"])
    return {
        "success": True,
        "message": message,
        "signature": signature_data["signature"],
        "algorithm": keypair["algorithm"],
        "public_key": keypair["public_key"],
        "quantum_secured": True,
        "timestamp": time.time(),
    }

