"""Post-quantum signatures: 5 NIST standards (FIPS 204 ML-DSA + FIPS 205 SLH-DSA) + 2 DUAL-PQC hybrids (no HMAC demo; optional legacy Falcon-512 is not part of the 7 active suites)."""
from __future__ import annotations

import base64
import time
from typing import Dict, Optional

_HAS_PQCRYPTO = True
_HAS_FALCON = True
_dilithium = None
_ml_dsa_65 = None
_ml_dsa_87 = None
_falcon = None
try:
    try:
        from pqcrypto.sign import ml_dsa_44 as _dilithium  # type: ignore
    except ImportError:
        from pqcrypto.sign import dilithium2 as _dilithium  # type: ignore
    from pqcrypto.sign import ml_dsa_65 as _ml_dsa_65  # type: ignore
    from pqcrypto.sign import ml_dsa_87 as _ml_dsa_87  # type: ignore
except Exception:  # pragma: no cover
    _HAS_PQCRYPTO = False

try:
    from pqcrypto.sign import falcon_512 as _falcon  # type: ignore
except Exception:  # pragma: no cover
    _HAS_FALCON = False

_HAS_SLH = True
_slhdsa = None
_slh_sha2_128f = None
_slh_sha2_128s = None
try:
    import slhdsa as _slhdsa  # type: ignore
    from slhdsa import sha2_128f as _slh_sha2_128f  # type: ignore
    from slhdsa import sha2_128s as _slh_sha2_128s  # type: ignore
except Exception:  # pragma: no cover
    _HAS_SLH = False

SUPPORTED_ALGORITHMS = (
    "dilithium",
    "ml-dsa-44",
    "ml-dsa-65",
    "ml-dsa-87",
    "slh-dsa-128s",
    "slh-dsa",
    "dual-s",
    "dual",
)

_ALIASES = {
    "dilithium": "dilithium",
    "dilithium2": "dilithium",
    "ml-dsa-44": "dilithium",
    "ml_dsa_44": "dilithium",
    "ml-dsa-65": "ml-dsa-65",
    "ml_dsa_65": "ml-dsa-65",
    "dilithium3": "ml-dsa-65",
    "ml-dsa-87": "ml-dsa-87",
    "ml_dsa_87": "ml-dsa-87",
    "dilithium5": "ml-dsa-87",
    "slh-dsa-128s": "slh-dsa-128s",
    "slh_dsa_128s": "slh-dsa-128s",
    "slh-dsa-sha2-128s": "slh-dsa-128s",
    "sphincs-128s": "slh-dsa-128s",
    "slh-dsa": "slh-dsa",
    "slh_dsa": "slh-dsa",
    "slh-dsa-sha2-128f": "slh-dsa",
    "sphincs": "slh-dsa",
    "dual-s": "dual-s",
    "dual-pqc-s": "dual-s",
    "dual-pqc-compact": "dual-s",
    "hybrid-s": "dual-s",
    "dual": "dual",
    "dual-pqc": "dual",
    "hybrid": "dual",
    "falcon": "falcon",
}

MLDSA44_PK_LEN = 1312
MLDSA44_SK_LEN = 2560
MLDSA44_SIG_LEN = 2420
MLDSA65_PK_LEN = 1952
MLDSA65_SIG_LEN = 3309
MLDSA87_PK_LEN = 2592
MLDSA87_SIG_LEN = 4627
SLH128_PK_LEN = 32
SLH128_SK_LEN = 64
SLH128F_SIG_LEN = 17088
SLH128S_SIG_LEN = 7856
DUAL_PK_LEN = MLDSA44_PK_LEN + SLH128_PK_LEN          # 1344
DUAL_SK_LEN = MLDSA44_SK_LEN + SLH128_SK_LEN          # 2624
DUAL_SIG_LEN = MLDSA44_SIG_LEN + SLH128F_SIG_LEN      # 19508
DUAL_S_SIG_LEN = MLDSA44_SIG_LEN + SLH128S_SIG_LEN    # 10276

EXPECTED_SIG_BYTES_BY_ALGO = {
    "dilithium": MLDSA44_SIG_LEN,
    "ml-dsa-65": MLDSA65_SIG_LEN,
    "ml-dsa-87": MLDSA87_SIG_LEN,
    "slh-dsa-128s": SLH128S_SIG_LEN,
    "slh-dsa": SLH128F_SIG_LEN,
    "dual-s": DUAL_S_SIG_LEN,
    "dual": DUAL_SIG_LEN,
}

EXPECTED_PK_BYTES_BY_ALGO = {
    "dilithium": MLDSA44_PK_LEN,
    "ml-dsa-65": MLDSA65_PK_LEN,
    "ml-dsa-87": MLDSA87_PK_LEN,
    "slh-dsa-128s": SLH128_PK_LEN,
    "slh-dsa": SLH128_PK_LEN,
    "dual-s": DUAL_PK_LEN,
    "dual": DUAL_PK_LEN,
}


def _pq_keygen(mod):
    fn = getattr(mod, "generate_keypair", None) or getattr(mod, "keygen", None)
    if fn is None:
        raise RuntimeError(f"Unsupported pqcrypto module API: {mod}")
    return fn()


def _pq_verify(mod, public_key: bytes, message_bytes: bytes, signature: bytes) -> bool:
    """Verify PQC signature across both pqcrypto 0.3.x (returns bool) and 1.0.0 (None / raises)."""
    try:
        result = mod.verify(public_key, message_bytes, signature)
    except TypeError:
        try:
            result = mod.verify(signature, message_bytes, public_key)
        except Exception:
            return False
    except Exception:
        return False
    if hasattr(mod, "keygen") and not hasattr(mod, "generate_keypair"):
        return result is None or result is True
    return result is True


def _b64_encode(data: bytes) -> str:
    return base64.b64encode(data).decode("utf-8")


def _b64_decode(data: str) -> bytes:
    return base64.b64decode(data.encode("utf-8"))


def _resolve_algorithm(algorithm: str) -> str:
    raw = (algorithm or "dilithium").strip().lower()
    if raw == "demo":
        raise ValueError("demo/HMAC mode is disabled. Use NIST ML-DSA, SLH-DSA, DUAL, or Falcon.")
    algo = _ALIASES.get(raw)
    if not algo:
        raise ValueError(f"Unsupported algorithm: {algorithm}")
    if algo == "falcon" and not _HAS_FALCON:
        raise RuntimeError(
            "falcon_512 is not installed in this pqcrypto build; use ML-DSA-44/65/87, SLH-DSA-128s/128f, dual-s, or dual."
        )
    if algo in ("dilithium", "ml-dsa-65", "ml-dsa-87", "dual", "dual-s") and not _HAS_PQCRYPTO:
        raise RuntimeError("pqcrypto is required. HMAC fallback is not allowed.")
    if algo in ("slh-dsa", "slh-dsa-128s", "dual", "dual-s") and not _HAS_SLH:
        raise RuntimeError("slhdsa (FIPS 205) is required for hash-based/dual signatures.")
    return algo


def detect_algorithm_from_pk_len(pk_len: int) -> Optional[str]:
    if pk_len == MLDSA44_PK_LEN:
        return "dilithium"
    if pk_len == MLDSA65_PK_LEN:
        return "ml-dsa-65"
    if pk_len == MLDSA87_PK_LEN:
        return "ml-dsa-87"
    if pk_len == SLH128_PK_LEN:
        return "slh-dsa"
    if pk_len == DUAL_PK_LEN:
        return "dual"
    return None


def detect_algorithm_from_pk_sig_len(pk_len: int, sig_len: int) -> Optional[str]:
    if pk_len == SLH128_PK_LEN:
        if sig_len == SLH128S_SIG_LEN:
            return "slh-dsa-128s"
        if sig_len == SLH128F_SIG_LEN:
            return "slh-dsa"
        return None
    if pk_len == DUAL_PK_LEN:
        if sig_len == DUAL_S_SIG_LEN:
            return "dual-s"
        if sig_len == DUAL_SIG_LEN:
            return "dual"
        return None
    if pk_len == MLDSA44_PK_LEN and sig_len == MLDSA44_SIG_LEN:
        return "dilithium"
    if pk_len == MLDSA65_PK_LEN and sig_len == MLDSA65_SIG_LEN:
        return "ml-dsa-65"
    if pk_len == MLDSA87_PK_LEN and sig_len == MLDSA87_SIG_LEN:
        return "ml-dsa-87"
    return detect_algorithm_from_pk_len(pk_len)


def generate_keypair(algorithm: str = "dilithium") -> Dict[str, object]:
    algo = _resolve_algorithm(algorithm)
    if algo == "falcon":
        public_key, secret_key = _pq_keygen(_falcon)
        provider = "pqcrypto"
    elif algo == "ml-dsa-65":
        public_key, secret_key = _pq_keygen(_ml_dsa_65)
        provider = "pqcrypto"
    elif algo == "ml-dsa-87":
        public_key, secret_key = _pq_keygen(_ml_dsa_87)
        provider = "pqcrypto"
    elif algo == "slh-dsa-128s":
        kp = _slhdsa.KeyPair.gen(_slh_sha2_128s)  # type: ignore[union-attr]
        public_key = kp.pub.digest()
        secret_key = kp.sec.digest()
        provider = "slhdsa-fips205"
    elif algo == "slh-dsa":
        kp = _slhdsa.KeyPair.gen(_slh_sha2_128f)  # type: ignore[union-attr]
        public_key = kp.pub.digest()
        secret_key = kp.sec.digest()
        provider = "slhdsa-fips205"
    elif algo == "dual-s":
        pk1, sk1 = _pq_keygen(_dilithium)
        kp2 = _slhdsa.KeyPair.gen(_slh_sha2_128s)  # type: ignore[union-attr]
        public_key = pk1 + kp2.pub.digest()
        secret_key = sk1 + kp2.sec.digest()
        provider = "pqcrypto+slhdsa-fips205"
    elif algo == "dual":
        pk1, sk1 = _pq_keygen(_dilithium)
        kp2 = _slhdsa.KeyPair.gen(_slh_sha2_128f)  # type: ignore[union-attr]
        public_key = pk1 + kp2.pub.digest()
        secret_key = sk1 + kp2.sec.digest()
        provider = "pqcrypto+slhdsa-fips205"
    else:
        public_key, secret_key = _pq_keygen(_dilithium)
        provider = "pqcrypto"

    return {
        "algorithm": algo,
        "public_key": _b64_encode(public_key),
        "secret_key": _b64_encode(secret_key),
        "provider": provider,
        "timestamp": time.time(),
    }


def sign_message(message: str, secret_key_b64: str, algorithm: str = "dilithium") -> Dict[str, object]:
    algo = _resolve_algorithm(algorithm)
    message_bytes = message.encode("utf-8")
    secret_key = _b64_decode(secret_key_b64)

    if algo == "falcon":
        signature = _falcon.sign(secret_key, message_bytes)  # type: ignore[union-attr]
        provider = "pqcrypto"
    elif algo == "ml-dsa-65":
        signature = _ml_dsa_65.sign(secret_key, message_bytes)  # type: ignore[union-attr]
        provider = "pqcrypto"
    elif algo == "ml-dsa-87":
        signature = _ml_dsa_87.sign(secret_key, message_bytes)  # type: ignore[union-attr]
        provider = "pqcrypto"
    elif algo == "slh-dsa-128s":
        sk = _slhdsa.SecretKey.from_digest(secret_key, _slh_sha2_128s)  # type: ignore[union-attr]
        signature = sk.sign_pure(message_bytes)
        provider = "slhdsa-fips205"
    elif algo == "slh-dsa":
        sk = _slhdsa.SecretKey.from_digest(secret_key, _slh_sha2_128f)  # type: ignore[union-attr]
        signature = sk.sign_pure(message_bytes)
        provider = "slhdsa-fips205"
    elif algo == "dual-s":
        if len(secret_key) != DUAL_SK_LEN:
            raise ValueError("Invalid DUAL-PQC secret key length")
        sig1 = _dilithium.sign(secret_key[:MLDSA44_SK_LEN], message_bytes)  # type: ignore[union-attr]
        sk2 = _slhdsa.SecretKey.from_digest(secret_key[MLDSA44_SK_LEN:], _slh_sha2_128s)  # type: ignore[union-attr]
        sig2 = sk2.sign_pure(message_bytes)
        signature = sig1 + sig2
        provider = "pqcrypto+slhdsa-fips205"
    elif algo == "dual":
        if len(secret_key) != DUAL_SK_LEN:
            raise ValueError("Invalid DUAL-PQC secret key length")
        sig1 = _dilithium.sign(secret_key[:MLDSA44_SK_LEN], message_bytes)  # type: ignore[union-attr]
        sk2 = _slhdsa.SecretKey.from_digest(secret_key[MLDSA44_SK_LEN:], _slh_sha2_128f)  # type: ignore[union-attr]
        sig2 = sk2.sign_pure(message_bytes)
        signature = sig1 + sig2
        provider = "pqcrypto+slhdsa-fips205"
    else:
        signature = _dilithium.sign(secret_key, message_bytes)  # type: ignore[union-attr]
        provider = "pqcrypto"

    return {
        "algorithm": algo,
        "signature": _b64_encode(signature),
        "provider": provider,
        "timestamp": time.time(),
    }


def verify_signature(
    message: str,
    signature_b64: str,
    public_key_b64: str,
    algorithm: str = "dilithium",
) -> Dict[str, object]:
    algo = _resolve_algorithm(algorithm)
    message_bytes = message.encode("utf-8")
    signature = _b64_decode(signature_b64)
    public_key = _b64_decode(public_key_b64)
    valid = False
    provider = "pqcrypto"
    try:
        if algo == "falcon":
            valid = _pq_verify(_falcon, public_key, message_bytes, signature)
        elif algo == "ml-dsa-65":
            valid = _pq_verify(_ml_dsa_65, public_key, message_bytes, signature)
        elif algo == "ml-dsa-87":
            valid = _pq_verify(_ml_dsa_87, public_key, message_bytes, signature)
        elif algo == "slh-dsa-128s":
            provider = "slhdsa-fips205"
            if len(public_key) == SLH128_PK_LEN and len(signature) == SLH128S_SIG_LEN:
                pk_obj = _slhdsa.PublicKey.from_digest(public_key, _slh_sha2_128s)  # type: ignore[union-attr]
                valid = pk_obj.verify_pure(message_bytes, signature) is True
        elif algo == "slh-dsa":
            provider = "slhdsa-fips205"
            if len(public_key) == SLH128_PK_LEN and len(signature) == SLH128F_SIG_LEN:
                pk_obj = _slhdsa.PublicKey.from_digest(public_key, _slh_sha2_128f)  # type: ignore[union-attr]
                valid = pk_obj.verify_pure(message_bytes, signature) is True
        elif algo == "dual-s":
            provider = "pqcrypto+slhdsa-fips205"
            if len(public_key) == DUAL_PK_LEN and len(signature) == DUAL_S_SIG_LEN:
                ok1 = _pq_verify(_dilithium, public_key[:MLDSA44_PK_LEN], message_bytes, signature[:MLDSA44_SIG_LEN])
                pk2 = _slhdsa.PublicKey.from_digest(public_key[MLDSA44_PK_LEN:], _slh_sha2_128s)  # type: ignore[union-attr]
                ok2 = pk2.verify_pure(message_bytes, signature[MLDSA44_SIG_LEN:]) is True
                valid = bool(ok1 and ok2)
        elif algo == "dual":
            provider = "pqcrypto+slhdsa-fips205"
            if len(public_key) == DUAL_PK_LEN and len(signature) == DUAL_SIG_LEN:
                ok1 = _pq_verify(_dilithium, public_key[:MLDSA44_PK_LEN], message_bytes, signature[:MLDSA44_SIG_LEN])
                pk2 = _slhdsa.PublicKey.from_digest(public_key[MLDSA44_PK_LEN:], _slh_sha2_128f)  # type: ignore[union-attr]
                ok2 = pk2.verify_pure(message_bytes, signature[MLDSA44_SIG_LEN:]) is True
                valid = bool(ok1 and ok2)
        else:
            valid = _pq_verify(_dilithium, public_key, message_bytes, signature)
    except Exception:
        valid = False
    return {
        "algorithm": algo,
        "valid": valid,
        "provider": provider,
        "timestamp": time.time(),
    }
