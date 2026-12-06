/**
 * QMC Client-Side Crypto — Crypto-Agile Post-Quantum Suites in the Browser:
 *   - dilithium / ml-dsa-44 (NIST FIPS 204 Level 2 · 1312B pk / 2420B sig)
 *   - ml-dsa-65             (NIST FIPS 204 Level 3 · 1952B pk / 3309B sig)
 *   - ml-dsa-87             (NIST FIPS 204 Level 5 · 2592B pk / 4627B sig)
 *   - slh-dsa-128s          (NIST FIPS 205 Hash-Based SLH-DSA-SHA2-128s · zero lattice · 32B pk / 7856B sig)
 *   - slh-dsa               (NIST FIPS 205 Hash-Based SLH-DSA-SHA2-128f · zero lattice · 32B pk / 17088B sig)
 *   - dual-s                (Compact Hybrid ML-DSA-44 + SLH-DSA-SHA2-128s · 1344B pk / 10276B sig)
 *   - dual                  (Fast Hybrid ML-DSA-44 + SLH-DSA-SHA2-128f · 1344B pk / 19508B sig)
 *
 * Secret keys never leave the device.
 * Depends on noblePostQuantum global from noble-post-quantum.js.
 */
/* global noblePostQuantum */
(function (root) {
  "use strict";

  var npq = root.noblePostQuantum || noblePostQuantum;
  var ml_dsa44 = npq.ml_dsa44;
  var ml_dsa65 = npq.ml_dsa65;
  var ml_dsa87 = npq.ml_dsa87;
  var slh128f = npq.slh_dsa_sha2_128f;
  var slh128s = npq.slh_dsa_sha2_128s;

  var PK_SIZE_TO_ALGO = {
    1312: "dilithium",
    1952: "ml-dsa-65",
    2592: "ml-dsa-87",
    32: "slh-dsa",
    1344: "dual",
  };

  var SK_SIZE_TO_ALGO = {
    2560: "dilithium",
    4032: "ml-dsa-65",
    4896: "ml-dsa-87",
    64: "slh-dsa",
    2624: "dual",
  };

  function normalizeAlgo(algo) {
    var a = String(algo || "dilithium").trim().toLowerCase();
    if (a === "ml-dsa-44" || a === "ml_dsa_44" || a === "dilithium2") return "dilithium";
    if (a === "ml_dsa_65" || a === "dilithium3") return "ml-dsa-65";
    if (a === "ml_dsa_87" || a === "dilithium5") return "ml-dsa-87";
    if (a === "slh_dsa_128s" || a === "slh-dsa-sha2-128s" || a === "sphincs-128s") return "slh-dsa-128s";
    if (a === "slh_dsa" || a === "slh-dsa-sha2-128f" || a === "sphincs") return "slh-dsa";
    if (a === "dual-pqc-s" || a === "dual-pqc-compact" || a === "hybrid-s") return "dual-s";
    if (a === "dual-pqc" || a === "hybrid") return "dual";
    return a;
  }

  function _toB64(uint8) {
    var bin = "";
    var chunk = 0x8000;
    for (var i = 0; i < uint8.length; i += chunk) {
      bin += String.fromCharCode.apply(null, uint8.subarray(i, i + chunk));
    }
    return btoa(bin);
  }

  function _fromB64(b64) {
    var bin = atob(b64);
    var arr = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
    return arr;
  }

  function _concat(a, b) {
    var out = new Uint8Array(a.length + b.length);
    out.set(a, 0);
    out.set(b, a.length);
    return out;
  }

  async function _sha256hex(uint8) {
    var hash = await crypto.subtle.digest("SHA-256", uint8);
    var bytes = new Uint8Array(hash);
    var hex = "";
    for (var i = 0; i < bytes.length; i++) hex += bytes[i].toString(16).padStart(2, "0");
    return hex;
  }

  function _suiteFor(algo) {
    var a = normalizeAlgo(algo);
    if (a === "dilithium") return ml_dsa44;
    if (a === "ml-dsa-65") return ml_dsa65;
    if (a === "ml-dsa-87") return ml_dsa87;
    if (a === "slh-dsa") return slh128f;
    if (a === "slh-dsa-128s") return slh128s;
    return null;
  }

  function detectAlgorithm(publicKeyB64, signatureB64) {
    try {
      var pk = _fromB64(publicKeyB64);
      if (signatureB64) {
        var sig = _fromB64(signatureB64);
        if (pk.length === 32 && sig.length === 7856) return "slh-dsa-128s";
        if (pk.length === 32 && sig.length === 17088) return "slh-dsa";
        if (pk.length === 1344 && sig.length === 10276) return "dual-s";
        if (pk.length === 1344 && sig.length === 19508) return "dual";
      }
      return PK_SIZE_TO_ALGO[pk.length] || "unknown";
    } catch (_) {
      return "unknown";
    }
  }

  /**
   * Generate a post-quantum key pair entirely in the browser.
   * Returns { algorithm, publicKey (b64), secretKey (b64), address (40-char hex) }.
   */
  async function generateKeypair(algorithm) {
    var algo = normalizeAlgo(algorithm || "dilithium");
    var pk, sk;
    if (algo === "dual" || algo === "dual-s") {
      var slhSuite = algo === "dual-s" ? slh128s : slh128f;
      if (!slhSuite || !ml_dsa44) throw new Error("SLH-DSA / ML-DSA bundle missing");
      var k1 = ml_dsa44.keygen();
      var k2 = slhSuite.keygen();
      pk = _concat(k1.publicKey, k2.publicKey);   // 1312 + 32 = 1344
      sk = _concat(k1.secretKey, k2.secretKey);   // 2560 + 64 = 2624
    } else {
      var suite = _suiteFor(algo);
      if (!suite) throw new Error("Unsupported browser PQC algorithm: " + algo);
      var keys = suite.keygen();
      pk = keys.publicKey;
      sk = keys.secretKey;
    }
    var pkB64 = _toB64(pk);
    var skB64 = _toB64(sk);
    var address = (await _sha256hex(pk)).substring(0, 40);
    return { algorithm: algo, publicKey: pkB64, secretKey: skB64, address: address };
  }

  /**
   * Sign a message / tx_id (UTF-8 string) with a base64 secret key.
   * Pass explicit algorithm for slh-dsa-128s / dual-s (which share 64B/2624B sk sizes with 128f).
   */
  function signLocally(txId, secretKeyB64, algorithm) {
    var sk = _fromB64(secretKeyB64);
    var algo = algorithm ? normalizeAlgo(algorithm) : (SK_SIZE_TO_ALGO[sk.length] || "dilithium");
    var msg = new TextEncoder().encode(String(txId));
    if (algo === "dual" || algo === "dual-s") {
      if (sk.length !== 2624) throw new Error("Invalid DUAL-PQC secret key length");
      var slhSuite = algo === "dual-s" ? slh128s : slh128f;
      if (!slhSuite) throw new Error("SLH-DSA suite missing");
      var sk1 = sk.subarray(0, 2560);
      var sk2 = sk.subarray(2560, 2624);
      var s1 = ml_dsa44.sign(msg, sk1);
      var s2 = slhSuite.sign(msg, sk2);
      return _toB64(_concat(s1, s2)); // dual: 19508B, dual-s: 10276B
    }
    var suite = _suiteFor(algo);
    if (!suite) throw new Error("Unsupported sign algorithm: " + algo);
    return _toB64(suite.sign(msg, sk));
  }

  /**
   * Verify a signature locally. Fail-closed. Returns boolean.
   */
  function verifyLocally(txId, signatureB64, publicKeyB64, algorithm) {
    try {
      var pk = _fromB64(publicKeyB64);
      var sig = _fromB64(signatureB64);
      var msg = new TextEncoder().encode(String(txId));
      var detectedByPair = detectAlgorithm(publicKeyB64, signatureB64);
      var algo = algorithm ? normalizeAlgo(algorithm) : detectedByPair;
      if (!algo || algo === "unknown") return false;
      if (detectedByPair !== "unknown" && algo !== detectedByPair) return false;
      if (algo === "dual" || algo === "dual-s") {
        var expectSig = algo === "dual-s" ? 10276 : 19508;
        var slhSuite = algo === "dual-s" ? slh128s : slh128f;
        if (!slhSuite || pk.length !== 1344 || sig.length !== expectSig) return false;
        var ok1 = ml_dsa44.verify(sig.subarray(0, 2420), msg, pk.subarray(0, 1312));
        var ok2 = slhSuite.verify(sig.subarray(2420, expectSig), msg, pk.subarray(1312, 1344));
        return !!(ok1 && ok2);
      }
      var suite = _suiteFor(algo);
      if (!suite) return false;
      return !!suite.verify(sig, msg, pk);
    } catch (_) {
      return false;
    }
  }

  async function computeTxId(sender, recipient, value, data, timestamp, nonce, gasLimit, gasPrice, chainId, txType) {
    var raw = sender + ":" + recipient + ":" + Number(value).toFixed(6) + ":" + data + ":" +
      Number(timestamp).toFixed(6) + ":" + parseInt(nonce) + ":" + parseInt(gasLimit || 0) + ":" +
      Number(gasPrice || 0).toFixed(6) + ":" + parseInt(chainId || 0) + ":" + (txType || "transfer");
    var bytes = new TextEncoder().encode(raw);
    return _sha256hex(bytes);
  }

  async function addressFromPublicKey(publicKeyB64) {
    var pk = _fromB64(publicKeyB64);
    return (await _sha256hex(pk)).substring(0, 40);
  }

  var EVM_TX_TYPE = 0x71;
  var SUITE_IDS = {
    "dilithium": 1,
    "ml-dsa-65": 2,
    "ml-dsa-87": 3,
    "slh-dsa-128s": 4,
    "slh-dsa": 5,
    "dual-s": 6,
    "dual": 7,
  };

  function _toHex(uint8) {
    var out = "";
    for (var i = 0; i < uint8.length; i++) out += uint8[i].toString(16).padStart(2, "0");
    return out;
  }

  function _fromHex(hexStr) {
    var clean = String(hexStr || "").trim().replace(/^0x/i, "");
    if (!clean) return new Uint8Array(0);
    if (clean.length % 2 === 1) clean = "0" + clean;
    var out = new Uint8Array(clean.length / 2);
    for (var i = 0; i < out.length; i++) {
      out[i] = parseInt(clean.substr(i * 2, 2), 16);
    }
    return out;
  }

  function _concatMany(parts) {
    var total = 0;
    for (var i = 0; i < parts.length; i++) total += parts[i].length;
    var out = new Uint8Array(total);
    var offset = 0;
    for (var j = 0; j < parts.length; j++) {
      out.set(parts[j], offset);
      offset += parts[j].length;
    }
    return out;
  }

  function _intToRlpBytes(val) {
    var n = (typeof val === "bigint") ? val : BigInt(val || 0);
    if (n < 0n) throw new Error("Negative integer in RLP");
    if (n === 0n) return new Uint8Array(0);
    var hx = n.toString(16);
    if (hx.length % 2 === 1) hx = "0" + hx;
    return _fromHex(hx);
  }

  function _rlpEncode(item) {
    if (Array.isArray(item)) {
      var encoded = [];
      for (var i = 0; i < item.length; i++) encoded.push(_rlpEncode(item[i]));
      var payload = _concatMany(encoded);
      if (payload.length <= 55) {
        return _concat(new Uint8Array([0xc0 + payload.length]), payload);
      }
      var lenB = _intToRlpBytes(payload.length);
      return _concatMany([new Uint8Array([0xf7 + lenB.length]), lenB, payload]);
    }
    var bytes = item instanceof Uint8Array ? item : _fromHex(item);
    if (bytes.length === 1 && bytes[0] < 0x80) return bytes;
    if (bytes.length <= 55) {
      return _concat(new Uint8Array([0x80 + bytes.length]), bytes);
    }
    var lenB2 = _intToRlpBytes(bytes.length);
    return _concatMany([new Uint8Array([0xb7 + lenB2.length]), lenB2, bytes]);
  }

  async function encodeAndSignEvmTx(opts) {
    var o = opts || {};
    var algo = normalizeAlgo(o.algorithm || "dilithium");
    var suiteId = SUITE_IDS[algo];
    if (!suiteId) throw new Error("Unsupported PQC suite: " + algo);

    var chainIdBytes = _intToRlpBytes(o.chainId);
    var nonceBytes = _intToRlpBytes(o.nonce || 0);
    var gasPriceBytes = _intToRlpBytes(o.gasPriceWei || 1000000000);
    var gasLimitBytes = _intToRlpBytes(o.gasLimit || 200000);
    var cleanTo = String(o.to || "").trim().replace(/^0x/i, "");
    if (cleanTo && cleanTo.length !== 40) throw new Error("EVM 'to' address must be 20 bytes");
    var toBytes = cleanTo ? _fromHex(cleanTo) : new Uint8Array(0);
    var valueBytes = _intToRlpBytes(o.valueWei || 0);
    var dataBytes = _fromHex(o.dataHex || o.data || "");
    var suiteBytes = _intToRlpBytes(suiteId);

    var unsignedRlp = _rlpEncode([
      chainIdBytes,
      nonceBytes,
      gasPriceBytes,
      gasLimitBytes,
      toBytes,
      valueBytes,
      dataBytes,
      suiteBytes,
    ]);
    var domain = new TextEncoder().encode("QMC_EVM_TX_V1");
    var preimage = _concatMany([domain, new Uint8Array([EVM_TX_TYPE]), unsignedRlp]);
    var sigHashHex = await _sha256hex(preimage);

    var sigB64 = signLocally(sigHashHex, o.secretKeyB64, algo);
    var pkBytes = _fromB64(o.publicKeyB64);
    var sigBytes = _fromB64(sigB64);

    var fullRlp = _rlpEncode([
      chainIdBytes,
      nonceBytes,
      gasPriceBytes,
      gasLimitBytes,
      toBytes,
      valueBytes,
      dataBytes,
      suiteBytes,
      pkBytes,
      sigBytes,
    ]);
    var rawBytes = _concat(new Uint8Array([EVM_TX_TYPE]), fullRlp);
    var txHash = "0x" + (await _sha256hex(rawBytes));
    var sender = "0x" + (await addressFromPublicKey(o.publicKeyB64));
    return {
      rawTx: "0x" + _toHex(rawBytes),
      txHash: txHash,
      suiteId: suiteId,
      algorithm: algo,
      sender: sender,
    };
  }

  root.QMCCrypto = {
    SUPPORTED_SUITES: ["dilithium", "ml-dsa-65", "ml-dsa-87", "slh-dsa-128s", "slh-dsa", "dual-s", "dual"],
    SUITE_IDS: SUITE_IDS,
    EVM_TX_TYPE: EVM_TX_TYPE,
    normalizeAlgo: normalizeAlgo,
    detectAlgorithm: detectAlgorithm,
    generateKeypair: generateKeypair,
    signLocally: signLocally,
    verifyLocally: verifyLocally,
    computeTxId: computeTxId,
    addressFromPublicKey: addressFromPublicKey,
    encodeAndSignEvmTx: encodeAndSignEvmTx,
    _rlpEncode: _rlpEncode,
    _toHex: _toHex,
    _fromHex: _fromHex,
    _toB64: _toB64,
    _fromB64: _fromB64,
  };
})(typeof window !== "undefined" ? window : globalThis);
