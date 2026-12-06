// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/**
 * @title IQMCPrecompiles
 * @notice Native Post-Quantum & QSM Spectral precompiles exposed by QMC's Zero-ECC EVM:
 *   - 0x0771: PQC_VERIFY          (NIST FIPS 204 ML-DSA & FIPS 205 SLH-DSA & Dual-PQC)
 *   - 0x0772: QMC_ADDRESS_FROM_PK (Canonical SHA-256(pubKey)[0:20] QMC address derivation)
 *   - 0x0773: QSM_BIND_VERIFY     (Deterministic QSM Riemann-GUE commitment check)
 *
 * Notice: Classical ECC precompiles (0x01 ecrecover, BN254, KZG, BLS12-381) are disabled.
 */
library QMC {
    address internal constant PRECOMPILE_PQC_VERIFY = address(0x0771);
    address internal constant PRECOMPILE_ADDR_FROM_PK = address(0x0772);
    address internal constant PRECOMPILE_QSM_VERIFY = address(0x0773);

    uint8 internal constant SUITE_AUTO = 0;
    uint8 internal constant SUITE_ML_DSA_44 = 1;
    uint8 internal constant SUITE_ML_DSA_65 = 2;
    uint8 internal constant SUITE_ML_DSA_87 = 3;
    uint8 internal constant SUITE_SLH_DSA_128S = 4;
    uint8 internal constant SUITE_SLH_DSA_128F = 5;
    uint8 internal constant SUITE_DUAL_PQC_S = 6;
    uint8 internal constant SUITE_DUAL_PQC_F = 7;

    function verifyPQC(
        uint8 suiteId,
        bytes32 msgHash,
        bytes memory pubKey,
        bytes memory signature
    ) internal view returns (bool) {
        (bool ok, bytes memory ret) = PRECOMPILE_PQC_VERIFY.staticcall(
            abi.encode(suiteId, msgHash, pubKey, signature)
        );
        if (!ok || ret.length < 32) return false;
        return abi.decode(ret, (bool));
    }

    function addressFromPubKey(bytes memory pubKey) internal view returns (address) {
        (bool ok, bytes memory ret) = PRECOMPILE_ADDR_FROM_PK.staticcall(pubKey);
        require(ok && ret.length >= 32, "QMC: invalid PQC public key");
        return abi.decode(ret, (address));
    }

    function verifyQsmBind(bytes32 seed, bytes32 expectedBind) internal view returns (bool) {
        (bool ok, bytes memory ret) = PRECOMPILE_QSM_VERIFY.staticcall(
            abi.encodePacked(seed, expectedBind)
        );
        if (!ok || ret.length < 32) return false;
        return abi.decode(ret, (bool));
    }
}
