// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.28;

/**
 * @title IPQCVerifier
 * @notice Pluggable on-chain post-quantum verifier interface used by QWDQuantumVault
 *         and QMCQuantumVault across EVM spoke chains (Soneium, Base, Arbitrum,
 *         Optimism, BNB Chain, Polygon, Ethereum).
 */
interface IPQCVerifier {
    function verifyPQCProof(
        bytes32 digest,
        bytes32 pqcRoot,
        bytes calldata proof
    ) external view returns (bool);
}

/**
 * @title SlhDsaSha2_128sVerifier
 * @notice 100% stateless, zero-ECC, NIST FIPS 205 SLH-DSA-SHA2-128s (QMC Suite #4)
 *         on-chain verifier using exclusively Ethereum's native SHA-256 precompile (0x02).
 *
 * Parameter set (FIPS 205 Table 2 — SLH-DSA-SHA2-128s, Security Category 1):
 *   n = 16, h = 63, d = 7, h' = 9, a = 12, k = 14, lg_w = 4 (w = 16), len = 35, m = 30
 *   Public key: 32 bytes = PK.seed (16 B) || PK.root (16 B)
 *   Signature:  7,856 bytes = R (16 B) || FORS (2,912 B) || HT (4,928 B)
 *
 * Security properties:
 *   - Completely stateless: unlimited signatures per key, immune to VM snapshot / crash reuse.
 *   - Pure SHA-256 only: zero elliptic curves, zero lattices, zero SHA-512, zero trusted setup.
 *   - Native QMC Suite #4: verifies the exact same 32-byte SLH-DSA-SHA2-128s public keys
 *     used by QMC wallets and validators.
 *   - M-of-N threshold quorum support via IPQCVerifier.verifyPQCProof():
 *       pqcRoot = keccak256(abi.encode(uint256 threshold, bytes32[] sortedSigners))
 *       proof   = abi.encode(uint256 threshold, bytes32[] allSigners, uint256[] signerIndices, bytes[] signatures)
 */
contract SlhDsaSha2_128sVerifier is IPQCVerifier {
    uint256 public constant SIG_LEN = 7856;
    uint256 public constant MAX_SIGNERS = 20;

    // FIPS 205 ADRS type constants
    uint256 private constant TYPE_WOTS_HASH = 0;
    uint256 private constant TYPE_WOTS_PK = 1;
    uint256 private constant TYPE_TREE = 2;
    uint256 private constant TYPE_FORS_TREE = 3;
    uint256 private constant TYPE_FORS_ROOTS = 4;

    /**
     * @notice Compute canonical pqcRoot committing to an M-of-N set of sorted 32-byte SLH-DSA-128s keys.
     */
    function computePqcRoot(
        uint256 threshold,
        bytes32[] calldata sortedSigners
    ) external pure returns (bytes32) {
        require(threshold > 0 && threshold <= sortedSigners.length, "bad threshold");
        require(sortedSigners.length <= MAX_SIGNERS, "too many signers");
        for (uint256 i = 0; i < sortedSigners.length; i++) {
            require(sortedSigners[i] != bytes32(0), "zero pubkey");
            if (i > 0) {
                require(uint256(sortedSigners[i]) > uint256(sortedSigners[i - 1]), "signers not strictly sorted");
            }
        }
        return keccak256(abi.encode(threshold, sortedSigners));
    }

    /**
     * @notice Verify a single NIST FIPS 205 final Pure-mode SLH-DSA-SHA2-128s signature
     *         (empty context: M' = 0x00 || 0x00 || digest) matching slhdsa.PublicKey.verify_pure
     *         and noble/post-quantum slh_dsa_sha2_128s.
     */
    function verifyPure(
        bytes32 digest,
        bytes32 publicKey,
        bytes calldata signature
    ) public view returns (bool) {
        if (signature.length != SIG_LEN || publicKey == bytes32(0)) {
            return false;
        }
        return _slhVerify32(digest, true, publicKey, signature);
    }

    /**
     * @notice Verify a single FIPS 205 internal/bare SLH-DSA-SHA2-128s signature (Algorithm 20,
     *         M' = digest without domain prefix) matching slhdsa.PublicKey.verify().
     */
    function verifyBare(
        bytes32 digest,
        bytes32 publicKey,
        bytes calldata signature
    ) public view returns (bool) {
        if (signature.length != SIG_LEN || publicKey == bytes32(0)) {
            return false;
        }
        return _slhVerify32(digest, false, publicKey, signature);
    }

    /**
     * @notice IPQCVerifier entry point: verify an M-of-N quorum of distinct SLH-DSA-SHA2-128s
     *         (FIPS 205 Pure-mode) signatures against pqcRoot.
     *         Note: malformed ABI-encoded proof payloads revert fail-closed during abi.decode;
     *         well-formed invalid proofs return false.
     */
    function verifyPQCProof(
        bytes32 digest,
        bytes32 pqcRoot,
        bytes calldata proof
    ) external view override returns (bool) {
        if (pqcRoot == bytes32(0) || proof.length < 128) {
            return false;
        }
        (
            uint256 threshold,
            bytes32[] memory allSigners,
            uint256[] memory signerIndices,
            bytes[] memory signatures
        ) = abi.decode(proof, (uint256, bytes32[], uint256[], bytes[]));

        uint256 nSigners = allSigners.length;
        if (threshold == 0 || threshold > nSigners || nSigners > MAX_SIGNERS) {
            return false;
        }
        if (signerIndices.length != threshold || signatures.length != threshold) {
            return false;
        }
        for (uint256 i = 0; i < nSigners; i++) {
            if (allSigners[i] == bytes32(0)) return false;
            if (i > 0 && uint256(allSigners[i]) <= uint256(allSigners[i - 1])) {
                return false;
            }
        }
        if (keccak256(abi.encode(threshold, allSigners)) != pqcRoot) {
            return false;
        }

        uint256 prevIdx = 0;
        for (uint256 j = 0; j < threshold; j++) {
            uint256 idx = signerIndices[j];
            if (idx >= nSigners) return false;
            if (j > 0 && idx <= prevIdx) return false;
            prevIdx = idx;

            bytes memory sig = signatures[j];
            if (sig.length != SIG_LEN) return false;
            if (!_slhVerify32Mem(digest, true, allSigners[idx], sig)) {
                return false;
            }
        }
        return true;
    }

    // ------------------------------------------------------------------
    // Core FIPS 205 SLH-DSA-SHA2-128s Verification (reusable scratch buf)
    // ------------------------------------------------------------------

    function _slhVerify32(
        bytes32 digest,
        bool pureMode,
        bytes32 publicKey,
        bytes calldata sig
    ) internal view returns (bool) {
        bytes memory sigMem = sig;
        return _slhVerify32Mem(digest, pureMode, publicKey, sigMem);
    }

    function _slhVerify32Mem(
        bytes32 digest,
        bool pureMode,
        bytes32 publicKey,
        bytes memory sig
    ) internal view returns (bool ok) {
        if (sig.length != SIG_LEN) return false;

        // pkSeed in high 128 bits, pkRoot in high 128 bits of separate bytes32 values
        bytes16 pkSeed = bytes16(publicKey);
        bytes16 pkRoot = bytes16(bytes32(uint256(publicKey) << 128));

        // 1. Compute H_msg(R, pkSeed, pkRoot, M') -> 30-byte digest (MGF1-SHA256 counter=0)
        //    Extract md (21 bytes), treeIdx (54 bits), leafIdx (9 bits).
        bytes32 hmsg;
        uint256 treeIdx;
        uint256 leafIdx;

        assembly ("memory-safe") {
            let sigPtr := add(sig, 32)
            let rWord := mload(sigPtr) // R in top 16 bytes
            let buf := mload(0x40)

            // inner = sha256(R(16) || pkSeed(16) || pkRoot(16) || [0x00,0x00 if pure] || digest(32))
            mstore(buf, or(and(rWord, 0xffffffffffffffffffffffffffffffff00000000000000000000000000000000), shr(128, pkSeed)))
            let innerLen := 80
            switch pureMode
            case 1 {
                // bytes [32..48] = pkRoot, [48..50] = 0x0000, [50..82] = digest
                mstore(add(buf, 32), pkRoot)
                mstore(add(buf, 50), digest)
                innerLen := 82
            }
            default {
                // bytes [32..48] = pkRoot, [48..80] = digest
                mstore(add(buf, 32), pkRoot)
                mstore(add(buf, 48), digest)
                innerLen := 80
            }

            let out := add(buf, 128)
            if iszero(staticcall(gas(), 2, buf, innerLen, out, 32)) { revert(0, 0) }
            let innerHash := mload(out)

            // outer MGF1(counter=0) = sha256(R(16) || pkSeed(16) || innerHash(32) || 0x00000000(4)) (68 bytes)
            // buf[0..32] already holds R(16) || pkSeed(16)!
            mstore(add(buf, 32), innerHash)
            mstore(add(buf, 64), 0)
            if iszero(staticcall(gas(), 2, buf, 68, out, 32)) { revert(0, 0) }
            hmsg := mload(out)

            // digest30 = top 30 bytes of hmsg:
            //   md      = bytes [0..21)  (bits 255..88)
            //   treeIdx = bytes [21..28) (56 bits) & ((1<<54)-1)  -> shift right 32 bits, mask 54 bits
            //   leafIdx = bytes [28..30) (16 bits) & 0x1ff        -> shift right 16 bits, mask 9 bits
            treeIdx := and(shr(32, hmsg), 0x3fffffffffffff)
            leafIdx := and(shr(16, hmsg), 0x1ff)
        }

        // 2. Allocate reusable scratch buffer (704 bytes) once for ALL SHA-256 F/H/T_l calls:
        //    [0..16)   = pkSeed
        //    [16..64)  = 48 zero bytes (block pad for SHA-256)
        //    [64..86)  = ADRS^c (22 bytes):
        //                [64]     = layer (1B)
        //                [65..73) = tree  (8B)
        //                [73]     = type  (1B)
        //                [74..78) = word1 (4B: keypair or 0)
        //                [78..82) = word2 (4B: chain or height)
        //                [82..86) = word3 (4B: hash or index)
        //    [86..646) = payload (16B for F, 32B for H, 224B for FORS T_14, 560B for WOTS T_35)
        //    [672..704)= sha256 output word
        bytes16 computedRoot;
        assembly ("memory-safe") {
            let sigPtr := add(sig, 32)
            let buf := mload(0x40)
            let out := add(buf, 672)
            mstore(0x40, add(buf, 736))

            // Initialize static prefix: pkSeed (16B) || 48 zero bytes
            mstore(buf, pkSeed)
            mstore(add(buf, 16), 0)
            mstore(add(buf, 32), 0)
            mstore(add(buf, 48), 0)

            let mask16 := 0xffffffffffffffffffffffffffffffff00000000000000000000000000000000

            // ----------------------------------------------------------
            // STEP A: FORS public key from signature (k = 14, a = 12)
            //   Writes the 14 tree roots into a temporary area right after out?
            //   Even cleaner: store 14 roots (224 B) in a dedicated forsRoots buf at out+32!
            // ----------------------------------------------------------
            let forsRoots := add(out, 32)
            mstore(0x40, add(forsRoots, 256))

            // ADRS^c base for FORS_TREE (layer=0, tree=treeIdx, type=3, keypair=leafIdx)
            // Write [64..78): layer(1B)=0 | tree(8B) | type(1B)=3 | keypair(4B)=leafIdx
            // Layout in 32-byte word at buf+64:
            //   byte 0 (bits 248..255): layer = 0
            //   bytes 1..8 (bits 184..247): treeIdx (64-bit)
            //   byte 9 (bits 176..183): type = 3
            //   bytes 10..13 (bits 144..175): keypair = leafIdx (32-bit)
            //   bytes 14..17 (bits 112..143): height (32-bit)
            //   bytes 18..21 (bits 80..111): index (32-bit)
            let forsAdrsPrefix := or(
                shl(184, treeIdx),
                or(shl(176, TYPE_FORS_TREE), shl(144, leafIdx))
            )

            let forsOff := add(sigPtr, 16) // FORS starts at sig[16]
            for { let i := 0 } lt(i, 14) { i := add(i, 1) } {
                // Extract 12-bit index_i from hmsg (bits 255 - 12*i down to 244 - 12*i)
                let shiftBits := sub(244, mul(i, 12))
                let idx := and(shr(shiftBits, hmsg), 0xfff)

                // Tree leaf position: nodeIdx = i * 4096 + idx
                let nodeIdx := add(shl(12, i), idx)

                // F(pkSeed, ADRS(height=0, index=nodeIdx), sk)
                // ADRS^c[64..86) + payload[86..102)
                mstore(add(buf, 64), or(forsAdrsPrefix, shl(80, nodeIdx)))
                let treeBase := add(forsOff, mul(i, 208)) // 208 = (12+1)*16
                mstore(add(buf, 86), and(mload(treeBase), mask16))
                if iszero(staticcall(gas(), 2, buf, 102, out, 32)) { revert(0, 0) }
                let node := and(mload(out), mask16)

                // Climb a = 12 Merkle levels
                let authPtr := add(treeBase, 16)
                for { let j := 0 } lt(j, 12) { j := add(j, 1) } {
                    let bit := and(shr(j, idx), 1)
                    nodeIdx := shr(1, nodeIdx)
                    // height = j + 1, index = nodeIdx
                    mstore(
                        add(buf, 64),
                        or(forsAdrsPrefix, or(shl(112, add(j, 1)), shl(80, nodeIdx)))
                    )
                    let authNode := and(mload(add(authPtr, mul(j, 16))), mask16)
                    switch bit
                    case 0 {
                        // node || authNode
                        mstore(add(buf, 86), or(node, shr(128, authNode)))
                    }
                    default {
                        // authNode || node
                        mstore(add(buf, 86), or(authNode, shr(128, node)))
                    }
                    if iszero(staticcall(gas(), 2, buf, 118, out, 32)) { revert(0, 0) }
                    node := and(mload(out), mask16)
                }

                // Store 16-byte tree root i at forsRoots + i*16
                mstore(add(forsRoots, mul(i, 16)), node)
            }

            // Compress 14 FORS roots with T_14 (TYPE_FORS_ROOTS = 4, height=0, index=0)
            mstore(
                add(buf, 64),
                or(shl(184, treeIdx), or(shl(176, TYPE_FORS_ROOTS), shl(144, leafIdx)))
            )
            // Copy 224 bytes (7 x 32-byte words) from forsRoots -> buf+86
            for { let w := 0 } lt(w, 224) { w := add(w, 32) } {
                mstore(add(buf, add(86, w)), mload(add(forsRoots, w)))
            }
            if iszero(staticcall(gas(), 2, buf, 310, out, 32)) { revert(0, 0) }
            let curNode := and(mload(out), mask16)

            // ----------------------------------------------------------
            // STEP B: Hypertree verification (d = 7 layers, h' = 9, WOTS len = 35)
            //   Allocate 560-byte wotsTmp buffer for T_35 outputs
            // ----------------------------------------------------------
            let wotsTmp := add(forsRoots, 256)
            mstore(0x40, add(wotsTmp, 576))

            let htOff := add(sigPtr, 2928) // HT starts at sig[16 + 2912]
            let curTree := treeIdx
            let curLeaf := leafIdx

            for { let layer := 0 } lt(layer, 7) { layer := add(layer, 1) } {
                if gt(layer, 0) {
                    curLeaf := and(curTree, 0x1ff)
                    curTree := shr(9, curTree)
                }

                let layerBase := add(htOff, mul(layer, 704)) // 704 = (35+9)*16

                // WOTS+ public key from signature (len1 = 32 nibbles + len2 = 3 checksum nibbles)
                let wotsAdrsBase := or(
                    shl(248, layer),
                    or(shl(184, curTree), or(shl(176, TYPE_WOTS_HASH), shl(144, curLeaf)))
                )

                // Compute 32 message nibbles & checksum csum = sum(15 - m_i)
                let csum := 0
                let msgVal := shr(128, curNode) // 16-byte curNode in low 128 bits

                for { let ci := 0 } lt(ci, 35) { ci := add(ci, 1) } {
                    let digit := 0
                    switch lt(ci, 32)
                    case 1 {
                        // nibble ci from top of 128-bit msgVal
                        digit := and(shr(sub(124, mul(ci, 4)), msgVal), 0xf)
                        csum := add(csum, sub(15, digit))
                    }
                    default {
                        // ci in {32, 33, 34} -> top 3 nibbles of 12-bit csum
                        let cshift := mul(sub(34, ci), 4)
                        digit := and(shr(cshift, csum), 0xf)
                    }

                    let tmp := and(mload(add(layerBase, mul(ci, 16))), mask16)
                    let steps := sub(15, digit)
                    if gt(steps, 0) {
                        let chainAdrs := or(wotsAdrsBase, shl(112, ci))
                        for { let s := digit } lt(s, 15) { s := add(s, 1) } {
                            mstore(add(buf, 64), or(chainAdrs, shl(80, s)))
                            mstore(add(buf, 86), tmp)
                            if iszero(staticcall(gas(), 2, buf, 102, out, 32)) { revert(0, 0) }
                            tmp := and(mload(out), mask16)
                        }
                    }
                    mstore(add(wotsTmp, mul(ci, 16)), tmp)
                }

                // T_35: compress 35 WOTS+ chain endpoints (560 bytes) -> WOTS+ pk
                mstore(
                    add(buf, 64),
                    or(shl(248, layer), or(shl(184, curTree), or(shl(176, TYPE_WOTS_PK), shl(144, curLeaf))))
                )
                // Copy 560 bytes (17*32 + 16 = 560; safe to copy 18*32=576 since wotsTmp has 576B and buf has 672B)
                for { let w := 0 } lt(w, 560) { w := add(w, 32) } {
                    mstore(add(buf, add(86, w)), mload(add(wotsTmp, w)))
                }
                if iszero(staticcall(gas(), 2, buf, 646, out, 32)) { revert(0, 0) }
                curNode := and(mload(out), mask16)

                // Climb h' = 9 XMSS Merkle tree levels (TYPE_TREE = 2, word1 = 0)
                let treeAdrsBase := or(
                    shl(248, layer),
                    or(shl(184, curTree), shl(176, TYPE_TREE))
                )
                let xmssAuth := add(layerBase, 560)
                let idx := curLeaf
                for { let k := 0 } lt(k, 9) { k := add(k, 1) } {
                    let bit := and(shr(k, curLeaf), 1)
                    idx := shr(1, idx)
                    mstore(
                        add(buf, 64),
                        or(treeAdrsBase, or(shl(112, add(k, 1)), shl(80, idx)))
                    )
                    let authNode := and(mload(add(xmssAuth, mul(k, 16))), mask16)
                    switch bit
                    case 0 {
                        mstore(add(buf, 86), or(curNode, shr(128, authNode)))
                    }
                    default {
                        mstore(add(buf, 86), or(authNode, shr(128, curNode)))
                    }
                    if iszero(staticcall(gas(), 2, buf, 118, out, 32)) { revert(0, 0) }
                    curNode := and(mload(out), mask16)
                }
            }

            computedRoot := curNode
        }

        return computedRoot == pkRoot;
    }
}
