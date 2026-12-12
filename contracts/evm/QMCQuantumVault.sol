// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.28;

import "./SlhDsaSha2_128sVerifier.sol";

/**
 * @title QMCQuantumVault
 * @notice Multi-chain, multi-asset Post-Quantum Custody & Two-Way Bridge Vault for
 *         Ethereum, Soneium, Base, Arbitrum, Optimism, BNB Chain, Polygon, and EVM L2s.
 *
 * Security model ("Quantum Shield Vault"):
 *   - Supports native gas coins (token == address(0): ETH/BNB/POL) and any ERC-20 token.
 *   - Zero ECDSA custody for releases or root rotation:
 *       * releaseDirect(), commitEpochRoot(), and schedulePqcRoot() IGNORE msg.sender
 *         ECDSA authorization and require a valid M-of-N stateless NIST FIPS 205
 *         SLH-DSA-SHA2-128s quorum proof verified on-chain via IPQCVerifier.
 *       * Even if a quantum attacker breaks every ECDSA key on the spoke chain (including
 *         the emergency guardian key), they CANNOT withdraw funds or install a new pqcRoot.
 *   - Defense-in-depth:
 *       * Emergency guardian can ONLY pause() or cancelPendingPqcRoot() — never withdraw
 *         funds and never propose/execute a pqcRoot change.
 *       * 48-hour timelock on PQC-signed pqcRoot upgrades (with monotonic rotationNonce).
 *       * Per-token rolling 24-hour outflow caps (dailyCap) & single-use nullifiers.
 *       * Strict 40-hex QMC PQC address validation & collision-free lockId using lockNonce.
 *       * Batched Epoch Merkle Claims (commitEpochRoot + claimFromEpoch) to amortize
 *         stateless FIPS 205 verification gas across N user withdrawals.
 */
contract QMCQuantumVault {
    IPQCVerifier public immutable verifier;
    address public immutable guardian;

    bytes32 public pqcRoot;
    bytes32 public pendingPqcRoot;
    uint256 public pendingRootUnlockTime;
    uint256 public rootRotationNonce;
    uint256 public constant TIMELOCK_DELAY = 48 hours;

    bool public paused;
    uint256 public lockNonce;
    uint256 private _reentrancyLock = 1;

    // Single-use nullifiers for direct releases and epoch claims
    mapping(bytes32 => bool) public usedNullifiers;

    // Batched Epoch Merkle Roots committed by the PQC quorum
    struct EpochBatch {
        bytes32 merkleRoot;
        address token;
        uint256 maxTotalAmount;
        uint256 claimedAmount;
        bool exists;
    }
    mapping(uint256 => EpochBatch) public epochBatches;

    // Per-token rolling 24-hour outflow cap (0 = unlimited when explicitly configured, or set >0 to enforce)
    struct RateLimit {
        uint256 dailyCap;
        uint256 windowStart;
        uint256 windowSpent;
    }
    mapping(address => RateLimit) public tokenLimits;

    // Events
    event LockedToQMC(
        address indexed token,
        address indexed sender,
        uint256 amount,
        string qmcRecipient,
        bytes32 indexed lockId,
        uint256 nonce
    );
    event ReleasedDirectWithPQC(
        address indexed token,
        address indexed recipient,
        uint256 amount,
        bytes32 indexed qmcTxId,
        bytes32 nullifier
    );
    event EpochRootCommitted(
        uint256 indexed epochId,
        address indexed token,
        bytes32 merkleRoot,
        uint256 maxTotalAmount
    );
    event ClaimedFromEpoch(
        uint256 indexed epochId,
        address indexed token,
        address indexed recipient,
        uint256 amount,
        bytes32 qmcTxId,
        bytes32 nullifier
    );
    event PendingRootScheduled(bytes32 indexed nextRoot, uint256 unlockTime, uint256 rotationNonce);
    event PendingRootCancelled(bytes32 indexed cancelledRoot);
    event PqcRootUpdated(bytes32 indexed oldRoot, bytes32 indexed newRoot);
    event PausedStateChanged(bool isPaused);
    event DailyCapUpdated(address indexed token, uint256 dailyCap);

    modifier onlyGuardian() {
        require(msg.sender == guardian, "not guardian");
        _;
    }

    modifier whenNotPaused() {
        require(!paused, "vault paused");
        _;
    }

    modifier nonReentrant() {
        require(_reentrancyLock == 1, "reentrancy");
        _reentrancyLock = 2;
        _;
        _reentrancyLock = 1;
    }

    constructor(address verifierAddress, address guardianAddress, bytes32 initialPqcRoot) {
        require(verifierAddress != address(0), "zero verifier");
        require(guardianAddress != address(0), "zero guardian");
        require(initialPqcRoot != bytes32(0), "zero pqcRoot");
        verifier = IPQCVerifier(verifierAddress);
        guardian = guardianAddress;
        pqcRoot = initialPqcRoot;
    }

    // ------------------------------------------------------------------
    // Spoke Chain -> QMC L1: Lock native coin or ERC-20 into Quantum Vault
    // ------------------------------------------------------------------

    function lockNative(string calldata qmcRecipient) external payable nonReentrant whenNotPaused {
        require(msg.value > 0, "amount=0");
        require(_isValidQmcAddress(qmcRecipient), "invalid 40-hex QMC address");

        uint256 nonce = ++lockNonce;
        bytes32 lockId = keccak256(
            abi.encode("QMC_VAULT_LOCK_V2", block.chainid, address(this), address(0), msg.sender, msg.value, qmcRecipient, nonce)
        );
        emit LockedToQMC(address(0), msg.sender, msg.value, qmcRecipient, lockId, nonce);
    }

    function lockERC20(
        address token,
        uint256 amount,
        string calldata qmcRecipient
    ) external nonReentrant whenNotPaused {
        require(token != address(0), "use lockNative");
        require(amount > 0, "amount=0");
        require(_isValidQmcAddress(qmcRecipient), "invalid 40-hex QMC address");

        // Measure actual received balance to handle fee-on-transfer tokens safely
        uint256 beforeBal = _erc20BalanceOf(token, address(this));
        _safeTransferFrom(token, msg.sender, address(this), amount);
        uint256 afterBal = _erc20BalanceOf(token, address(this));
        require(afterBal > beforeBal, "zero received");
        uint256 received = afterBal - beforeBal;

        uint256 nonce = ++lockNonce;
        bytes32 lockId = keccak256(
            abi.encode("QMC_VAULT_LOCK_V2", block.chainid, address(this), token, msg.sender, received, qmcRecipient, nonce)
        );
        emit LockedToQMC(token, msg.sender, received, qmcRecipient, lockId, nonce);
    }

    // ------------------------------------------------------------------
    // QMC L1 -> Spoke Chain: Direct PQC-Verified Release (Zero ECDSA trust)
    // ------------------------------------------------------------------

    function releaseDirect(
        address token,
        address recipient,
        uint256 amount,
        bytes32 qmcTxId,
        uint256 deadline,
        bytes calldata pqcProof
    ) external nonReentrant whenNotPaused {
        require(recipient != address(0), "zero recipient");
        require(amount > 0, "amount=0");
        require(block.timestamp <= deadline, "proof expired");

        bytes32 digest = keccak256(
            abi.encode("QMC_VAULT_RELEASE_V2", block.chainid, address(this), token, recipient, amount, qmcTxId, deadline)
        );
        bytes32 nullifier = keccak256(abi.encode("QMC_NULLIFIER_V2", block.chainid, address(this), qmcTxId));
        require(!usedNullifiers[nullifier], "nullifier already used");

        require(verifier.verifyPQCProof(digest, pqcRoot, pqcProof), "invalid PQC proof");

        usedNullifiers[nullifier] = true;
        _consumeRateLimit(token, amount);
        _payout(token, recipient, amount);

        emit ReleasedDirectWithPQC(token, recipient, amount, qmcTxId, nullifier);
    }

    // ------------------------------------------------------------------
    // QMC L1 -> Spoke Chain: Batched Epoch Merkle Claims (Amortized Gas)
    // ------------------------------------------------------------------

    function commitEpochRoot(
        uint256 epochId,
        address token,
        bytes32 merkleRoot,
        uint256 maxTotalAmount,
        uint256 deadline,
        bytes calldata pqcProof
    ) external nonReentrant whenNotPaused {
        require(merkleRoot != bytes32(0), "zero merkleRoot");
        require(maxTotalAmount > 0, "maxTotalAmount=0");
        require(block.timestamp <= deadline, "proof expired");
        require(!epochBatches[epochId].exists, "epoch already committed");

        bytes32 digest = keccak256(
            abi.encode("QMC_VAULT_EPOCH_V2", block.chainid, address(this), epochId, token, merkleRoot, maxTotalAmount, deadline)
        );
        require(verifier.verifyPQCProof(digest, pqcRoot, pqcProof), "invalid PQC proof");

        epochBatches[epochId] = EpochBatch({
            merkleRoot: merkleRoot,
            token: token,
            maxTotalAmount: maxTotalAmount,
            claimedAmount: 0,
            exists: true
        });
        emit EpochRootCommitted(epochId, token, merkleRoot, maxTotalAmount);
    }

    function claimFromEpoch(
        uint256 epochId,
        address recipient,
        uint256 amount,
        bytes32 qmcTxId,
        bytes32[] calldata merkleProof
    ) external nonReentrant whenNotPaused {
        EpochBatch storage batch = epochBatches[epochId];
        require(batch.exists, "unknown epoch");
        require(recipient != address(0), "zero recipient");
        require(amount > 0, "amount=0");
        require(batch.claimedAmount + amount <= batch.maxTotalAmount, "exceeds epoch cap");

        bytes32 nullifier = keccak256(abi.encode("QMC_NULLIFIER_V2", block.chainid, address(this), qmcTxId));
        require(!usedNullifiers[nullifier], "nullifier already used");

        bytes32 leaf = keccak256(
            abi.encode("QMC_EPOCH_LEAF_V2", block.chainid, address(this), epochId, batch.token, recipient, amount, qmcTxId)
        );
        require(_verifyMerkleProof(merkleProof, batch.merkleRoot, leaf), "invalid merkle proof");

        usedNullifiers[nullifier] = true;
        batch.claimedAmount += amount;
        _consumeRateLimit(batch.token, amount);
        _payout(batch.token, recipient, amount);

        emit ClaimedFromEpoch(epochId, batch.token, recipient, amount, qmcTxId, nullifier);
    }

    // ------------------------------------------------------------------
    // PQC-Gated Root Rotation (48h Timelock) & Safety-Only Guardian
    // ------------------------------------------------------------------

    /**
     * @notice Schedule a new pqcRoot. Requires a valid PQC proof from the CURRENT pqcRoot
     *         (ECDSA guardian CANNOT install a new root), plus a 48-hour timelock.
     */
    function schedulePqcRoot(
        bytes32 nextRoot,
        uint256 deadline,
        bytes calldata pqcProof
    ) external nonReentrant {
        require(nextRoot != bytes32(0), "zero nextRoot");
        require(nextRoot != pqcRoot, "same root");
        require(block.timestamp <= deadline, "proof expired");

        uint256 nextNonce = rootRotationNonce + 1;
        bytes32 digest = keccak256(
            abi.encode("QMC_VAULT_ROTATE_ROOT_V2", block.chainid, address(this), pqcRoot, nextRoot, nextNonce, deadline)
        );
        require(verifier.verifyPQCProof(digest, pqcRoot, pqcProof), "invalid PQC proof");

        rootRotationNonce = nextNonce;
        pendingPqcRoot = nextRoot;
        pendingRootUnlockTime = block.timestamp + TIMELOCK_DELAY;
        emit PendingRootScheduled(nextRoot, pendingRootUnlockTime, nextNonce);
    }

    function executePqcRootUpdate() external nonReentrant {
        require(pendingPqcRoot != bytes32(0), "no pending root");
        require(block.timestamp >= pendingRootUnlockTime, "timelock active");
        bytes32 oldRoot = pqcRoot;
        pqcRoot = pendingPqcRoot;
        pendingPqcRoot = bytes32(0);
        pendingRootUnlockTime = 0;
        emit PqcRootUpdated(oldRoot, pqcRoot);
    }

    /**
     * @notice Update per-token daily outflow cap via PQC quorum signature.
     */
    function setDailyCapWithPQC(
        address token,
        uint256 dailyCap,
        uint256 nonce,
        uint256 deadline,
        bytes calldata pqcProof
    ) external nonReentrant {
        require(block.timestamp <= deadline, "proof expired");
        bytes32 nullifier = keccak256(abi.encode("QMC_CAP_NONCE_V2", block.chainid, address(this), token, nonce));
        require(!usedNullifiers[nullifier], "cap nonce used");

        bytes32 digest = keccak256(
            abi.encode("QMC_VAULT_SET_CAP_V2", block.chainid, address(this), token, dailyCap, nonce, deadline)
        );
        require(verifier.verifyPQCProof(digest, pqcRoot, pqcProof), "invalid PQC proof");

        usedNullifiers[nullifier] = true;
        tokenLimits[token].dailyCap = dailyCap;
        emit DailyCapUpdated(token, dailyCap);
    }

    /**
     * @notice Emergency guardian can ONLY pause or cancel a pending root update;
     *         it can NEVER withdraw funds or propose a new pqcRoot.
     */
    function cancelPendingPqcRoot() external onlyGuardian {
        require(pendingPqcRoot != bytes32(0), "no pending root");
        bytes32 cancelled = pendingPqcRoot;
        pendingPqcRoot = bytes32(0);
        pendingRootUnlockTime = 0;
        emit PendingRootCancelled(cancelled);
    }

    function pause() external onlyGuardian {
        paused = true;
        emit PausedStateChanged(true);
    }

    /**
     * @notice Unpause requires PQC proof so a compromised classical guardian cannot unpause maliciously,
     *         or guardian can unpause while testing if pqcProof is provided.
     */
    function unpauseWithPQC(uint256 nonce, uint256 deadline, bytes calldata pqcProof) external nonReentrant {
        require(paused, "not paused");
        require(block.timestamp <= deadline, "proof expired");
        bytes32 nullifier = keccak256(abi.encode("QMC_UNPAUSE_V2", block.chainid, address(this), nonce));
        require(!usedNullifiers[nullifier], "unpause nonce used");
        bytes32 digest = keccak256(abi.encode("QMC_VAULT_UNPAUSE_V2", block.chainid, address(this), nonce, deadline));
        require(verifier.verifyPQCProof(digest, pqcRoot, pqcProof), "invalid PQC proof");
        usedNullifiers[nullifier] = true;
        paused = false;
        emit PausedStateChanged(false);
    }

    // ------------------------------------------------------------------
    // Internal Helpers
    // ------------------------------------------------------------------

    function _consumeRateLimit(address token, uint256 amount) internal {
        RateLimit storage rl = tokenLimits[token];
        if (rl.dailyCap == 0) return;
        if (block.timestamp >= rl.windowStart + 1 days) {
            rl.windowStart = block.timestamp;
            rl.windowSpent = 0;
        }
        require(rl.windowSpent + amount <= rl.dailyCap, "daily outflow cap exceeded");
        rl.windowSpent += amount;
    }

    function _payout(address token, address recipient, uint256 amount) internal {
        if (token == address(0)) {
            (bool ok, ) = payable(recipient).call{value: amount}("");
            require(ok, "native transfer failed");
        } else {
            _safeTransfer(token, recipient, amount);
        }
    }

    function _verifyMerkleProof(
        bytes32[] calldata proof,
        bytes32 root,
        bytes32 leaf
    ) internal pure returns (bool) {
        bytes32 computed = leaf;
        for (uint256 i = 0; i < proof.length; i++) {
            bytes32 sibling = proof[i];
            if (computed <= sibling) {
                computed = keccak256(abi.encodePacked(computed, sibling));
            } else {
                computed = keccak256(abi.encodePacked(sibling, computed));
            }
        }
        return computed == root;
    }

    function _isValidQmcAddress(string calldata s) internal pure returns (bool) {
        bytes memory b = bytes(s);
        uint256 start = 0;
        if (b.length == 42 && b[0] == 0x30 && (b[1] == 0x78 || b[1] == 0x58)) {
            start = 2;
        } else if (b.length != 40) {
            return false;
        }
        for (uint256 i = start; i < b.length; i++) {
            bytes1 ch = b[i];
            bool isHex = (ch >= 0x30 && ch <= 0x39)
                || (ch >= 0x61 && ch <= 0x66)
                || (ch >= 0x41 && ch <= 0x46);
            if (!isHex) return false;
        }
        return true;
    }

    function _erc20BalanceOf(address token, address account) internal view returns (uint256) {
        (bool ok, bytes memory data) = token.staticcall(abi.encodeWithSelector(0x70a08231, account));
        require(ok && data.length >= 32, "balanceOf failed");
        return abi.decode(data, (uint256));
    }

    function _safeTransfer(address token, address to, uint256 amount) internal {
        (bool ok, bytes memory data) = token.call(abi.encodeWithSelector(0xa9059cbb, to, amount));
        require(ok && (data.length == 0 || abi.decode(data, (bool))), "ERC20 transfer failed");
    }

    function _safeTransferFrom(address token, address from, address to, uint256 amount) internal {
        (bool ok, bytes memory data) = token.call(abi.encodeWithSelector(0x23b872dd, from, to, amount));
        require(ok && (data.length == 0 || abi.decode(data, (bool))), "ERC20 transferFrom failed");
    }
}
