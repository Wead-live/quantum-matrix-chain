// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

/**
 * @title IPQCVerifier
 * @notice Pluggable verifier interface for hash-based STARK / XMSS / WOTS+ proofs
 *         attesting that a QMC L1 release authorization was validly signed by a
 *         post-quantum (SLH-DSA / DUAL-PQC) quorum or vault owner.
 */
interface IPQCVerifier {
    function verifyPQCProof(
        bytes32 digest,
        bytes32 pqcRoot,
        bytes calldata proof
    ) external view returns (bool);
}

/**
 * @title QWDQuantumVault
 * @notice Post-quantum-gated bridge custody vault for wrapped QWD on EVM / Soneium.
 *         Replaces single-EOA secp256k1 custody with verifiable PQC proof checks,
 *         single-use nullifiers, strict 40-hex recipient validation, monotonic lock nonces,
 *         reentrancy protection, and 48-hour timelocked PQC root upgrades.
 *         Status: Staged for external security review (concrete on-chain IPQCVerifier
 *         not yet implemented; unaudited and undeployed on Soneium).
 */
contract QWDQuantumVault {
    IERC20 public immutable qwdToken;
    IPQCVerifier public immutable verifier;
    address public immutable guardian;

    bytes32 public pqcRoot;
    bytes32 public pendingPqcRoot;
    uint256 public pendingRootUnlockTime;
    uint256 public constant TIMELOCK_DELAY = 48 hours;
    uint256 public lockNonce;
    uint256 private _locked = 1;

    mapping(bytes32 => bool) public usedNullifiers;

    event LockedToQMC(
        address indexed sender,
        uint256 amount,
        string qmcRecipient,
        bytes32 indexed lockId,
        uint256 indexed nonce
    );
    event ReleasedWithPQCProof(
        address indexed recipient,
        uint256 amount,
        bytes32 indexed qmcTxId,
        bytes32 indexed nullifier
    );
    event PendingRootScheduled(bytes32 indexed nextRoot, uint256 unlockTime);
    event PendingRootCancelled(bytes32 indexed cancelledRoot);
    event PqcRootUpdated(bytes32 indexed oldRoot, bytes32 indexed newRoot);

    modifier onlyGuardian() {
        require(msg.sender == guardian, "not guardian");
        _;
    }

    modifier nonReentrant() {
        require(_locked == 1, "reentrant");
        _locked = 2;
        _;
        _locked = 1;
    }

    constructor(address tokenAddress, address verifierAddress, bytes32 initialPqcRoot) {
        require(tokenAddress != address(0), "zero token");
        require(verifierAddress != address(0), "zero verifier");
        require(initialPqcRoot != bytes32(0), "zero root");
        qwdToken = IERC20(tokenAddress);
        verifier = IPQCVerifier(verifierAddress);
        pqcRoot = initialPqcRoot;
        guardian = msg.sender;
    }

    function _isValidHex40(string calldata s) internal pure returns (bool) {
        bytes calldata b = bytes(s);
        if (b.length != 40) return false;
        for (uint256 i = 0; i < 40; i++) {
            bytes1 c = b[i];
            bool ok = (c >= 0x30 && c <= 0x39) || (c >= 0x61 && c <= 0x66) || (c >= 0x41 && c <= 0x46);
            if (!ok) return false;
        }
        return true;
    }

    function lockToQMC(uint256 amount, string calldata qmcRecipient) external nonReentrant {
        require(amount > 0, "amount=0");
        require(_isValidHex40(qmcRecipient), "bad qmc address");
        uint256 nonce = lockNonce++;
        bytes32 lockId = keccak256(
            abi.encode(block.chainid, address(this), msg.sender, amount, qmcRecipient, nonce)
        );
        emit LockedToQMC(msg.sender, amount, qmcRecipient, lockId, nonce);
        bool ok = qwdToken.transferFrom(msg.sender, address(this), amount);
        require(ok, "transferFrom failed");
    }

    function releaseWithPQCProof(
        address to,
        uint256 amount,
        bytes32 qmcTxId,
        bytes32 nullifier,
        bytes calldata pqcProof
    ) external nonReentrant {
        require(to != address(0), "zero recipient");
        require(amount > 0, "amount=0");
        require(!usedNullifiers[nullifier], "nullifier used");

        bytes32 digest = keccak256(
            abi.encode(block.chainid, address(this), to, amount, qmcTxId, nullifier)
        );
        require(verifier.verifyPQCProof(digest, pqcRoot, pqcProof), "invalid pqc proof");

        usedNullifiers[nullifier] = true;
        emit ReleasedWithPQCProof(to, amount, qmcTxId, nullifier);
        bool ok = qwdToken.transfer(to, amount);
        require(ok, "transfer failed");
    }

    function schedulePqcRootUpdate(bytes32 nextRoot) external onlyGuardian {
        require(nextRoot != bytes32(0), "zero root");
        pendingPqcRoot = nextRoot;
        pendingRootUnlockTime = block.timestamp + TIMELOCK_DELAY;
        emit PendingRootScheduled(nextRoot, pendingRootUnlockTime);
    }

    function cancelPqcRootUpdate() external onlyGuardian {
        bytes32 cancelled = pendingPqcRoot;
        require(cancelled != bytes32(0), "no pending root");
        pendingPqcRoot = bytes32(0);
        pendingRootUnlockTime = 0;
        emit PendingRootCancelled(cancelled);
    }

    function executePqcRootUpdate() external {
        require(pendingPqcRoot != bytes32(0), "no pending root");
        require(block.timestamp >= pendingRootUnlockTime, "timelock active");
        bytes32 oldRoot = pqcRoot;
        pqcRoot = pendingPqcRoot;
        pendingPqcRoot = bytes32(0);
        pendingRootUnlockTime = 0;
        emit PqcRootUpdated(oldRoot, pqcRoot);
    }
}
