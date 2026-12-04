// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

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
 *         single-use nullifiers, and 48-hour timelocked PQC root upgrades.
 *         Status: Contract architecture ready for external audit & Soneium deployment.
 */
contract QWDQuantumVault {
    IERC20 public immutable qwdToken;
    IPQCVerifier public verifier;
    address public guardian;

    bytes32 public pqcRoot;
    bytes32 public pendingPqcRoot;
    uint256 public pendingRootUnlockTime;
    uint256 public constant TIMELOCK_DELAY = 48 hours;

    mapping(bytes32 => bool) public usedNullifiers;

    event LockedToQMC(
        address indexed sender,
        uint256 amount,
        string qmcRecipient,
        bytes32 indexed lockId
    );
    event ReleasedWithPQCProof(
        address indexed recipient,
        uint256 amount,
        bytes32 indexed qmcTxId,
        bytes32 indexed nullifier
    );
    event PendingRootScheduled(bytes32 indexed nextRoot, uint256 unlockTime);
    event PqcRootUpdated(bytes32 indexed oldRoot, bytes32 indexed newRoot);

    modifier onlyGuardian() {
        require(msg.sender == guardian, "not guardian");
        _;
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

    function lockToQMC(uint256 amount, string calldata qmcRecipient) external {
        require(amount > 0, "amount=0");
        require(bytes(qmcRecipient).length == 40, "bad qmc address");
        bool ok = qwdToken.transferFrom(msg.sender, address(this), amount);
        require(ok, "transferFrom failed");
        bytes32 lockId = keccak256(
            abi.encodePacked(block.chainid, msg.sender, amount, qmcRecipient, block.timestamp)
        );
        emit LockedToQMC(msg.sender, amount, qmcRecipient, lockId);
    }

    function releaseWithPQCProof(
        address to,
        uint256 amount,
        bytes32 qmcTxId,
        bytes32 nullifier,
        bytes calldata pqcProof
    ) external {
        require(to != address(0), "zero recipient");
        require(amount > 0, "amount=0");
        require(!usedNullifiers[nullifier], "nullifier used");

        bytes32 digest = keccak256(
            abi.encodePacked(block.chainid, address(this), to, amount, qmcTxId, nullifier)
        );
        require(verifier.verifyPQCProof(digest, pqcRoot, pqcProof), "invalid pqc proof");

        usedNullifiers[nullifier] = true;
        bool ok = qwdToken.transfer(to, amount);
        require(ok, "transfer failed");
        emit ReleasedWithPQCProof(to, amount, qmcTxId, nullifier);
    }

    function schedulePqcRootUpdate(bytes32 nextRoot) external onlyGuardian {
        require(nextRoot != bytes32(0), "zero root");
        pendingPqcRoot = nextRoot;
        pendingRootUnlockTime = block.timestamp + TIMELOCK_DELAY;
        emit PendingRootScheduled(nextRoot, pendingRootUnlockTime);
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
