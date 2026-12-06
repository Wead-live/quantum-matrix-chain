// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "./IQMCPrecompiles.sol";

/**
 * @title QMCMultisig
 * @notice Minimal M-of-N Post-Quantum threshold wallet verified on-chain via 0x0771 & 0x0772.
 */
contract QMCMultisig {
    struct PqcSig {
        uint8 suiteId;
        bytes pubKey;
        bytes signature;
    }

    mapping(address => bool) public isOwner;
    uint256 public immutable threshold;
    uint256 public nonce;

    event Executed(uint256 indexed nonce, address indexed target, uint256 value, bytes data);

    constructor(address[] memory owners_, uint256 threshold_) {
        require(threshold_ > 0 && threshold_ <= owners_.length, "QMCMultisig: bad threshold");
        threshold = threshold_;
        for (uint256 i = 0; i < owners_.length; i++) {
            require(owners_[i] != address(0) && !isOwner[owners_[i]], "QMCMultisig: dup/zero owner");
            isOwner[owners_[i]] = true;
        }
    }

    receive() external payable {}

    function txDigest(address target, uint256 value, bytes calldata data, uint256 txNonce) public view returns (bytes32) {
        return sha256(abi.encode(block.chainid, address(this), target, value, keccak256(data), txNonce));
    }

    function execTransactionPQC(
        address target,
        uint256 value,
        bytes calldata data,
        PqcSig[] calldata sigs
    ) external returns (bytes memory result) {
        require(target != address(0), "QMCMultisig: zero target");
        uint256 execNonce = nonce;
        require(sigs.length >= threshold, "QMCMultisig: too few sigs");
        bytes32 digest = txDigest(target, value, data, execNonce);
        address lastOwner = address(0);
        for (uint256 i = 0; i < sigs.length; i++) {
            address signer = QMC.addressFromPubKey(sigs[i].pubKey);
            require(isOwner[signer] && signer > lastOwner, "QMCMultisig: invalid/unsorted owner");
            require(QMC.verifyPQC(sigs[i].suiteId, digest, sigs[i].pubKey, sigs[i].signature), "QMCMultisig: bad PQC sig");
            lastOwner = signer;
        }
        unchecked {
            nonce = execNonce + 1;
        }
        (bool ok, bytes memory ret) = target.call{value: value}(data);
        require(ok, "QMCMultisig: call failed");
        emit Executed(execNonce, target, value, data);
        return ret;
    }
}
