// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "./IQMCPrecompiles.sol";

/**
 * @title QMC20
 * @notice Standard ERC-20 token + Post-Quantum Permit (permitPQC) powered by
 *         QMC native precompiles 0x0771 (PQC_VERIFY) and 0x0772 (QMC_ADDRESS_FROM_PK).
 *         Zero elliptic curves (secp256k1/ecrecover is never called).
 */
contract QMC20 {
    string public name;
    string public symbol;
    uint8 public immutable decimals = 18;
    uint256 public totalSupply;

    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    mapping(address => uint256) public nonces;

    bytes32 public immutable PERMIT_TYPEHASH =
        keccak256("QMC_PERMIT_V1(uint256 chainId,address token,address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)");

    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);

    constructor(string memory name_, string memory symbol_, uint256 initialSupply_) {
        name = name_;
        symbol = symbol_;
        totalSupply = initialSupply_;
        balanceOf[msg.sender] = initialSupply_;
        emit Transfer(address(0), msg.sender, initialSupply_);
    }

    function transfer(address to, uint256 value) external returns (bool) {
        _transfer(msg.sender, to, value);
        return true;
    }

    function approve(address spender, uint256 value) external returns (bool) {
        allowance[msg.sender][spender] = value;
        emit Approval(msg.sender, spender, value);
        return true;
    }

    function transferFrom(address from, address to, uint256 value) external returns (bool) {
        uint256 allowed = allowance[from][msg.sender];
        require(allowed >= value, "QMC20: insufficient allowance");
        unchecked {
            allowance[from][msg.sender] = allowed - value;
        }
        _transfer(from, to, value);
        return true;
    }

    function permitDigest(
        address owner,
        address spender,
        uint256 value,
        uint256 nonce,
        uint256 deadline
    ) public view returns (bytes32) {
        return sha256(
            abi.encode(
                PERMIT_TYPEHASH,
                block.chainid,
                address(this),
                owner,
                spender,
                value,
                nonce,
                deadline
            )
        );
    }

    function permitPQC(
        address owner,
        address spender,
        uint256 value,
        uint256 deadline,
        uint8 suiteId,
        bytes calldata pubKey,
        bytes calldata signature
    ) external {
        require(block.timestamp <= deadline, "QMC20: permit expired");
        address derived = QMC.addressFromPubKey(pubKey);
        require(derived == owner, "QMC20: signer mismatch");

        uint256 nonce = nonces[owner];
        bytes32 digest = permitDigest(owner, spender, value, nonce, deadline);
        require(QMC.verifyPQC(suiteId, digest, pubKey, signature), "QMC20: invalid PQC signature");

        unchecked {
            nonces[owner] = nonce + 1;
        }
        allowance[owner][spender] = value;
        emit Approval(owner, spender, value);
    }

    function _transfer(address from, address to, uint256 value) internal {
        require(to != address(0), "QMC20: zero recipient");
        uint256 bal = balanceOf[from];
        require(bal >= value, "QMC20: insufficient balance");
        unchecked {
            balanceOf[from] = bal - value;
        }
        balanceOf[to] += value;
        emit Transfer(from, to, value);
    }
}
