# Deploying Solidity Contracts on QMC (Zero-ECC Post-Quantum EVM)

Quantum Matrix Chain executes standard **Solidity 0.8.x (Cancun EVM)** smart contracts while enforcing strict **Zero-ECC** admission at Layer 1:
- **Mainnet (`7771` / `0x1e5b`):** `https://wead.live/rpc` · **Blockscout Explorer:** https://scan.wead.live
- **Testnet (`7772` / `0x1e5c`):** `https://wead.live/rpc-testnet`
- **Block Gas Limit:** `15,000,000`
- **Address Mapping:** Every QMC PQC address (`SHA-256(public_key)[:40]`) is **20 bytes**, matching Solidity `address` (`0x...`) 1-to-1.

---

## 1. Why Classical MetaMask / secp256k1 Raw TXs Are Rejected

QMC disables `ecrecover` (`0x01`) and rejects classical ECDSA transactions (`0x00` legacy, `0x01` EIP-2930, `0x02` EIP-1559) fail-closed with JSON-RPC error `-32003`.

All state-changing EVM transactions use **EIP-2718 Type `0x71`**:
```text
0x71 || rlp([
  chain_id, nonce, gas_price_wei, gas_limit,
  to, value_wei, data, pqc_suite_id, public_key, signature
])
```
Signed over `SHA-256("QMC_EVM_TX_V1" || 0x71 || rlp([chain_id, nonce, gas_price_wei, gas_limit, to, value_wei, data, pqc_suite_id]))` using any of the 7 supported NIST suites (`ml-dsa-44/65/87`, `slh-dsa-128s/128f`, `dual-s`, `dual`).

---

## 2. Deploy Unmodified Foundry / Hardhat / Remix / Web3 Projects

Run the local **Zero-ECC Signer Proxy** on your machine so your PQC private keys never leave your device:

```bash
pip install -r requirements-voter.txt

# Generate a PQC wallet (or export one from https://wead.live/qmc-wallet?network=testnet)
python run_qchain_voter.py --init-key --suite slh-dsa-128s --out my-wallet.json

# Start local HTTP JSON-RPC signer proxy on http://127.0.0.1:8545
python tools/qmc_signer_proxy.py \
  --rpc https://wead.live/rpc-testnet \
  --wallet my-wallet.json \
  --port 8545
```

Deploy standard Solidity contracts with **Foundry**:
```bash
forge create contracts/evm/QMC20.sol:QMC20 \
  --rpc-url http://127.0.0.1:8545 \
  --from 0x<YOUR_40_HEX_QMC_ADDRESS> \
  --unlocked --broadcast \
  --constructor-args "My PQ Token" "MPQT" 1000000000000000000000000
```

Or connect **Remix** (`External HTTP Provider` -> `http://127.0.0.1:8545`), **Hardhat**, **Ethers.js**, **Viem**, or **Web3.py** (`Web3(HTTPProvider("http://127.0.0.1:8545"))`).

---

## 3. Native QMC Precompiles (`contracts/evm/IQMCPrecompiles.sol`)

| Address | Precompile | Policy & Behavior |
|---|---|---|
| `0x01` | `ecrecover` | **Disabled fail-closed** (internal `QMC_ZERO_ECC_DISABLED`; `revm` surfaces `execution reverted: PrecompileError`) |
| `0x06`–`0x08`, `0x0a`–`0x11` | `BN254`, `KZG`, `BLS12-381` | **Disabled fail-closed** (internal `QMC_ZERO_ECC_DISABLED`; `revm` surfaces `PrecompileError`) |
| `0x0771` | `PQC_VERIFY` | Verifies `abi.encode(uint8 suiteId, bytes32 msgHash, bytes pubKey, bytes sig)` across all 7 NIST suites |
| `0x0772` | `QMC_ADDRESS_FROM_PK` | Derives `address(bytes20(sha256(pubKey)))` and validates NIST key length |
| `0x0773` | `QSM_BIND_VERIFY` | Verifies deterministic QSM Riemann-GUE spectral commitment `(bytes32 seed, bytes32 expectedBind)` |

> **Developer note on disabled ECC precompiles (`0x01`, `0x06–0x08`, `0x0a–0x11`):** Inside `qmc-revm`, calls to `ecrecover`, BN254, KZG, or BLS12-381 fail closed with internal error `QMC_ZERO_ECC_DISABLED`. Because `revm` maps all precompile halts to a generic halt reason, JSON-RPC `eth_call` and Solidity callers receive `execution reverted: PrecompileError` rather than the internal error string.

See [`contracts/evm/QMC20.sol`](../contracts/evm/QMC20.sol) for an ERC-20 with gasless **Post-Quantum Permit (`permitPQC`)**, and [`contracts/evm/QMCMultisig.sol`](../contracts/evm/QMCMultisig.sol) for an M-of-N PQC threshold wallet.

---

## 4. Verify Contracts on Blockscout (`scan.wead.live`)

Verify Solidity (98 `solc` versions), Vyper, or Sourcify source code on Blockscout Mainnet (`7771`) so users get interactive Read/Write Contract tabs:

```bash
forge verify-contract <DEPLOYED_CONTRACT_ADDRESS> \
  contracts/evm/QMC20.sol:QMC20 \
  --verifier blockscout \
  --verifier-url https://scan.wead.live/api
```
