# Quantum Matrix Chain (QMC) — Public Zero-ECC EVM SDK & Verifier

**Zero-ECC Post-Quantum EVM (`Solidity 0.8.x` + `eth_*` JSON-RPC 2.0 + Type `0x71` 7-suite PQC envelope + `0x0771–0x0773` native PQC precompiles), 7-suite consensus verifier, client-side browser signer, provenance receipt verifier, and staged Soneium vault contract.**

> **Open-Core / IP Boundary Notice:** This repository publishes QMC's open-source verifier, external voter kit, client signing library (`client/qmc-crypto.js`), EIP-2718 Type `0x71` EVM SDK, local signer proxy (`tools/qmc_signer_proxy.py`), and Solidity precompile interfaces (`contracts/evm/`). QMC's production Rust `revm` execution engine bindings, internal validator orchestration, bridge custody services, and WeAD Ecosystem applications remain proprietary IP of JNK Solutions LLC / WeAD Ecosystem (see [NOTICE](NOTICE)).

- **Blockscout EVM Explorer & Contract Verifier:** https://scan.wead.live
- **Live Explorer, EVM Studio & Security Scorecard:** https://wead.live/quantum-blockchain
- **60-Second Testnet Web Wallet (10,000 QWD Faucet):** https://wead.live/qmc-wallet?network=testnet
- **Docs & Developer Portal:** https://wead.live/qmc-docs | https://wead.live/qmc-developers#evm
- **Solidity / Foundry / Hardhat Quickstart:** [docs/evm-quickstart.md](docs/evm-quickstart.md)
- **White Paper & Security Policy:** https://wead.live/qmc-white-paper | https://wead.live/security#qmc-pqc

---

> **Network change, 23 December 2026:** QMC Mainnet moved from chain id `7771` to **`7773`** with a new genesis. `7771` is closed at block 627,002. A voter set to `7771` can no longer join; use this version.

## Why QMC Exists

1. **Zero Elliptic-Curve Cryptography on Layer 1:** Bitcoin, Ethereum, and Solana depend on `secp256k1` / `ed25519`, which Shor's algorithm targets. QMC Mainnet (`7773`) and Testnet (`7772`) contain zero elliptic-curve keys on L1.
2. **No Single-Algorithm Gambling (Dual-Family Crypto-Agility):** Rather than betting solely on lattice assumptions, QMC supports **7 selectable signature suites — 5 NIST FIPS 204/205 standards (`ML-DSA-44/65/87`, zero-lattice `SLH-DSA-128s/128f`) + 2 fail-closed `DUAL-PQC` hybrids (`dual-s`, `dual`)** requiring *both* families to pass simultaneously.
3. **Browser-Only Key Custody:** Keys are generated and signed in the browser (`client/qmc-crypto.js`) and never sent to any server (`secret_left_device: false`). Addresses keep a unified format across all suites: `SHA-256(public_key)[:40]`.
4. **Explicit Separation of Cryptography vs. Spectral Fingerprints:** 100% of spend security comes from NIST FIPS 204/205 signatures. Riemann GUE spectral commitments (`riemann_spectral.py`) are strictly a secondary, deterministic block/receipt integrity fingerprint — never a substitute for signatures.

---

## Live Signature Suites & Byte-Weighted Witness Fees

Witness fees (`quantum_blockchain/fees.py`, enforced fail-closed in `chain.py`) charge **`0.001 QWD`** for witnesses up to `4,000` bytes plus **`10^-6 QWD/byte`** above `4,000` bytes so larger hash-based signatures cannot spam blocks while standard transfers remain inexpensive:

| Suite ID | Standard & Assumption | Public Key / Signature Size | Est. TX Fee |
| --- | --- | --- | --- |
| `dilithium` / `ml-dsa-44` | NIST FIPS 204 Level 2 (Module-LWE lattice) | 1,312 B / 2,420 B | `0.001000 QWD` |
| `ml-dsa-65` | NIST FIPS 204 Level 3 (Module-LWE lattice) | 1,952 B / 3,309 B | `0.002261 QWD` |
| `ml-dsa-87` | NIST FIPS 204 Level 5 (CNSA 2.0 lattice) | 2,592 B / 4,627 B | `0.004219 QWD` |
| `slh-dsa-128s` | **NIST FIPS 205 Small (Pure SHA-256, zero lattice)** | 32 B / 7,856 B | `0.004888 QWD` |
| `slh-dsa` (`128f`) | **NIST FIPS 205 Fast (Pure SHA-256, zero lattice)** | 32 B / 17,088 B | `0.014120 QWD` |
| `dual-s` | **Fail-Closed Hybrid (`ML-DSA-44 + SLH-DSA-128s`)** | 1,344 B / 10,276 B | `0.008620 QWD` |
| `dual` | **Fail-Closed Hybrid (`ML-DSA-44 + SLH-DSA-128f`)** | 1,344 B / 19,508 B | `0.017852 QWD` |

---

## Current Protocol Boundaries & Disclosures

We track protocol maturity publicly in code and on the Explorer Scorecard:

| Dimension | Current State | Link / Verification |
| --- | --- | --- |
| **L1 Spend Signatures** | All 7 FIPS 204/205 + `DUAL-PQC` suites live on Mainnet (`7773`) & Testnet (`7772`) | `quantum_chain/pqc.py`, `client/qmc-crypto.js`, `quantum_blockchain/fees.py` |
| **Zero-ECC EVM & Solidity** | Live Cancun EVM with `eth_*` JSON-RPC (`15M` gas limit, `eth_getBlockReceipts`, Blockscout at [scan.wead.live](https://scan.wead.live)); classical `secp256k1` raw TXs rejected (`-32003`); `0x01 ecrecover` + ECC precompiles revert fail-closed (internal `QMC_ZERO_ECC_DISABLED` -> `PrecompileError`); PQC precompiles `0x0771–0x0773` | [docs/evm-quickstart.md](docs/evm-quickstart.md), `sdk/qmc_evm_envelope.py`, `contracts/evm/` |
| **Code Audit** | Internal review only (open-core); no third-party external audit yet — staged for independent review prior to building a concrete `IPQCVerifier` and deploying `QWDQuantumVault.sol` | See `SECURITY.md` |
| **Genesis / Treasury Reserve** | ~99.99% (~8.099B) of the fixed 8.1B QWD supply is currently held in the WeAD treasury wallet `6b9d825b…22e8` as unallocated genesis/treasury reserve pending public distribution | `https://wead.live/quantum-blockchain` |
| **Validators & Consensus** | 4 WeAD validator processes currently running on one AWS host (3-of-4 multi-PQC quorum, P2P v2 anti-replay handshake, voter proposal seal + authoritative/pinned validator-set verification; no leader rotation or fork choice yet; `non_wead_operators: 0`, 1 external seat reserved) | `Dockerfile.voter`, `run_qchain_voter.py`, `quantum_blockchain/p2p/auth.py` |
| **Spectral Engine** | Deterministic CPU spectral checks (`spectral-cpu`, active simulator block label `quantum-sim`, KS verdict informational); **`hardware_poq: false`** | `riemann_spectral.py`, `https://wead.live/api/quantum/spectral/hardware-epoch` |
| **Soneium Bridge & Testnet Quantum Vault** | Wrapped `QWD` on Soneium (`1868`) is classical EVM `secp256k1` liquidity controlled by a single classical ECDSA owner key (relayer currently paused; 2 QWD wrapped). The Soneium bridge is closed on the current network. No date is set for reopening. A stateless NIST FIPS 205 `SLH-DSA-SHA2-128s` on-chain EVM verifier (`SlhDsaSha2_128sVerifier.sol`, `~1.1M` gas/sig, cross-checked against NIST ACVP-validated implementations) + hardened multi-asset `QMCQuantumVault.sol` (no ECDSA withdrawal path, fail-closed `dailyCap`) are deployed and verified on **QMC Testnet (`7772`)** (`0x5499…e839` / `0x6a18…7173`), alongside a staged SQLite-persisted relayer policy library (`multichain_relayer.py`, not yet wired to a live daemon). Mainnet & Soneium remain untouched pending external audit | [docs/quantum-vault-multichain.md](docs/quantum-vault-multichain.md), `contracts/evm/SlhDsaSha2_128sVerifier.sol`, `contracts/evm/QMCQuantumVault.sol`, `quantum_blockchain/multichain_relayer.py` |

---

## Repository Structure

> The voter kit (`run_qchain_voter.py`, `config.py`, `networks.py`, `consensus.py`, `models.py`) is the version running on Mainnet `7773`. `chain.py`, `db.py`, `producer.py`, `staking.py`, `bridge.py`, `genesis.py` and `p2p/node.py` are the reference from the `7771` network; the current ledger rules are part of the production engine and are not published here.

```text
quantum-matrix-chain/
├── client/qmc-crypto.js                      # In-browser 7-suite signer + Type 0x71 EVM RLP encoder
├── sdk/qmc_evm_envelope.py                   # Standalone EIP-2718 Type 0x71 PQC EVM envelope SDK
├── tools/qmc_signer_proxy.py                 # Local Zero-ECC JSON-RPC proxy for Foundry/Hardhat/Remix
├── contracts/evm/                            # IQMCPrecompiles.sol (0x0771-0x0773), QMC20.sol, QMCMultisig.sol
├── docs/evm-quickstart.md                    # Solidity / Foundry / Hardhat deployment guide
├── quantum_chain/pqc.py                      # Node-side 7-suite PQC engine (pqcrypto + SLH-DSA)
├── quantum_blockchain/
│   ├── chain.py, consensus.py, producer.py   # Zero-ECC L1 state transition & multi-PQC quorum voting
│   ├── fees.py                               # Byte-weighted witness anti-spam fee rules
│   ├── bridge.py, vm/                        # Soneium lock-and-mint state & lightweight QWD-20 VM
│   ├── p2p/                                  # Multi-PQC authenticated WebSocket P2P relay & sync
│   └── contracts/QWDQuantumVault.sol         # Staged post-quantum custody vault for Soneium (pre-audit)
├── quantum_provenance.py                     # SLH-DSA-128s + deterministic GUE provenance receipts (qmc-receipt-v1)
├── riemann_spectral.py                       # Recomputable GUE Wigner spectral binder
├── spectral_extract.py                       # Deterministic C_s -> K(t) spectral extraction & seal verifier
├── spectral_epochs.py, spectral_windows.py   # Epoch classification rules & public epsilon window verifier
├── qsm_header.py                             # Canonical 4x4 QSM epoch header matrix encoder & ML-DSA-44 verifier
├── run_qchain_voter.py                       # Multi-PQC external validator CLI
├── Dockerfile.voter & docs/running-a-node.md # External validator Docker quickstart
├── tests/test_qmc_verifier.py                # Automated pytest suite (all 7 PQC suites + live block checks)
├── tests/test_reported_issues.py             # Regression tests for reported issues (reference chain + signer proxy)
└── SECURITY.md                               # Audit status, GUE separation, & disclosure policy
```

---

## Run an External Multi-PQC Validator

See [docs/running-a-node.md](docs/running-a-node.md) for complete setup instructions. Quick start:

```bash
python3 run_qchain_voter.py --init-key --suite slh-dsa-128s
docker build -f Dockerfile.voter -t qmc-voter .
```

**Processor note:** block seals are floating-point results that must match exactly. Use the pinned `numpy==2.4.2` and a processor with AVX-512 (as the WeAD validators do). On a processor without AVX-512 the last digit can differ, and the voter then refuses about 2 % of valid blocks.

Peer over `wss://wead.live/p2p` (Mainnet `7773`) or test freely first on `wss://wead.live/p2p-testnet` (Testnet `7772`).

---

## Verify Live Mainnet Blocks & Run Tests

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-voter.txt pytest

# Verify all 7 PQC suites locally + verify latest live Mainnet (7773) block seals & QSM header
QMC_LIVE_TEST=1 pytest -v
```
