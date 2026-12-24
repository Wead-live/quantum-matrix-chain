# Security Policy & Audit Status

## Cryptographic Scope

100% of account ownership, transaction authorization, and validator quorum voting on **Quantum Matrix Chain (QMC)** relies on standardized **NIST FIPS 204** (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`) and **NIST FIPS 205** (`SLH-DSA-SHA2-128s`, `SLH-DSA-SHA2-128f`), plus fail-closed `DUAL-PQC` (`dual-s` and `dual`) accounts requiring **both** a lattice signature and a pure SHA-256 hash-based signature to pass simultaneously.

- **Zero ECC on Layer 1:** No `secp256k1` or `ed25519` keys exist on QMC Mainnet (`7773`) or Testnet (`7772`).
- **Browser-Only Key Custody:** Key generation and transaction signing execute locally in `client/qmc-crypto.js` (`@noble/post-quantum 0.7.1`) and cross-verify against `quantum_chain/pqc.py` (`pqcrypto` + `SLH-DSA==0.2.5`).
- **Strict Separation of GUE Commitments:** Deterministic Riemann GUE spectral commitments (`riemann_spectral.py`, `spectral_bind` / `qsm_bind`) are strictly secondary reproducibility and integrity fingerprints in block headers and scientific provenance receipts. They are **not** a replacement for NIST cryptographic signatures and never authorize funds.

## Current Audit & Decentralization Status

We publish current protocol boundaries openly rather than hiding early-stage limitations:

- **Code Audit Status:** Internal review only (open-core: signing, verification, voter kit, SDK, and Solidity interfaces are Apache-2.0; Rust `qmc-revm` execution bindings remain closed pending review). **No third-party external audit has been completed yet** — staged for external review prior to building a concrete `IPQCVerifier` and deploying `quantum_blockchain/contracts/QWDQuantumVault.sol` on Soneium.
- **Validator Set & Supply Honesty:** Mainnet (`7773`) currently runs 4 WeAD-operated validator processes on one AWS host (`ceil(2n/3)` = 3-of-4 multi-PQC quorum, `non_wead_operators: 0`, single producer, no leader rotation or fork choice/reorg yet), and the WeAD treasury wallet `6b9d825b…22e8` holds ~99.99% (`~8.099B`) of the fixed 8.1B QWD supply as unallocated genesis/treasury reserve pending public distribution. P2P handshake v2 enforces fresh timestamps + 128-bit anti-replay nonces, and `run_qchain_voter.py` verifies block hash, deterministic spectral/extraction binds, authoritative/pinned staked validator membership (`QCHAIN_VALIDATOR_SET` / local DB / `/validators`, never proposal-supplied lists), and QSM header signatures before signing votes. External operators are invited to run independent multi-PQC validators using `Dockerfile.voter` and `run_qchain_voter.py`.
- **Spectral Execution (`hardware_poq: false`):** Live 30-second blocks run deterministic CPU spectral verification (`spectral-cpu`; active simulator block label `quantum-sim`, GUE KS verdict informational) so external QPU queues never stall L1 finality. `hardware_poq` remains `false` unless an audited hardware epoch is anchored.
- **Soneium Bridge Boundary:** Native `QWD` on QMC (`7773`) is post-quantum protected today. Wrapped `QWD` on Soneium (Chain ID `1868`) operates as standard EVM `secp256k1` liquidity controlled by a single classical ECDSA owner key (one-way bridge, relayer currently paused) until a concrete `IPQCVerifier` is implemented and `QWDQuantumVault.sol` completes third-party audit and deployment. The Soneium bridge is closed on the current network. No date is set for reopening.

## Responsible Disclosure

If you discover a vulnerability in `quantum_blockchain/`, `quantum_chain/`, `client/qmc-crypto.js`, `quantum_provenance.py`, or `QWDQuantumVault.sol`:

- **Security Contact:** `contact@wead.live`
- **Security Policy Page:** `https://wead.live/security#qmc-pqc`
- **Live Explorer Scorecard:** `https://wead.live/quantum-blockchain`

Please include reproduction steps, affected commit/file paths, and expected vs. observed behavior. Do not exploit live Mainnet (`7773`) or user funds during research; use Testnet (`7772`) for active testing.
