# Quantum Matrix Chain (QMC) — Public Post-Quantum Verifier & Node Pack

**Zero-ECC Layer 1 post-quantum verifier, 7-suite (`5 NIST FIPS 204/205 + 2 DUAL-PQC` hybrid) consensus node, client-side browser signer, provenance receipt verifier, and staged Soneium vault contract.**

- **Live Explorer & Security Scorecard:** https://wead.live/quantum-blockchain
- **60-Second Testnet Web Wallet (10,000 QWD Faucet):** https://wead.live/qmc-wallet?network=testnet
- **Docs & Developer Portal:** https://wead.live/qmc-docs | https://wead.live/qmc-developers
- **White Paper & Security Policy:** https://wead.live/qmc-white-paper | https://wead.live/security#qmc-pqc

---

## Why QMC Exists

1. **Zero Elliptic-Curve Cryptography on Layer 1:** Bitcoin, Ethereum, and Solana depend on `secp256k1` / `ed25519`, which Shor's algorithm targets. QMC Mainnet (`7771`) and Testnet (`7772`) contain zero elliptic-curve keys on L1.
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

## Radical Technical Honesty Boundaries

We track protocol maturity publicly in code and on the Explorer Scorecard:

| Dimension | Current State | Link / Verification |
| --- | --- | --- |
| **L1 Spend Signatures** | All 7 FIPS 204/205 + `DUAL-PQC` suites live on Mainnet (`7771`) & Testnet (`7772`) | `quantum_chain/pqc.py`, `client/qmc-crypto.js`, `quantum_blockchain/fees.py` |
| **Code Audit** | Self-audited open source for community review; formal third-party audit planned before `QWDQuantumVault.sol` deployment | See `SECURITY.md` |
| **Genesis / Treasury Reserve** | ~99.98% (~8.099B) of the fixed 8.1B QWD supply is currently held on primary WeAD genesis validator `57bdc478…e089` as unallocated genesis/treasury reserve pending public distribution | `https://wead.live/quantum-blockchain` |
| **Validators** | 4 WeAD validator processes running (`non_wead_operators: 0`); external Docker voter kit open | `Dockerfile.voter`, `run_qchain_voter.py` |
| **Spectral Engine** | Deterministic CPU spectral checks (`spectral-cpu`, legacy block tag `quantum-sim`); **`hardware_poq: false`** | `riemann_spectral.py`, `https://wead.live/api/quantum/spectral/hardware-epoch` |
| **Soneium Bridge** | Wrapped `QWD` on Soneium (`1868`) is classical EVM `secp256k1` liquidity until `QWDQuantumVault.sol` is audited & deployed | `quantum_blockchain/contracts/QWDQuantumVault.sol` |

---

## Repository Structure

```text
quantum-matrix-chain/
├── client/qmc-crypto.js                      # In-browser 7-suite signer & verifier (@noble/post-quantum)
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
└── SECURITY.md                               # Audit status, GUE separation, & disclosure policy
```

---

## Run an External Multi-PQC Validator

See [docs/running-a-node.md](docs/running-a-node.md) for complete setup instructions. Quick start:

```bash
python3 run_qchain_voter.py --init-key --suite slh-dsa-128s
docker build -f Dockerfile.voter -t qmc-voter .
```

Peer over `wss://wead.live/p2p` (Mainnet `7771`) or test freely first on `wss://wead.live/p2p-testnet` (Testnet `7772`).

---

## Verify Live Mainnet Blocks & Run Tests

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-voter.txt pytest

# Verify all 7 PQC suites locally + verify latest live Mainnet (7771) block seals & QSM header
QMC_LIVE_TEST=1 pytest -v
```
