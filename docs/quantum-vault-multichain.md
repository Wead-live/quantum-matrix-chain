# QMC Quantum Shield Vault & Multi-Chain Two-Way Relayer Library

This specification covers QMC's **stateless NIST FIPS 205 (`SLH-DSA-SHA2-128s`) on-chain EVM verifier**, **multi-asset `QMCQuantumVault.sol`**, and **staged SQLite-persisted `MultiChainRelayer` policy library**, designed to connect Quantum Matrix Chain (`7773` / Testnet `7772`) with EVM spoke chains (**Soneium, Base, Arbitrum, Optimism, BNB Chain, Polygon, Ethereum**).

> **Deployment Status & Security Boundaries (Read First):**
> - **Live today:** `SlhDsaSha2_128sVerifier.sol` and `QMCQuantumVault.sol` are deployed and verified on **QMC Testnet (`7772`)** (`0x5499…e839` / `0x6a18…7173`).
> - **NOT live on Mainnet:** Mainnet (`7773`) and live Soneium (`1868`) remain **unchanged** pending external security review/audit. `quantum_blockchain/multichain_relayer.py` is a **staged policy & SQLite persistence library** (not yet wired to a live mainnet daemon).
> - **What `QMCQuantumVault` protects:** Assets locked inside `QMCQuantumVault` on an EVM spoke chain have **no ECDSA withdrawal or root-rotation path**—even if a quantum attacker breaks every ECDSA key on the spoke chain (including the emergency guardian EOA), they cannot withdraw funds or install a new `pqcRoot`.
> - **Explicit limits & trust assumptions:**
>   - **External chain consensus:** Does not upgrade external L1/L2 consensus (e.g., Ethereum BLS12-381 or L2 sequencers); full Zero-ECC consensus + execution lives natively on QMC L1 (`7773`).
>   - **Multi-depositor solvency (M2):** On-chain custody across multiple depositors relies on the M-of-N PQC quorum, bounded per token by fail-closed `dailyCap`.
>   - **Timelock scope (M6):** The 48-hour timelock protects `pqcRoot` rotation only—it does not delay immediate quorum-signed releases (which are bounded by per-token `dailyCap`).
>   - **Guardian liveness boundary (M5):** On classical EVM spoke chains, the emergency `guardian` is an ECDSA address that can only `pause()` (incrementing `pauseEpoch`) or `cancelPendingPqcRoot()`. Funds stay safe, though a compromised ECDSA guardian can impact liveness until migrated.

---

## 1. Why Stateless NIST FIPS 205 (`SLH-DSA-SHA2-128s`) Instead of Stateful WOTS+/XMSS?

Stateful one-time hash trees (WOTS+/XMSS) carry operational key-reuse risk (a VM crash/snapshot rollback reusing one leaf breaks security) and sit outside QMC's 7 native suites.

[`contracts/evm/SlhDsaSha2_128sVerifier.sol`](../contracts/evm/SlhDsaSha2_128sVerifier.sol) implements **100% stateless NIST FIPS 205 `SLH-DSA-SHA2-128s` (QMC Suite #4)** directly in Solidity/Yul:
- **Zero statefulness:** Unlimited signatures per key; immune to VM snapshot or crash-recovery reuse.
- **Pure native EVM `SHA-256 (0x02)` only:** Per FIPS 205 §11.2.1 (`n=16, h=63, d=7, h'=9, a=12, k=14, lg_w=4, len=35, m=30`), `SLH-DSA-SHA2-128s` uses **exclusively `SHA-256`** (zero SHA-512, zero SHAKE, zero elliptic curves, zero trusted setup). Cross-checked against independent NIST ACVP-validated `SLH-DSA-sigVer-FIPS205` implementations (direct ACVP test messages are variable-length rather than fixed 32-byte digests, so the contract is verified against ACVP-validated reference verifiers).
- **Native QMC key reuse:** Verifies the exact same 32-byte `slh-dsa-128s` public keys (`7,856`-byte signatures) used natively by QMC wallets and validators (`quantum_chain/pqc.py`, `run_qchain_voter.py`). `QMCQuantumVault` uses **FIPS 205 Final Pure mode** (`verifyPure`: `0x00 || 0x00 || digest`) exclusively. Note (`L8`): `verifyBare` (Algorithm 20 without domain separation) remains exposed on the verifier for diagnostic parity with `quantum_chain/pqc.py`, and is never called by `QMCQuantumVault`.
- **Quorum root commitment (`pqcRoot`):** `pqcRoot = keccak256(abi.encode(uint256 threshold, bytes32[] sortedSigners))` (`MAX_SIGNERS = 20`, matching realistic 30M-gas block ceilings). Cross-chain and cross-vault replay are prevented by binding `block.chainid` and `address(this)` into every signed action digest (`QMC_VAULT_RELEASE_V2`, `QMC_VAULT_EPOCH_V2`, `QMC_VAULT_ROTATE_ROOT_V2`, `QMC_VAULT_SET_CAP_V3`, `QMC_VAULT_UNPAUSE_V3`). Note: malformed ABI encodings passed to `verifyPQCProof` revert fail-closed during `abi.decode`; well-formed invalid proofs return `false`.

---

## 2. Measured Cancun EVM Gas (`solc 0.8.28 --optimize --optimize-runs 200 --via-ir`)

Because SLH-DSA WOTS+ chain lengths depend on the message digest, verification gas varies by **~±5%** across signatures (and `claimFromEpoch` adds `+25,000` gas when crediting a fresh empty recipient address).

| Operation | Measured Gas (Cancun EVM) | Notes |
|---|---:|---|
| Deploy `SlhDsaSha2_128sVerifier.sol` | `1,022,358` | Runtime `4,484 B` (`MAX_SIGNERS = 20`) |
| Deploy `QMCQuantumVault.sol` | `2,055,541` | Runtime `8,904 B` (with initial native cap set in constructor; `2,031,608` if `0`) |
| `verifyPure` (1× FIPS 205 Pure `SLH-DSA-128s`) | `~1.10M` (`±5%`) | 7,856 B sig, ~2,100 native `SHA-256 (0x02)` calls |
| `verifyBare` (1× FIPS 205 Algorithm 20) | `~1.13M` (`±5%`) | Matches `quantum_chain/pqc.py` bare mode |
| `lockNative` / `lockERC20` | `~65.4k` / `~100.7k` | 40-hex QMC address check + monotonic `lockNonce` |
| `releaseDirect` (2-of-3 `SLH-DSA-128s`) | `~2.24M–2.42M` | Verified live on Testnet `7772`: `2,415,695` gas |
| `releaseDirect` (3-of-4 `SLH-DSA-128s`) | `~3.37M–3.38M` | Permissionless relay (zero ECDSA custody) |
| `commitEpochRoot` (3-of-4 `SLH-DSA-128s`) | `~3.36M–3.53M` | ~11.5% of a 30M Ethereum block; amortizes across N user claims |
| `claimFromEpoch` (per-user Merkle claim) | `~97.8k–123.6k` | `+25k` for fresh recipient account |
| `executePqcRootUpdate` (after 48h timelock) | `32,416` | Scheduled only by PQC quorum (`schedulePqcRoot`) |

---

## 3. Hardening in `QMCQuantumVault.sol` & `multichain_relayer.py`

1. **Fail-Closed `dailyCap` (M1):** `dailyCap == 0` means **CLOSED** (outflows revert until a positive cap is configured in the constructor or via PQC-signed `setDailyCapWithPQC`). Fixed 24h windows allow up to 2× `dailyCap` across a window boundary (L2)—configure caps conservatively.
2. **Monotonic `capNonce[token]` (L3):** `setDailyCapWithPQC` requires `nonce == capNonce[token] + 1`, preventing out-of-order replay of stale signed cap updates. *(Ops note: strict ordering means a signed-but-unsubmitted nonce `N` blocks `N+1` until `N` is submitted or superseded.)*
3. **`pauseEpoch`-Bound Unpausing (M5):** `pause()` increments `pauseEpoch`, and `unpauseWithPQC` binds `expectedPauseEpoch == pauseEpoch` into both digest and nullifier so unused unpause proofs cannot be replayed on future pauses.
4. **Codeless ERC-20 Protection (L1):** `lockERC20`, `releaseDirect`, `commitEpochRoot`, `setDailyCapWithPQC`, and all ERC-20 helpers enforce `token.code.length > 0` so mis-signed payouts to codeless addresses revert instead of burning nullifiers.
5. **Relayer Policy & SQLite Persistence Library (`quantum_blockchain/multichain_relayer.py`):**
   - **H1 / N6:** Strict per-chain `TokenRoute` allowlist with exact integer `decimals`, origin-aware invariants (`origin="qmc"` return escrow vs `origin="spoke"` wrapped mint backing), per-`(chain, token)` isolation, `log_emitter == vault_contract`, `LockedToQMC` event topic validation, and full `(event, route, amount_raw)` passed to callbacks.
   - **H2 / N5:** Durable SQLite WAL persistence (`SqliteEscrowLedger`) using exact integer raw units (`TEXT` arbitrary precision, zero float drift, `ROUND_FLOOR` display formatting).
   - **N1 / N2 / N3 / N4 / R1–R5:** Never deletes replay keys on ambiguous failures (exceptions, timeouts, `None`/malformed returns -> locked as `submit_unknown`); `reconcile_pending_returns()` enforces a minimum grace-period age (`min_reconcile_age_sec = 300s`) before accepting `confirmed_absent` (and production daemons must pair with an on-chain QMC `proof_id` nullifier); outbound relays reserve upfront before calling `spoke_release_callback` (checking spoke-origin backing before send, zero duplicate submits while `pending_confirmation`, marking reverted `receipt_status == 0` as `reverted`, and validating finalized emitter/amount via `VerifiedSpokeReceipt`); window-aware rollback (`window_start` matched) prevents cross-window daily-cap corruption.
   - **M4:** Enforces `finalized_block` bounds (`require_finalized_tag=True`), `min_confirmations`, and canonical `block_hash` re-verification against RPC (note: L2 block counts alone do not equal L1 Ethereum finality—wait for L1-finalized tag on L2 rollups).

---

## 4. Live QMC Testnet (`7772`) Verification (`https://wead.live/rpc-testnet`)

Hardened contracts deployed and verified end-to-end on **QMC Testnet (`7772`)** (also exercised live in GitHub Actions CI via `test_live_testnet_7772_solidity_fips205_verifier_and_vault`):

- **`SlhDsaSha2_128sVerifier` (`MAX_SIGNERS = 20`):** `0x549969bf03a1f0e309de2760bb6b3b00f794e839` (Block `#346,410`, gas `1,022,358`, tx `0x8df2e9c2db5300d4a1274db3beaf17b2c441f52270163bd00d5f975e796d8749`)
- **`QMCQuantumVault` (2-of-3 `SLH-DSA-128s`, `initialNativeDailyCap = 100 QWD`):** `0x6a1869c50afb13b416c4f29ddb1979dc7d1f7173` (Block `#346,411`, gas `2,055,541`, tx `0x77164c643f38a1b679a8b86e12ac648285fedd6e202d4f856769ada2d2852a7a`, `pqcRoot = 0x3bb681c1c35cc5e6a6b48bcf329fa74cc83f9108aefc3efb5c8a62766d247459`)
- **Live `lockNative(2 QWD)`:** Block `#346,412`, gas `65,367`, tx `0x1bf7f24189fac9a462dd7cfe1c622d467d6c22030148b5f75980b2ab2ad6a17c`
- **Live `releaseDirect(1 QWD, 2-of-3 stateless FIPS 205)`:** Block `#346,413`, gas `2,415,695`, tx `0xa8228a789ffb42ff1bffcca82a7915b221dcfb7e13c018729d8afc4e7fb7a0f9` → recipient `0x063faaded032c85fb2847ba6557db06188aa5bde` credited `1.0 QWD`.

---

## 5. Files

- [`contracts/evm/SlhDsaSha2_128sVerifier.sol`](../contracts/evm/SlhDsaSha2_128sVerifier.sol) — Stateless NIST FIPS 205 `SLH-DSA-SHA2-128s` `IPQCVerifier`
- [`contracts/evm/QMCQuantumVault.sol`](../contracts/evm/QMCQuantumVault.sol) — Hardened multi-chain, multi-asset Quantum Shield Vault
- [`sdk/qmc_bridge_prover.py`](../sdk/qmc_bridge_prover.py) — Python FIPS 205 quorum prover (redacted `secret_key` repr), digest builders & sorted Merkle tree builder
- [`quantum_blockchain/multichain_relayer.py`](../quantum_blockchain/multichain_relayer.py) — Staged two-way multi-chain relayer policy & SQLite WAL persistence library (not yet wired to a live mainnet daemon)
