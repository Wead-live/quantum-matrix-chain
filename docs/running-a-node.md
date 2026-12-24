# Running a QMC Validator / Voter Node

The QMC node pack runs an external **crypto-agile PQC voter** supporting NIST FIPS 204 (`ML-DSA-44/65/87`), pure hash-based NIST FIPS 205 (`SLH-DSA-SHA2-128s` / `128f`), and hybrid `DUAL-PQC` (`dual-s` / `dual`).

> **Honesty note:** Mainnet consensus currently runs 4 WeAD validators on one AWS host (3-of-4 quorum, `non_wead_operators: 0`, one open external seat; no leader rotation or fork choice yet). Peers authenticate with **P2P handshake v2** (multi-PQC signature over fresh timestamp + 128-bit anti-replay nonce), and `run_qchain_voter.py` independently verifies block hash, deterministic spectral/extraction binds, authoritative/pinned staked validator membership (never trusting proposal-supplied validator lists), and the QSM header ML-DSA-44 signature before signing votes (`QCHAIN_VOTER_REQUIRE_SEALS=1`). Installing this pack connects your node over `wss://wead.live/p2p` (Mainnet `7773`) or `wss://wead.live/p2p-testnet` (Testnet `7772`); validator activation requires staking `10,000 QWD` and operator approval (`POST /api/qchain/operators/apply`).

> **Processor note:** block seals are floating-point results that must match exactly. Use the pinned `numpy==2.4.2` and a processor with AVX-512 (as the WeAD validators do). On a processor without AVX-512 the last digit can differ, and the voter then refuses about 2 % of valid blocks.

## 1. Download & Unpack
```bash
curl -sSL -o qmc-node-pack.tgz https://wead.live/api/qchain/node-pack.tgz
mkdir -p qmc-node-pack && tar -xzf qmc-node-pack.tgz -C qmc-node-pack
cd qmc-node-pack
```

## 2. Generate a Post-Quantum Validator Key (`dual-s` recommended)
```bash
python3 -m venv venv && source venv/bin/activate
pip install -r requirements-voter.txt
python3 run_qchain_voter.py --init-key --suite dual-s --out ./voter_wallet.json
```

## 3a. Run via Docker (1 command)
```bash
docker build -f Dockerfile.voter -t qmc-voter .
docker run -d --name qmc-voter --restart unless-stopped \
  -v $(pwd)/voter_wallet.json:/opt/qmc-voter/voter_wallet.json:ro \
  -e QCHAIN_VOTER_WALLET_FILE=/opt/qmc-voter/voter_wallet.json \
  -e QCHAIN_P2P_BOOTSTRAP=wss://wead.live/p2p-testnet \
  -e QCHAIN_VERIFY_HEAD_URL=https://wead.live/api/qchain-testnet/block/latest \
  -e QCHAIN_ID=7772 -e QCHAIN_NETWORK_NAME=testnet \
  qmc-voter
```

For **Mainnet (7773)**, set:
- `QCHAIN_P2P_BOOTSTRAP=wss://wead.live/p2p`
- `QCHAIN_VERIFY_HEAD_URL=https://wead.live/api/qchain/block/latest`
- `QCHAIN_ID=7773` / `QCHAIN_NETWORK_NAME=mainnet`
- **Recommended (trust-minimized validator pinning):** pass `-e QCHAIN_VALIDATOR_SET=<comma-separated-40-hex-addresses>` so your voter verifies proposers and `qsm_header.validators` against your own locally pinned allowlist rather than querying the proposer's `/api/qchain/validators` endpoint (proposals' own validator lists are never trusted).
