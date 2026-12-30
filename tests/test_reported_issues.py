"""Regression tests for reported issues in the reference chain code and the signer proxy.

Everything runs on a throwaway chain in a temp folder, with new wallets and no network.
"""
from __future__ import annotations

import json
import os
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from quantum_blockchain import db  # noqa: E402
from quantum_blockchain.chain import QuantumChain  # noqa: E402
from quantum_blockchain.fees import calculate_fee, estimate_gas  # noqa: E402
from quantum_blockchain.genesis import create_genesis_block  # noqa: E402
from quantum_blockchain.mempool import Mempool  # noqa: E402
from quantum_blockchain.models import Account, Transaction, compute_tx_id  # noqa: E402
from quantum_blockchain.producer import BlockProducer  # noqa: E402
from quantum_blockchain.staking import UNSTAKE_COOLDOWN_BLOCKS  # noqa: E402
from quantum_blockchain.vm.standards import QWD20Standard  # noqa: E402
from quantum_blockchain.wallet import create_wallet, sign_transaction  # noqa: E402
from tools.qmc_signer_proxy import start_proxy_server  # noqa: E402

SYSTEM, ALICE, BOB = create_wallet(), create_wallet(), create_wallet()
SUPPLY = 8_100_000_000.0


class Net:
    """One staked block producer. Its blocks go through validate_block and apply_block."""

    def __init__(self):
        db.init_db()
        self.mempool = Mempool()
        self.chain = QuantumChain(self.mempool)
        self.chain.set_authorized_minters([SYSTEM["address"]])
        db.create_or_update_account(Account(SYSTEM["address"], 0.0, 0, SYSTEM["public_key"], True, 0.0))
        self.chain.apply_block(create_genesis_block(SYSTEM))
        ok, msg = self.chain.staking.stake(SYSTEM["address"], 10_000)
        assert ok, msg
        self.producer = BlockProducer(self.chain, self.mempool, SYSTEM)
        for wallet in (ALICE, BOB):
            self.include(SYSTEM, recipient=wallet["address"], value=30_000.0)

    def tx(self, wallet, tx_type="transfer", recipient=None, value=0.0, data="", nonce=None, **extra):
        account = db.get_account(wallet["address"])
        tx = Transaction("", wallet["address"], recipient or wallet["address"], value, data, round(time.time(), 6),
                         account.nonce if nonce is None else nonce, wallet["public_key"], "", tx_type,
                         chain_id=self.chain.config.chain_id)
        tx.gas_limit, tx.fee = estimate_gas(tx), calculate_fee(tx)
        for key, val in extra.items():
            setattr(tx, key, val)
        tx.tx_id = compute_tx_id(tx.sender, tx.recipient, tx.value, tx.data, tx.timestamp, tx.nonce,
                                 gas_limit=tx.gas_limit, gas_price=tx.gas_price, chain_id=tx.chain_id, tx_type=tx.tx_type)
        tx.signature = sign_transaction(tx.tx_id, wallet)
        return tx

    def produce(self):
        before = db.get_latest_block().height
        for _turn in range(100):  # another staked address may be selected; it runs no producer here
            self.producer._produce_block()
            block = db.get_latest_block()
            if block.height == before + 1:
                return block
        raise AssertionError("no block was produced")

    def include(self, *args, **kw):
        tx = self.tx(*args, **kw)
        ok, msg = self.chain.submit_transaction(tx)
        assert ok, msg
        assert tx.tx_id in [t.tx_id for t in self.produce().transactions]
        return tx

    def refused(self, *args, **kw):
        ok, msg = self.chain.submit_transaction(self.tx(*args, **kw))
        assert not ok
        return msg


def balance(wallet):
    return db.get_account(wallet["address"]).balance


def total():
    conn = db._get_conn()
    accounts = conn.execute("SELECT SUM(balance) FROM accounts").fetchone()[0]
    stakes = conn.execute("SELECT SUM(amount) FROM stakes").fetchone()[0]
    return round(accounts + stakes, 4)


@pytest.fixture
def net(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    for key in [k for k in os.environ if k.startswith(("QCHAIN", "QMC"))]:
        monkeypatch.delenv(key)
    monkeypatch.setenv("QCHAIN_DB", str(tmp_path / "test.db"))
    monkeypatch.setenv("QCHAIN_WUKONG_INTERVAL", "0")
    monkeypatch.setenv("QCHAIN_TOTAL_SUPPLY", str(int(SUPPLY)))
    network = Net()
    assert total() == SUPPLY
    return network


# --- one account on both sides of a transaction ---------------------------------

def test_transfer_to_self_costs_only_the_fee_and_cannot_be_replayed(net):
    before = db.get_account(ALICE["address"])
    tx = net.include(ALICE, value=20_000.0)
    after = db.get_account(ALICE["address"])
    assert after.balance == round(before.balance - tx.fee, 6)
    assert after.nonce == before.nonce + 1
    assert net.chain.submit_transaction(tx) == (False, "Invalid sender nonce")
    assert total() == SUPPLY


@pytest.mark.parametrize("tx_type,value,data", [
    ("data", 5.0, "note"),
    ("stake", 10_000.0, ""),
    ("deploy_contract", 0.0, json.dumps({"standard": "qwd20", "args": {"name": "T", "symbol": "T", "total_supply": 1}})),
])
def test_other_types_addressed_to_self_keep_debit_and_nonce(net, tx_type, value, data):
    before = db.get_account(ALICE["address"])
    tx = net.include(ALICE, tx_type, value=value, data=data)
    after = db.get_account(ALICE["address"])
    moved = value if tx_type == "stake" else 0.0
    assert after.balance == round(before.balance - moved - tx.fee, 6)
    assert after.nonce == before.nonce + 1
    assert total() == SUPPLY


# --- stake and unstake ----------------------------------------------------------

def test_unstake_pays_its_fee_and_the_principal_can_be_claimed(net):
    start = balance(ALICE)
    stake = net.include(ALICE, "stake", value=10_000.0)
    unstake = net.include(ALICE, "unstake", data="x" * 5_000)
    assert unstake.fee > 0.05
    assert balance(ALICE) == round(start - 10_000 - stake.fee - unstake.fee, 6)
    assert total() == SUPPLY

    record = db.get_stake(ALICE["address"])
    assert record["status"] == "cooldown"
    assert record["unstake_available_at"] == db.get_latest_block().height + UNSTAKE_COOLDOWN_BLOCKS
    assert net.chain.staking.claim_unstaked(ALICE["address"]) == (False, "Cooldown not finished")
    db.upsert_stake(ALICE["address"], record["amount"], "cooldown", record["staked_at"], db.get_latest_block().height)
    assert net.chain.staking.claim_unstaked(ALICE["address"])[0]
    assert balance(ALICE) == round(start - stake.fee - unstake.fee, 6)
    assert total() == SUPPLY


def test_unstake_needs_a_balance_for_the_fee(net):
    net.include(ALICE, "stake", value=10_000.0)
    account = db.get_account(ALICE["address"])
    account.balance = 0.0
    db.create_or_update_account(account)
    assert net.refused(ALICE, "unstake", data="x" * 5_000) == "Insufficient balance for fee"


def test_stake_rules(net):
    assert net.refused(BOB, "unstake") == "No active stake"
    assert "Minimum stake" in net.refused(ALICE, "stake", value=1.0)
    net.include(ALICE, "stake", value=10_000.0)
    assert net.refused(ALICE, "stake", value=10_000.0) == "Existing stake must be claimed first"


def test_one_stake_change_per_address_and_block(net):
    first = net.tx(ALICE, "stake", value=10_000.0)
    second = net.tx(ALICE, "stake", value=10_000.0, nonce=first.nonce + 1)
    assert net.chain.submit_transaction(first)[0]
    assert net.chain.submit_transaction(second) == (False, "Stake change already pending")
    assert net.chain.select_block_transactions([first, second]) == ([first], [second.tx_id])


# --- block fees and amounts -----------------------------------------------------

def test_block_must_pay_exactly_the_fees_of_its_transactions(net, monkeypatch):
    tx = net.tx(ALICE, recipient=BOB["address"], value=1.0)
    assert net.chain.submit_transaction(tx)[0]
    seen = []
    real = net.chain.validate_block

    def inflated(block, previous):
        block.total_fees = round(block.total_fees + 5, 6)
        # Signatures and hashes are tested elsewhere. Here only the fee rule may object.
        monkeypatch.setattr("quantum_blockchain.chain.compute_block_hash", lambda **_kw: block.hash)
        seen.append(real(block, previous))
        return seen[-1]
    monkeypatch.setattr(net.chain, "validate_block", inflated)
    height = db.get_latest_block().height
    net.producer._produce_block()
    assert seen == [(False, "Block fees do not match its transactions")]
    assert db.get_latest_block().height == height


@pytest.mark.parametrize("extra", [0.000001, 0.01, 0.05])
def test_a_fee_raised_after_signing_is_not_charged(net, extra):
    """The fee is outside the signature, so whoever passes a transaction on can change it."""
    tx = net.tx(ALICE, recipient=BOB["address"], value=1.0)
    due, before = tx.fee, balance(ALICE)
    tx.fee = round(due + extra, 6)
    assert net.chain.submit_transaction(tx) == (True, "Transaction added")
    block = net.produce()
    assert [t.fee for t in block.transactions if t.tx_id == tx.tx_id] == [due]
    assert round(before - balance(ALICE), 6) == round(1.0 + due, 6)
    assert total() == SUPPLY


def test_a_fee_far_from_the_calculated_fee_is_still_refused(net):
    assert net.refused(ALICE, recipient=BOB["address"], value=1.0, fee=1.0) == "Fee mismatch"
    assert net.refused(ALICE, recipient=BOB["address"], value=1.0, fee=0.0005).startswith("Insufficient witness fee")


def test_a_proposer_cannot_raise_a_fee_in_its_block(net, monkeypatch):
    tx = net.tx(ALICE, recipient=BOB["address"], value=1.0)
    assert net.chain.submit_transaction(tx)[0]
    seen = []
    real = net.chain.validate_block

    def raised(block, previous):
        for item in block.transactions:
            item.fee = round(item.fee + 0.05, 6)
        block.total_fees = round(sum(item.fee for item in block.transactions), 6)
        # Signatures and hashes are tested elsewhere. Here only the fee rule may object.
        monkeypatch.setattr("quantum_blockchain.chain.compute_block_hash", lambda **_kw: block.hash)
        seen.append(real(block, previous))
        return seen[-1]
    monkeypatch.setattr(net.chain, "validate_block", raised)
    height = db.get_latest_block().height
    net.producer._produce_block()
    assert seen == [(False, f"Invalid tx {tx.tx_id}: fee is above the calculated fee")]
    assert db.get_latest_block().height == height


@pytest.mark.parametrize("suite", ["slh-dsa-128s", "dual-s"])
def test_wallets_that_estimate_before_signing_still_work(net, suite):
    """Without a signature the estimate assumes the largest one for this key size. The sender pays for the real one."""
    wallet = create_wallet(suite)
    net.include(ALICE, recipient=wallet["address"], value=100.0)
    tx = net.include(wallet, recipient=BOB["address"], value=1.0)
    assert tx.fee == calculate_fee(tx)
    assert balance(wallet) == round(99.0 - tx.fee, 6)


@pytest.mark.parametrize("field", ["value", "fee"])
@pytest.mark.parametrize("number", [float("nan"), float("inf")])
def test_amounts_must_be_finite(net, field, number):
    assert net.refused(ALICE, recipient=BOB["address"], **{field: number}) == "Value and fee must be finite numbers"


def test_mint_cannot_carry_a_fee(net):
    assert net.refused(SYSTEM, "mint", recipient=BOB["address"], value=1.0) == "mint cannot carry a fee"


# --- one accepted transaction per sender nonce ----------------------------------

def test_simultaneous_submissions_with_one_nonce(net, monkeypatch):
    """Both pass validation before either is queued: the worst case, every time."""
    real, meet = net.chain.validate_transaction, threading.Barrier(2)

    def validate(tx, state_view=None):
        result = real(tx, state_view=state_view)
        meet.wait(10)
        return result
    monkeypatch.setattr(net.chain, "validate_transaction", validate)
    pair = [net.tx(ALICE, recipient=BOB["address"], value=v) for v in (1.0, 2.0)]
    answers = [None, None]

    def submit(i):
        answers[i] = net.chain.submit_transaction(pair[i])
    threads = [threading.Thread(target=submit, args=(i,)) for i in (0, 1)]
    [t.start() for t in threads]
    [t.join(20) for t in threads]
    assert sorted(ok for ok, _msg in answers) == [False, True]
    assert (False, "A transaction with this sender nonce is already pending") in answers
    assert net.mempool.size() == 1


# --- QWD-20 token amounts -------------------------------------------------------

CAROL, DAVE = "cc" * 20, "dd" * 20
NOT_NUMBERS = ["NaN", "Infinity", "-Infinity", "1e400", '"abc"', "null", "[]"]


def token(supply=100.0):
    return QWD20Standard(), QWD20Standard().deploy(ALICE["address"], "Token", "TKN", supply)


def call(tok, contract, caller, method, amount, **args):
    """`amount` is raw JSON text, because json.dumps is not how an attacker writes NaN."""
    fields = "".join(f'"{k}":"{v}",' for k, v in args.items())
    return tok.call(contract, caller, '{"method":"%s","args":{%s"amount":%s}}' % (method, fields, amount))


def test_token_transfer_to_self_keeps_the_balance(net):
    tok, contract = token()
    for _ in range(3):
        assert call(tok, contract, ALICE["address"], "transfer", 100, recipient=ALICE["address"])["success"]
        assert tok.balance_of(contract, ALICE["address"]) == 100.0


def test_token_transfer_from_to_the_owner_keeps_the_balance(net):
    tok, contract = token()
    owner = ALICE["address"]
    assert call(tok, contract, owner, "approve", 60, spender=CAROL)["success"]
    assert call(tok, contract, CAROL, "transfer_from", 40, owner=owner, recipient=owner)["success"]
    assert tok.balance_of(contract, owner) == 100.0
    assert tok.allowance(contract, owner, CAROL) == 20.0


def test_token_transfers_between_accounts_keep_the_total(net):
    tok, contract = token()
    owner = ALICE["address"]
    assert call(tok, contract, owner, "transfer", 10, recipient=CAROL)["success"]
    assert call(tok, contract, owner, "approve", 30, spender=CAROL)["success"]
    assert call(tok, contract, CAROL, "transfer_from", 30, owner=owner, recipient=DAVE)["success"]
    assert [tok.balance_of(contract, a) for a in (owner, CAROL, DAVE)] == [60.0, 10.0, 30.0]
    assert not call(tok, contract, CAROL, "transfer", 10.000001, recipient=DAVE)["success"]


@pytest.mark.parametrize("amount", NOT_NUMBERS)
def test_token_amount_must_be_a_finite_number(net, amount):
    tok, contract = token()
    owner = ALICE["address"]
    assert call(tok, contract, owner, "approve", 5, spender=CAROL)["success"]
    assert not call(tok, contract, CAROL, "transfer", amount, recipient=CAROL)["success"]
    assert not call(tok, contract, owner, "approve", amount, spender=CAROL)["success"]
    assert not call(tok, contract, CAROL, "transfer_from", amount, owner=owner, recipient=CAROL)["success"]
    # The second step of the reported attack: credit a clean account from an empty one.
    assert not call(tok, contract, CAROL, "transfer", 1_000_000_000, recipient=DAVE)["success"]
    assert [tok.balance_of(contract, a) for a in (owner, CAROL, DAVE)] == [100.0, 0.0, 0.0]
    assert tok.allowance(contract, owner, CAROL) == 5.0


@pytest.mark.parametrize("amount", ["-100", "-0.000001", '"-100"', "0"])
def test_token_amount_must_be_positive(net, amount):
    """A negative transfer_from used to run in reverse and take the recipient's tokens without an allowance."""
    tok, contract = token()
    victim = ALICE["address"]
    assert not call(tok, contract, CAROL, "transfer_from", amount, owner=CAROL, recipient=victim)["success"]
    assert not call(tok, contract, DAVE, "transfer_from", amount, owner=CAROL, recipient=victim)["success"]
    assert not call(tok, contract, CAROL, "transfer", amount, recipient=victim)["success"]
    assert not tok.transfer_from(contract, CAROL, CAROL, victim, json.loads(amount))["success"]
    assert [tok.balance_of(contract, a) for a in (victim, CAROL, DAVE)] == [100.0, 0.0, 0.0]


@pytest.mark.parametrize("stored", ["nan", "inf", "-inf"])
def test_a_balance_already_stored_as_nan_cannot_be_spent(net, stored):
    tok, contract = token()
    db.set_contract_state(contract, f"bal:{CAROL}", stored)
    assert tok.balance_of(contract, CAROL) == 0.0
    assert not call(tok, contract, CAROL, "transfer", 1, recipient=DAVE)["success"]


def test_token_calls_on_the_chain(net):
    """The same rules for signed transactions: refused before they are queued, and blocks keep coming."""
    deploy = net.include(ALICE, "deploy_contract",
                         data='{"args":{"name":"Token","symbol":"TKN","total_supply":100}}')
    contract = db._get_conn().execute("SELECT DISTINCT contract_address FROM contract_state").fetchall()
    assert len(contract) == 1 and deploy.tx_id
    contract = contract[0][0]

    def data(amount, to):
        return '{"method":"transfer","args":{"recipient":"%s","amount":%s}}' % (to, amount)
    where = {"recipient": contract, "contract_address": contract}
    net.include(ALICE, "call_contract", data=data(100, ALICE["address"]), **where)
    assert QWD20Standard().balance_of(contract, ALICE["address"]) == 100.0
    for amount in NOT_NUMBERS:
        assert net.refused(BOB, "call_contract", data=data(amount, BOB["address"]), **where) == "Amount must be positive"
    drain = '{"method":"transfer_from","args":{"owner":"%s","recipient":"%s","amount":-100}}' % (BOB["address"], ALICE["address"])
    assert net.refused(BOB, "call_contract", data=drain, **where) == "Amount must be positive"
    for bad in ("[]", '{"args":[]}', '{"method":"nothing"}', "not json"):
        assert net.refused(BOB, "call_contract", data=bad, **where)
    net.include(ALICE, "call_contract", data=data(1, BOB["address"]), **where)
    assert [QWD20Standard().balance_of(contract, w["address"]) for w in (ALICE, BOB)] == [99.0, 1.0]
    assert total() == SUPPLY


@pytest.mark.parametrize("supply", NOT_NUMBERS + ["-1"])
def test_token_supply_must_be_a_finite_number(net, supply):
    data = '{"args":{"name":"T","symbol":"T","total_supply":%s}}' % supply
    assert net.refused(ALICE, "deploy_contract", data=data) == "total_supply must be a number of zero or more"


@pytest.mark.parametrize("data,why", [
    ("not json", "Invalid deploy payload JSON"), ("[]", "Invalid deploy payload JSON"),
    ('{"args":[1]}', "args must be an object"), ('{"standard":"other"}', "Unsupported contract standard"),
    ('{"standard":"custom","source":[1]}', "source must be an object")])
def test_malformed_deploy_is_refused(net, data, why):
    assert net.refused(ALICE, "deploy_contract", data=data) == why


def test_a_signed_call_cannot_be_pointed_at_another_contract(net):
    """contract_address is outside the signature, so it has to match the signed recipient."""
    (tok, first), (_, second) = token(), token()
    tx = net.tx(ALICE, "call_contract", recipient=first, contract_address=first,
                data=json.dumps({"method": "transfer", "args": {"recipient": BOB["address"], "amount": 7}}))
    tx.contract_address = second
    assert net.chain.submit_transaction(tx) == (False, "contract_address must be the same as recipient")
    tx.contract_address = first
    assert net.chain.submit_transaction(tx)[0]
    net.produce()
    assert [tok.balance_of(c, BOB["address"]) for c in (first, second)] == [7.0, 0.0]


# --- signer proxy ---------------------------------------------------------------

SITE = "https://remix.ethereum.org"


@pytest.fixture
def proxy():
    """A proxy with one new wallet in front of a pretend node that records what is broadcast."""
    sent, running = [], []

    class Node(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            return

        def do_POST(self):
            call = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if call["method"] == "eth_sendRawTransaction":
                sent.append(call["params"][0])
            raw = json.dumps({"jsonrpc": "2.0", "id": call["id"], "result": "0x1e5c"}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    def serve(server):
        threading.Thread(target=server.serve_forever, daemon=True).start()
        running.append(server)
        return server
    node = serve(ThreadingHTTPServer(("127.0.0.1", 0), Node))

    def start(**kw):
        server = serve(start_proxy_server(f"http://127.0.0.1:{node.server_address[1]}", [create_wallet()], port=0, **kw))
        server.sent = sent
        return server
    yield start
    for server in running:
        server.shutdown()
        server.server_close()


SPEND = ("eth_sendTransaction", [{"to": "0x" + "ab" * 20, "value": "0x1", "gas": "0x5208", "gasPrice": "0x1", "nonce": "0x0"}])


def ask(url, method="eth_accounts", params=(), **headers):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": list(params)}).encode()
    request = urllib.request.Request(url, body, {"Content-Type": "text/plain", **headers})
    try:
        with urllib.request.urlopen(request, timeout=20) as answer:
            return answer.status, json.loads(answer.read()), answer.headers
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read()), exc.headers


def test_proxy_refuses_callers_without_the_token(proxy):
    server = proxy()
    base = server.url.rsplit("/", 1)[0]
    for url, headers in [(base, {}), (base + "/", {}), (base + "/wrong", {}), (base + "/" + server.token + "x", {}),
                         (base, {"Authorization": "Bearer wrong"}), (base, {"Authorization": server.token})]:
        for call in (("eth_accounts", ()), SPEND, ("eth_chainId", ())):
            status, answer, _ = ask(url, *call, **headers)
            assert status == 401 and "result" not in answer
    assert server.sent == []


def test_proxy_signs_for_a_caller_with_the_token(proxy):
    server = proxy()
    base = server.url.rsplit("/", 1)[0]
    status, answer, _ = ask(server.url)
    assert status == 200 and len(answer["result"]) == 1
    assert ask(server.url, *SPEND)[0] == 200
    assert ask(base, *SPEND, Authorization=f"Bearer {server.token}")[0] == 200
    assert len(server.sent) == 2


def test_proxy_refuses_web_pages_even_with_the_token(proxy):
    server = proxy()
    for origin in ("https://evil.example", "http://127.0.0.1:3000", "null", ""):
        status, answer, headers = ask(server.url, *SPEND, Origin=origin)
        assert status == 403 and "result" not in answer
        assert headers.get("Access-Control-Allow-Origin") is None
    assert server.sent == []


def test_proxy_allows_only_the_named_site_and_still_needs_the_token(proxy):
    server = proxy(allow_origins=[SITE + "/"])
    status, _, headers = ask(server.url, *SPEND, Origin=SITE)
    assert status == 200 and headers["Access-Control-Allow-Origin"] == SITE
    assert ask(server.url.rsplit("/", 1)[0], *SPEND, Origin=SITE)[0] == 401
    assert ask(server.url, *SPEND, Origin="https://remix.ethereum.org.evil.example")[0] == 403
    assert len(server.sent) == 1


@pytest.mark.parametrize("origin,status,granted", [(SITE, 204, SITE), ("https://evil.example", 403, None)])
def test_proxy_preflight(proxy, origin, status, granted):
    server = proxy(allow_origins=[SITE])
    request = urllib.request.Request(server.url, method="OPTIONS", headers={
        "Origin": origin, "Access-Control-Request-Method": "POST", "Access-Control-Request-Private-Network": "true"})
    try:
        answer = urllib.request.urlopen(request, timeout=20)
    except urllib.error.HTTPError as exc:
        answer = exc
    assert answer.status == status
    assert answer.headers.get("Access-Control-Allow-Origin") == granted
    assert answer.headers.get("Access-Control-Allow-Private-Network") == ("true" if granted else None)


def test_proxy_token_is_random_and_settings_are_checked(proxy):
    assert proxy().token != proxy().token
    assert proxy(token="a-token-of-my-own-1").url.endswith("/a-token-of-my-own-1")
    for bad in ({"token": "short"}, {"token": "has a space in the middle"}, {"allow_origins": ["*"]}, {"allow_origins": ["null"]}):
        with pytest.raises(ValueError):
            start_proxy_server("http://127.0.0.1:1", [], port=0, **bad)
