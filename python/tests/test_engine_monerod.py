# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import hashlib
import json
import os
import socket
import sqlite3
import ssl
import subprocess
import time
import urllib.request

import pytest

from mbsx_engine import EngineError, XmrEngine

BIN_DIR = os.environ.get("MONERO_BIN_DIR", "")
pytestmark = pytest.mark.skipif(not BIN_DIR, reason="MONERO_BIN_DIR is not set")

MINER_ADDRESS = "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A"
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
B58_BLOCK_SIZES = [0, 2, 3, 5, 6, 7, 9, 10, 11]


def b58decode(text: str) -> bytes:
    out = b""
    for i in range(0, len(text), 11):
        block = text[i : i + 11]
        num = 0
        for c in block:
            num = num * 58 + B58.index(c)
        out += num.to_bytes(B58_BLOCK_SIZES.index(len(block)), "big")
    return out


def spendPubkey(address: str) -> bytes:
    return b58decode(address)[1:33]


def freePorts(n: int) -> list[int]:
    # Held open together: a port closed at once can come back from the next bind
    socks = [socket.socket() for _ in range(n)]
    try:
        for s in socks:
            s.bind(("127.0.0.1", 0))
        return [s.getsockname()[1] for s in socks]
    finally:
        for s in socks:
            s.close()


def rpc(port: int, method: str, params: dict | None = None):
    body = json.dumps(
        {"jsonrpc": "2.0", "id": "0", "method": method, "params": params or {}}
    ).encode()
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/json_rpc",
        body,
        {"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=60) as rsp:
        rv = json.loads(rsp.read())
    if "error" in rv:
        raise RuntimeError(f"{method}: {rv['error']}")
    return rv["result"]


def post(port: int, path: str, body: dict) -> dict:
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}",
        json.dumps(body).encode(),
        {"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=60) as rsp:
        return json.loads(rsp.read())


def waitFor(check, timeout: float = 60.0):
    end = time.time() + timeout
    while True:
        try:
            rv = check()
            if rv:
                return rv
        except (OSError, RuntimeError, subprocess.CalledProcessError):
            pass
        if time.time() > end:
            raise TimeoutError("timed out")
        time.sleep(0.5)


@pytest.fixture
def chain(tmp_path):
    daemon_port, wallet_port, p2p_port = freePorts(3)
    procs = [
        subprocess.Popen(
            [
                os.path.join(BIN_DIR, "monerod"),
                "--regtest",
                "--offline",
                "--fixed-difficulty=1",
                "--non-interactive",
                "--no-zmq",
                f"--data-dir={tmp_path / 'monerod'}",
                "--rpc-bind-ip=127.0.0.1",
                f"--rpc-bind-port={daemon_port}",
                f"--p2p-bind-port={p2p_port}",
            ],
            stdout=subprocess.DEVNULL,
        )
    ]
    try:
        waitFor(lambda: rpc(daemon_port, "get_info"))
        procs.append(
            subprocess.Popen(
                [
                    os.path.join(BIN_DIR, "monero-wallet-rpc"),
                    f"--daemon-address=127.0.0.1:{daemon_port}",
                    "--disable-rpc-login",
                    "--no-dns",
                    "--trusted-daemon",
                    "--allow-mismatched-daemon-version",
                    f"--rpc-bind-port={wallet_port}",
                    f"--wallet-dir={tmp_path}",
                    f"--log-file={tmp_path / 'wallet.log'}",
                ],
                stdout=subprocess.DEVNULL,
            )
        )
        waitFor(lambda: rpc(wallet_port, "get_version"))
        yield daemon_port, wallet_port
    finally:
        for proc in reversed(procs):
            proc.terminate()
            proc.wait(30)


def test_the_engine_finds_a_payment_to_a_lock(tmp_path, chain):
    daemon_port, wallet_port = chain
    rpc(wallet_port, "create_wallet", {"filename": "lock", "language": "English"})
    lock_address: str = rpc(wallet_port, "get_address")["address"]
    view_key_le = bytes.fromhex(
        rpc(wallet_port, "query_key", {"key_type": "view_key"})["key"]
    )
    rpc(wallet_port, "create_wallet", {"filename": "funder", "language": "English"})
    funder: str = rpc(wallet_port, "get_address")["address"]
    rpc(
        daemon_port,
        "generateblocks",
        {"amount_of_blocks": 100, "wallet_address": funder},
    )
    rpc(wallet_port, "refresh")

    start: int = rpc(daemon_port, "get_info")["height"]
    config = {
        "network": "regtest",
        "db_path": str(tmp_path / "xmr_engine.db"),
        "daemons": [f"http://127.0.0.1:{daemon_port}"],
    }
    engine = XmrEngine(config)
    engine.addLockWatch(b"bid", view_key_le[::-1], spendPubkey(lock_address), start)
    amount: int = 1234567890
    sent = rpc(
        wallet_port,
        "transfer",
        {"destinations": [{"amount": amount, "address": lock_address}]},
    )
    rpc(
        daemon_port, "generateblocks", {"amount_of_blocks": 1, "wallet_address": funder}
    )

    def found():
        return engine.watchOutputs(b"bid")["outputs"]

    outputs = waitFor(found)
    expect = [
        {
            "txid": sent["tx_hash"],
            "index": outputs[0]["index"],
            "height": start,
            "amount": amount,
            "unlock_time": 0,
        }
    ]
    assert outputs == expect
    engine.close()

    engine = XmrEngine(config)
    assert waitFor(found) == expect
    engine.close()


def test_the_engine_sees_payments_in_the_pool(tmp_path, chain):
    daemon_port, wallet_port = chain

    def newWallet(name: str) -> tuple[str, bytes, bytes]:
        rpc(wallet_port, "create_wallet", {"filename": name, "language": "English"})
        keys = [
            bytes.fromhex(rpc(wallet_port, "query_key", {"key_type": k})["key"])[::-1]
            for k in ("view_key", "spend_key")
        ]
        return rpc(wallet_port, "get_address")["address"], *keys

    lock_address, lock_view_key, _ = newWallet("lock")
    main_address, main_view_key, main_spend_key = newWallet("main")
    funder, _, _ = newWallet("funder")

    def mine(blocks: int) -> None:
        params = {"amount_of_blocks": blocks, "wallet_address": funder}
        rpc(daemon_port, "generateblocks", params)

    def pay(address: str, amount: int) -> str:
        rpc(wallet_port, "refresh")
        destinations = [{"amount": amount, "address": address}]
        return rpc(wallet_port, "transfer", {"destinations": destinations})["tx_hash"]

    def wallet2Balance() -> tuple[int, int]:
        rpc(wallet_port, "open_wallet", {"filename": "main"})
        rpc(wallet_port, "refresh")
        rv = rpc(wallet_port, "get_balance")
        rpc(wallet_port, "open_wallet", {"filename": "funder"})
        return rv["balance"], rv["unlocked_balance"]

    mine(100)
    start: int = rpc(daemon_port, "get_info")["height"]
    engine = XmrEngine(
        {
            "network": "regtest",
            "db_path": str(tmp_path / "xmr_engine.db"),
            "daemons": [f"http://127.0.0.1:{daemon_port}"],
        }
    )
    engine.addLockWatch(b"bid", lock_view_key, spendPubkey(lock_address), start)
    wallet = bytes.fromhex(
        engine.openWallet(main_view_key, main_spend_key, start)["wallet"]
    )

    def poolRead() -> list[dict]:
        reads: int = engine.watchPool(b"bid", refresh=True)["reads"]
        waitFor(lambda: engine.watchPool(b"bid")["reads"] > reads)
        return engine.watchPool(b"bid")["payments"]

    def engineBalance() -> tuple[int, int]:
        info = engine.walletInfo(wallet)
        return info["balance"], info["unlocked_balance"]

    assert poolRead() == []
    amount: int = 1234567890
    txid: str = pay(lock_address, amount)
    (payment,) = poolRead()
    assert (payment["txid"], payment["amount"], payment["unlock_time"]) == (
        txid,
        amount,
        0,
    )
    assert engine.watchOutputs(b"bid")["outputs"] == []
    assert engine.walletInfo(wallet)["in_pool"] == 0

    # From the pool into a block it is always in one of the two, and never in both
    mine(1)
    engine.refreshTip()
    engine.watchPool(b"bid", refresh=True)
    end = time.time() + 60
    while True:
        pooled = engine.watchPool(b"bid")["payments"]
        mined = engine.watchOutputs(b"bid")["outputs"]
        assert len(pooled) + len(mined) >= 1
        if mined:
            break
        assert time.time() < end
        time.sleep(0.05)
    assert engine.watchPool(b"bid")["payments"] == []

    # The wallet's balance counts what is in the pool as wallet2's does, its own change once
    pay(main_address, 5 * 10**12)
    poolRead()
    assert engineBalance() == wallet2Balance() == (5 * 10**12, 0)
    mine(11)
    engine.refreshTip()
    waitFor(lambda: engineBalance() == (5 * 10**12, 5 * 10**12))
    engine.walletSend(wallet, funder, 2 * 10**12)
    waitFor(lambda: rpc(daemon_port, "get_info")["tx_pool_size"] == 1)
    poolRead()
    waitFor(lambda: engineBalance() == wallet2Balance(), 20)
    assert 2 * 10**12 < engineBalance()[0] < 3 * 10**12

    # A tx dropped from the pool stops counting once the blocks after it don't have it
    mine(1)
    dropped: str = pay(lock_address, amount)
    assert [p["txid"] for p in poolRead()] == [dropped]
    post(daemon_port, "/json_rpc", {"method": "flush_txpool", "id": "0"})
    poolRead()
    mine(3)
    engine.refreshTip()
    waitFor(lambda: engine.watchPool(b"bid")["payments"] == [], 20)
    engine.close()


def test_the_engine_keeps_frozen_outputs_out(tmp_path, chain):
    daemon_port, wallet_port = chain

    def newWallet(name: str) -> tuple[str, bytes, bytes]:
        rpc(wallet_port, "create_wallet", {"filename": name, "language": "English"})
        keys = [
            bytes.fromhex(rpc(wallet_port, "query_key", {"key_type": k})["key"])[::-1]
            for k in ("view_key", "spend_key")
        ]
        return rpc(wallet_port, "get_address")["address"], *keys

    lock_address, lock_view_key, _ = newWallet("lock")
    main_address, main_view_key, main_spend_key = newWallet("main")
    funder, _, _ = newWallet("funder")

    def mine(blocks: int) -> None:
        params = {"amount_of_blocks": blocks, "wallet_address": funder}
        rpc(daemon_port, "generateblocks", params)

    mine(100)
    rpc(wallet_port, "refresh")
    start: int = rpc(daemon_port, "get_info")["height"]
    xmr: int = 10**12
    destinations = [{"amount": n * xmr, "address": main_address} for n in (1, 2, 3, 4)]
    rpc(wallet_port, "transfer", {"destinations": destinations})
    mine(11)

    config = {
        "network": "regtest",
        "db_path": str(tmp_path / "xmr_engine.db"),
        "daemons": [f"http://127.0.0.1:{daemon_port}"],
    }
    engine = XmrEngine(config)

    def openMain() -> bytes:
        opened = engine.openWallet(main_view_key, main_spend_key, start)
        return bytes.fromhex(opened["wallet"])

    def info() -> tuple[int, int, int]:
        rv = engine.walletInfo(wallet)
        return rv["balance"] // xmr, rv["unlocked_balance"] // xmr, rv["frozen"] // xmr

    wallet = openMain()
    waitFor(lambda: info() == (10, 10, 0))
    outputs = {o["amount"] // xmr: o for o in engine.walletOutputs(wallet)}
    points = {n: (o["txid"], o["index"]) for n, o in outputs.items()}

    def frozen() -> set[int]:
        rows = engine.walletOutputs(wallet)
        return {o["amount"] // xmr for o in rows if o["frozen"]}

    engine.walletFreeze(wallet, [points[3], points[4]])
    assert (info(), frozen()) == ((3, 3, 7), {3, 4})
    # All or none
    for refused in ([points[1], points[3]], [points[1], ("ab" * 32, 0)]):
        with pytest.raises(EngineError):
            engine.walletFreeze(wallet, refused)
        assert frozen() == {3, 4}

    rpc(wallet_port, "open_wallet", {"filename": "main"})
    rpc(wallet_port, "refresh")
    for n in (3, 4):
        rpc(wallet_port, "freeze", {"key_image": outputs[n]["key_image"]})
    balance = rpc(wallet_port, "get_balance")
    assert balance["balance"] == balance["unlocked_balance"] == 3 * xmr

    # Neither a proof, an estimate nor a send takes one
    with pytest.raises(EngineError, match="Insufficient funds to prove"):
        engine.walletReserveProof(wallet, 4 * xmr, "message")
    proof = engine.walletReserveProof(wallet, 3 * xmr, "message")
    assert proof["total"] == 3 * xmr
    assert engine.walletLockEstimate(wallet, xmr, 1)["max_amount"] < 3 * xmr
    with pytest.raises(EngineError, match="nsufficient"):
        engine.walletSend(wallet, funder, 4 * xmr)
    plan = engine.walletSend(wallet, funder, sweep_all=True, dry_run=True)
    assert float(plan["amount"]) < 3

    # They stay frozen over a restart, and one thawed is spendable again
    engine.close()
    engine = XmrEngine(config)
    wallet = openMain()
    waitFor(lambda: info() == (3, 3, 7))
    engine.walletFreeze(wallet, [points[4], ("ab" * 32, 0)], False)
    assert (info(), frozen()) == ((7, 7, 3), {3})

    # A lock spends the frozen output it names first, and leaves the others alone
    engine.walletFreeze(wallet, [points[4]])
    lock = {
        "key": b"bid",
        "view_key": lock_view_key,
        "spend_pubkey": spendPubkey(lock_address),
        "start_height": start,
        "amount": 2 * xmr,
    }
    with pytest.raises(EngineError, match="nsufficient"):
        engine.fundLocks(wallet, [{**lock, "amount": 5 * xmr}])
    # Spent or unknown inputs are passed over
    engine.fundLocks(wallet, [lock], inputs=[points[3], ("ab" * 32, 0)])
    with pytest.raises(EngineError, match="in a send"):
        engine.walletFreeze(wallet, [points[3]])
    waitFor(lambda: engine.lockFunding(b"bid")["state"] in ("sent", "mined"))
    left = {o["amount"] // xmr for o in engine.walletOutputs(wallet)}
    assert left == {1, 2, 4}
    assert frozen() == {4}
    mine(11)
    engine.refreshTip()
    waitFor(lambda: engine.watchOutputs(b"bid")["outputs"])
    # The 1 and 2, and the change of the 3: under 1
    waitFor(lambda: info()[1:] == (3, 4))

    # A spent output's row outlasts any reorg, then goes
    db = sqlite3.connect(tmp_path / "xmr_engine.db")

    def rows() -> set[tuple[str, int]]:
        found = db.execute("SELECT txid, txout_n FROM frozen_outputs").fetchall()
        return {(txid.hex(), n) for txid, n in found}

    assert rows() == {points[3], points[4]}
    mined: int = engine.lockFunding(b"bid")["height"]

    def mineTo(height: int) -> None:
        mine(height + 1 - rpc(daemon_port, "get_info")["height"])
        engine.refreshTip()
        waitFor(lambda: engine.status()["scanned_height"] >= height)
        time.sleep(3)

    mineTo(mined + 99)
    assert rows() == {points[3], points[4]}
    mineTo(mined + 100)
    waitFor(lambda: rows() == {points[4]})
    assert frozen() == {4}
    db.close()
    engine.close()


def test_the_engine_wallet_agrees_with_wallet2(tmp_path, chain):
    daemon_port, wallet_port = chain
    rpc(wallet_port, "create_wallet", {"filename": "main", "language": "English"})
    main_address: str = rpc(wallet_port, "get_address")["address"]
    view_key_le = bytes.fromhex(
        rpc(wallet_port, "query_key", {"key_type": "view_key"})["key"]
    )
    spend_key_le = bytes.fromhex(
        rpc(wallet_port, "query_key", {"key_type": "spend_key"})["key"]
    )
    rpc(wallet_port, "create_wallet", {"filename": "funder", "language": "English"})
    funder: str = rpc(wallet_port, "get_address")["address"]
    rpc(
        daemon_port,
        "generateblocks",
        {"amount_of_blocks": 100, "wallet_address": funder},
    )
    rpc(wallet_port, "refresh")

    start: int = rpc(daemon_port, "get_info")["height"]
    config = {
        "network": "regtest",
        "db_path": str(tmp_path / "xmr_engine.db"),
        "daemons": [f"http://127.0.0.1:{daemon_port}"],
    }
    engine = XmrEngine(config)
    opened = engine.openWallet(view_key_le[::-1], spend_key_le[::-1], start)
    assert opened["address"] == main_address
    wallet = bytes.fromhex(opened["wallet"])
    subaddress = engine.walletAddress(wallet, new_address=True)
    sent = rpc(
        wallet_port,
        "transfer",
        {
            "destinations": [
                {"amount": 1000000000000, "address": main_address},
                {"amount": 234000000000, "address": subaddress},
            ]
        },
    )
    rpc(
        daemon_port,
        "generateblocks",
        {"amount_of_blocks": 11, "wallet_address": funder},
    )
    tip: int = rpc(daemon_port, "get_info")["height"]

    def scanned():
        # The chain height spendability counts from is the daemons' agreed one, read when asked
        engine.refreshTip()
        info = engine.walletInfo(wallet)
        at_tip = info["chain_height"] >= tip - 1 and info["scanned_height"] >= tip - 1
        return info if at_tip and info["synced"] else None

    info = waitFor(scanned)
    rpc(wallet_port, "open_wallet", {"filename": "main"})
    rpc(wallet_port, "refresh")
    balance = rpc(wallet_port, "get_balance")
    assert balance["balance"] == 1234000000000
    assert info["balance"] == balance["balance"]
    assert info["unlocked_balance"] == balance["unlocked_balance"]
    transfers = rpc(wallet_port, "incoming_transfers", {"transfer_type": "available"})[
        "transfers"
    ]
    assert len(transfers) == 2
    assert {
        o["key_image"]: (
            o["txid"],
            o["amount"],
            o["subaddress"],
            o["global_index"],
            o["height"],
            o["spendable"],
        )
        for o in engine.walletOutputs(wallet)
    } == {
        t["key_image"]: (
            t["tx_hash"],
            t["amount"],
            t["subaddr_index"]["minor"],
            t["global_index"],
            t["block_height"],
            t["unlocked"],
        )
        for t in transfers
    }
    block_time: int = rpc(daemon_port, "get_block_header_by_height", {"height": start})[
        "block_header"
    ]["timestamp"]
    history = [
        {
            "txid": sent["tx_hash"],
            "amount": "1.234000000000",
            "height": start,
            "time": block_time,
        }
    ]
    assert engine.walletHistory(wallet) == history
    engine.close()

    # As a db from before block times were kept: each comes from its output's block
    db = sqlite3.connect(config["db_path"])
    db.execute("UPDATE wallet_outputs SET block_time = 0")
    db.commit()
    db.close()
    engine = XmrEngine(config)
    engine.openWallet(view_key_le[::-1], spend_key_le[::-1], start)
    assert waitFor(scanned)["balance"] == balance["balance"]
    assert waitFor(lambda: engine.walletHistory(wallet) == history)
    engine.close()


def test_the_engine_unlocks_mined_outputs_with_wallet2(tmp_path, chain):
    daemon_port, wallet_port = chain
    rpc(wallet_port, "create_wallet", {"filename": "miner", "language": "English"})
    address: str = rpc(wallet_port, "get_address")["address"]
    view_key_le = bytes.fromhex(
        rpc(wallet_port, "query_key", {"key_type": "view_key"})["key"]
    )
    spend_key_le = bytes.fromhex(
        rpc(wallet_port, "query_key", {"key_type": "spend_key"})["key"]
    )
    start: int = rpc(daemon_port, "get_info")["height"]
    engine = XmrEngine(
        {
            "network": "regtest",
            "db_path": str(tmp_path / "xmr_engine.db"),
            "daemons": [f"http://127.0.0.1:{daemon_port}"],
        }
    )
    wallet = bytes.fromhex(
        engine.openWallet(view_key_le[::-1], spend_key_le[::-1], start)["wallet"]
    )
    # A coinbase unlocks 60 blocks on, so 75 leave some of them spendable and some not
    rpc(
        daemon_port,
        "generateblocks",
        {"amount_of_blocks": 75, "wallet_address": address},
    )
    tip: int = rpc(daemon_port, "get_info")["height"]

    def scanned():
        engine.refreshTip()
        info = engine.walletInfo(wallet)
        at_tip = info["chain_height"] >= tip - 1 and info["scanned_height"] >= tip - 1
        return info if at_tip and info["synced"] else None

    info = waitFor(scanned)
    rpc(wallet_port, "refresh")
    balance = rpc(wallet_port, "get_balance")
    assert 0 < balance["unlocked_balance"] < balance["balance"]
    assert info["balance"] == balance["balance"]
    assert info["unlocked_balance"] == balance["unlocked_balance"]
    engine.close()


def test_the_engine_sweeps_a_lock_and_finds_its_spend(tmp_path, chain):
    daemon_port, wallet_port = chain
    rpc(wallet_port, "create_wallet", {"filename": "lock", "language": "English"})
    lock_address: str = rpc(wallet_port, "get_address")["address"]
    view_key = bytes.fromhex(
        rpc(wallet_port, "query_key", {"key_type": "view_key"})["key"]
    )[::-1]
    spend_key = bytes.fromhex(
        rpc(wallet_port, "query_key", {"key_type": "spend_key"})["key"]
    )[::-1]
    rpc(wallet_port, "create_wallet", {"filename": "funder", "language": "English"})
    funder: str = rpc(wallet_port, "get_address")["address"]
    rpc(
        daemon_port,
        "generateblocks",
        {"amount_of_blocks": 100, "wallet_address": funder},
    )
    rpc(wallet_port, "refresh")

    start: int = rpc(daemon_port, "get_info")["height"]
    config = {
        "network": "regtest",
        "db_path": str(tmp_path / "xmr_engine.db"),
        "daemons": [f"http://127.0.0.1:{daemon_port}"],
    }
    engine = XmrEngine(config)
    engine.addLockWatch(b"bid", view_key, spendPubkey(lock_address), start)
    amount: int = 10**12
    rpc(
        wallet_port,
        "transfer",
        {"destinations": [{"amount": amount, "address": lock_address}]},
    )
    rpc(
        daemon_port,
        "generateblocks",
        {"amount_of_blocks": 11, "wallet_address": funder},
    )
    waitFor(lambda: engine.watchOutputs(b"bid")["outputs"])

    with pytest.raises(EngineError, match="isn't the watch's"):
        engine.setLockSpendKey(b"bid", view_key)
    engine.setLockSpendKey(b"bid", spend_key)

    def started() -> bool:
        try:
            engine.startLockSweep(b"bid", funder)
        except EngineError:
            return False
        return True

    waitFor(started)
    sweep = waitFor(
        lambda: (s := engine.lockSweep(b"bid"))["state"] in ("built", "failed") and s
    )
    assert sweep["state"] == "built", sweep["error"]
    assert sweep["amount"] + sweep["fee"] == amount
    sent = post(daemon_port, "/send_raw_transaction", {"tx_as_hex": sweep["tx"]})
    assert sent["status"] == "OK", sent
    rpc(
        daemon_port,
        "generateblocks",
        {"amount_of_blocks": 25, "wallet_address": funder},
    )

    def spenders() -> list:
        return [s["txid"] for s in engine.watchOutputs(b"bid")["spends"]]

    assert waitFor(spenders, 180) == [sweep["txid"]]
    top: int = rpc(daemon_port, "get_info")["height"] - 1
    waitFor(lambda: engine.watchOutputs(b"bid")["scanned_height"] >= top, 180)
    engine.close()

    engine = XmrEngine(config)
    found = engine.watchOutputs(b"bid")
    assert found["spend_key_set"] is False
    assert found["spends"] == []
    engine.setLockSpendKey(b"bid", spend_key)
    assert waitFor(spenders, 180) == [sweep["txid"]]
    engine.close()


def newWallet(wallet_port: int, name: str) -> tuple[str, bytes, bytes]:
    """Its address, and its view and spend keys big endian."""
    rpc(wallet_port, "create_wallet", {"filename": name, "language": "English"})
    keys = [
        bytes.fromhex(rpc(wallet_port, "query_key", {"key_type": kind})["key"])[::-1]
        for kind in ("view_key", "spend_key")
    ]
    return rpc(wallet_port, "get_address")["address"], keys[0], keys[1]


def fundedEngineWallet(tmp_path, chain, amounts) -> dict:
    """An engine wallet with one unlocked 3 XMR output, and a lock per amount."""
    daemon_port, wallet_port = chain
    main_address, view_key, spend_key = newWallet(wallet_port, "main")
    locks: list = []
    for i, amount in enumerate(amounts):
        address, lock_view_key, _ = newWallet(wallet_port, f"lock{i}")
        locks.append(
            {
                "key": f"bid {i}".encode(),
                "view_key": lock_view_key,
                "spend_pubkey": spendPubkey(address),
                "amount": amount,
            }
        )
    fee_address, fee_view_key, _ = newWallet(wallet_port, "fee")
    funder = newWallet(wallet_port, "funder")[0]
    rpc(
        daemon_port,
        "generateblocks",
        {"amount_of_blocks": 100, "wallet_address": funder},
    )
    rpc(wallet_port, "refresh")
    start: int = rpc(daemon_port, "get_info")["height"]
    rpc(
        wallet_port,
        "transfer",
        {"destinations": [{"amount": 3 * 10**12, "address": main_address}]},
    )
    rpc(
        daemon_port,
        "generateblocks",
        {"amount_of_blocks": 11, "wallet_address": funder},
    )
    tip: int = rpc(daemon_port, "get_info")["height"]
    for lock in locks:
        lock["start_height"] = tip
    config = {
        "network": "regtest",
        "db_path": str(tmp_path / "xmr_engine.db"),
        "daemons": [f"http://127.0.0.1:{daemon_port}"],
    }
    engine = XmrEngine(config)
    wallet = bytes.fromhex(engine.openWallet(view_key, spend_key, start)["wallet"])

    def unlocked():
        engine.refreshTip()
        info = engine.walletInfo(wallet)
        return info["synced"] and info["unlocked_balance"] == 3 * 10**12

    waitFor(unlocked)
    return {
        "engine": engine,
        "wallet": wallet,
        "locks": locks,
        "config": config,
        "keys": (view_key, spend_key, start),
        "fee_address": fee_address,
        "fee_view_key": fee_view_key,
        "funder": funder,
        "tip": tip,
    }


def settledFunding(engine, key: bytes, states=("sent", "mined", "failed")):
    f = engine.lockFunding(key)
    return f if f["state"] in states else None


def test_the_engine_funds_locks_in_one_tx_and_keeps_it_across_restarts(tmp_path, chain):
    daemon_port, wallet_port = chain
    setup = fundedEngineWallet(tmp_path, chain, (10**12, 5 * 10**11))
    engine, wallet, locks = setup["engine"], setup["wallet"], setup["locks"]
    config, fee_address, funder = setup["config"], setup["fee_address"], setup["funder"]
    view_key, spend_key, start = setup["keys"]
    tip: int = setup["tip"]
    fee_output = {"address": fee_address, "amount": 10**10}
    engine.fundLocks(wallet, locks, [fee_output])

    sent = waitFor(lambda: settledFunding(engine, b"bid 0"))
    assert sent["state"] == "sent", sent["error"]
    assert engine.lockFunding(b"bid 1")["txid"] == sent["txid"]
    assert engine.fundLocks(wallet, locks, [fee_output]) == {"txid": sent["txid"]}
    with pytest.raises(EngineError, match="funded already"):
        engine.fundLocks(wallet, locks[:1] + [{**locks[1], "key": b"bid other"}])
    in_pool = post(daemon_port, "/get_transactions", {"txs_hashes": [sent["txid"]]})
    assert in_pool["txs"][0]["in_pool"] is True

    rpc(
        daemon_port,
        "generateblocks",
        {"amount_of_blocks": 1, "wallet_address": funder},
    )
    for lock in locks:
        found = waitFor(lambda: engine.watchOutputs(lock["key"])["outputs"])
        assert [(o["txid"], o["amount"], o["unlock_time"]) for o in found] == [
            (sent["txid"], lock["amount"], 0)
        ]
    assert waitFor(lambda: settledFunding(engine, b"bid 0"))["state"] == "mined"
    rpc(wallet_port, "open_wallet", {"filename": "fee"})
    rpc(wallet_port, "refresh")
    assert rpc(wallet_port, "get_balance")["balance"] == fee_output["amount"]
    assert [t["txid"] for t in engine.walletHistory(wallet)].count(sent["txid"]) == 1
    engine.close()

    engine = XmrEngine(config)
    engine.openWallet(view_key, spend_key, start)
    assert engine.lockFunding(b"bid 1")["txid"] == sent["txid"]
    assert waitFor(lambda: settledFunding(engine, b"bid 1"))["state"] == "mined"
    assert engine.fundLocks(wallet, locks, [fee_output]) == {"txid": sent["txid"]}
    engine.removeWatch(b"bid 0")
    db = sqlite3.connect(config["db_path"])
    assert db.execute("SELECT count(*) FROM lock_fundings").fetchall() == [(1,)]
    engine.removeWatch(b"bid 1")
    assert db.execute("SELECT count(*) FROM lock_fundings").fetchall() == [(0,)]
    db.close()
    engine.close()
    engine = XmrEngine(config)
    engine.openWallet(view_key, spend_key, start)
    engine.addLockWatch(b"bid 0", locks[0]["view_key"], locks[0]["spend_pubkey"], tip)
    assert engine.lockFunding(b"bid 0") == {"state": "none", "txid": ""}
    engine.close()


def test_the_fee_scan_finds_a_fee_and_the_match_names_its_lock(tmp_path, chain):
    daemon_port, wallet_port = chain
    setup = fundedEngineWallet(tmp_path, chain, (10**12,))
    engine, wallet, locks = setup["engine"], setup["wallet"], setup["locks"]
    fee_address = setup["fee_address"]
    fee_output = {"address": fee_address, "amount": 10**10}
    engine.setFeeKeys([(fee_address, setup["fee_view_key"])])
    engine.feeScan(setup["tip"])
    engine.fundLocks(wallet, locks, [fee_output])
    sent = waitFor(lambda: settledFunding(engine, b"bid 0"))
    assert sent["state"] == "sent", sent["error"]
    rpc(
        daemon_port,
        "generateblocks",
        {"amount_of_blocks": 1, "wallet_address": setup["funder"]},
    )

    def paid():
        engine.refreshTip()
        return engine.feePayments()["payments"]

    (payment,) = waitFor(paid)
    assert (payment["address"], payment["txid"], payment["amount"]) == (
        fee_address,
        sent["txid"],
        fee_output["amount"],
    )

    other_address, other_view_key, _ = newWallet(wallet_port, "other")
    (lock,) = locks
    match = engine.startTxMatch(
        bytes.fromhex(payment["txid"]),
        [
            (b"other", other_view_key, spendPubkey(other_address)),
            (lock["key"], lock["view_key"], lock["spend_pubkey"]),
        ],
    )

    def matched():
        result = engine.txMatch(match)
        return None if result["state"] == "checking" else result

    result = waitFor(matched)
    assert result["state"] == "done", result
    assert [(o["key"], o["amount"]) for o in result["outputs"]] == [
        (lock["key"].hex(), lock["amount"])
    ]
    engine.feeScan(-1)
    assert not engine.feePayments()["scanning"]
    engine.close()


def test_a_failed_lock_funding_is_sent_again_then_replaced_spending_its_inputs(
    tmp_path, chain
):
    daemon_port, wallet_port = chain
    setup = fundedEngineWallet(tmp_path, chain, (10**12, 10**12))
    engine, wallet = setup["engine"], setup["wallet"]
    lock, other_lock = setup["locks"]
    engine.fundLocks(wallet, [lock])
    first = waitFor(lambda: settledFunding(engine, b"bid 0"))
    assert first["state"] == "sent", first["error"]

    rpc(daemon_port, "flush_txpool", {"txids": [first["txid"]]})
    waitFor(lambda: settledFunding(engine, b"bid 0", ("failed",)))
    # Its inputs stay held for it, the wallet's only output
    with pytest.raises(EngineError, match="Insufficient funds"):
        engine.fundLocks(wallet, [other_lock])
    assert engine.fundLocks(wallet, [lock]) == {"txid": first["txid"]}
    again = waitFor(lambda: settledFunding(engine, b"bid 0"))
    assert (again["state"], again["txid"]) == ("sent", first["txid"])

    rpc(daemon_port, "flush_txpool", {"txids": [first["txid"]]})
    waitFor(lambda: settledFunding(engine, b"bid 0", ("failed",)))
    assert engine.fundLocks(wallet, [lock])["replaces"] == first["txid"]
    second = waitFor(
        lambda: (f := settledFunding(engine, b"bid 0"))
        and f["txid"] != first["txid"]
        and f
    )
    assert second["state"] == "sent", second["error"]

    db = sqlite3.connect(setup["config"]["db_path"])
    rows = db.execute(
        "SELECT txid, first_txid, tx FROM lock_fundings ORDER BY rowid"
    ).fetchall()
    db.close()
    assert [(r[0].hex(), r[1].hex()) for r in rows] == [
        (first["txid"], first["txid"]),
        (second["txid"], first["txid"]),
    ]
    refused = post(
        daemon_port, "/send_raw_transaction", {"tx_as_hex": rows[0][2].hex()}
    )
    assert refused["double_spend"] is True, refused

    rpc(
        daemon_port,
        "generateblocks",
        {"amount_of_blocks": 1, "wallet_address": setup["funder"]},
    )
    mined = waitFor(lambda: settledFunding(engine, b"bid 0", ("mined",)))
    assert mined["txid"] == second["txid"]
    engine.close()


def test_the_engine_wallet_sends_to_an_address(tmp_path, chain):
    daemon_port, wallet_port = chain
    setup = fundedEngineWallet(tmp_path, chain, ())
    engine, wallet = setup["engine"], setup["wallet"]
    dest = newWallet(wallet_port, "dest")[0]
    # One 3 XMR output: one input either way, so the most a lock can take is 3 less that fee
    estimate = engine.walletLockEstimate(wallet, 10**12)
    assert estimate["fee"] > 0
    assert estimate["max_amount"] == 3 * 10**12 - estimate["fee"]
    too_much = engine.walletLockEstimate(wallet, estimate["max_amount"] + 1)
    assert "fee" not in too_much and "Insufficient funds" in too_much["error"]
    plan = engine.walletSend(wallet, dest, 10**12, dry_run=True)
    assert (plan["amount"], plan["parts"]) == ("1.000000000000", 1)
    assert plan["weight"] > 0 and plan["fee"] != "0.000000000000"

    send: int = engine.walletSend(wallet, dest, 10**12)["send"]

    def settled():
        parts = engine.walletSendStatus(wallet, send)["parts"]
        done = all(p["state"] in ("sent", "mined", "failed") for p in parts)
        return parts if done else None

    (part,) = waitFor(settled)
    assert part["state"] == "sent", part["error"]
    assert part["amount"] == 10**12
    engine.walletDropSend(wallet, send)
    rpc(
        daemon_port,
        "generateblocks",
        {"amount_of_blocks": 1, "wallet_address": setup["funder"]},
    )
    rpc(wallet_port, "refresh")
    assert rpc(wallet_port, "get_balance")["balance"] == 10**12
    assert [t["txid"] for t in engine.walletHistory(wallet)].count(part["txid"]) == 1
    engine.close()


def engineChecked(engine, address: str, message: str, proof: str) -> dict:
    check: int = engine.checkReserveProof(address, message, proof)

    def finished():
        rv = engine.reserveProofCheck(check)
        return rv if rv["state"] != "checking" else None

    return waitFor(finished)


def test_the_engine_wallet_proves_its_reserve_to_wallet2(tmp_path, chain):
    daemon_port, wallet_port = chain
    setup = fundedEngineWallet(tmp_path, chain, ())
    engine, wallet = setup["engine"], setup["wallet"]
    main_address: str = engine.walletAddress(wallet)
    subaddress: str = engine.walletAddress(wallet, new_address=True)
    rpc(
        wallet_port,
        "transfer",
        {"destinations": [{"amount": 2 * 10**12, "address": subaddress}]},
    )
    rpc(
        daemon_port,
        "generateblocks",
        {"amount_of_blocks": 11, "wallet_address": setup["funder"]},
    )

    def unlocked():
        engine.refreshTip()
        info = engine.walletInfo(wallet)
        return info["synced"] and info["unlocked_balance"] == 5 * 10**12

    waitFor(unlocked)

    def checked(proof: dict, message: str, address: str = main_address) -> dict:
        rv = rpc(
            wallet_port,
            "check_reserve_proof",
            {"address": address, "message": message, "signature": proof["proof"]},
        )
        assert engineChecked(engine, address, message, proof["proof"]) == {
            "state": "done",
            "good": rv["good"],
            "total": rv["total"],
            "spent": rv["spent"],
        }
        return rv

    # main_first: the main address's 3, then the subaddress's 2 for the rest
    both = engine.walletReserveProof(wallet, 4 * 10**12, "both")
    assert both["total"] == 5 * 10**12
    rv = checked(both, "both")
    assert (rv["good"], rv["spent"], rv["total"]) == (True, 0, 5 * 10**12)

    first = engine.walletReserveProof(wallet, 10**12, "first")
    assert first["total"] == 3 * 10**12
    rv = checked(first, "first")
    assert (rv["good"], rv["spent"], rv["total"]) == (True, 0, 3 * 10**12)
    assert not checked(first, "another message")["good"]

    # wallet2's pick: the smallest output covering it alone, here the subaddress's
    smallest = engine.walletReserveProof(wallet, 10**12, "smallest", pick="all")
    assert smallest["total"] == 2 * 10**12
    assert checked(smallest, "smallest")["good"]

    with pytest.raises(EngineError, match="Insufficient funds to prove"):
        engine.walletReserveProof(wallet, 4 * 10**12, "main only", pick="main")

    (main_output,) = first["outputs"]
    excluded = engine.walletReserveProof(
        wallet, 10**12, "excluded", [(bytes.fromhex(main_output[0]), main_output[1])]
    )
    assert excluded["total"] == 2 * 10**12
    assert checked(excluded, "excluded")["good"]

    with pytest.raises(EngineError, match="Insufficient funds to prove"):
        engine.walletReserveProof(wallet, 6 * 10**12, "too much")

    # wallet2's own proof, of the funder's mined outputs
    funder_proof = rpc(
        wallet_port,
        "get_reserve_proof",
        {"all": False, "account_index": 0, "amount": 10**12, "message": "funder"},
    )["signature"]
    rv = checked({"proof": funder_proof}, "funder", setup["funder"])
    assert rv["good"] and rv["total"] >= 10**12
    assert engineChecked(engine, setup["funder"], "both", both["proof"]) == {
        "state": "failed",
        "error": "The given address isn't found in the proof",
    }

    # Spent once a send takes both outputs, in the pool as in a block
    send: int = engine.walletSend(wallet, setup["fee_address"], 4 * 10**12)["send"]

    def settled():
        parts = engine.walletSendStatus(wallet, send)["parts"]
        done = all(p["state"] in ("sent", "mined", "failed") for p in parts)
        return parts if done else None

    assert [p["state"] for p in waitFor(settled)] == ["sent"]
    rv = checked(both, "both")
    assert (rv["good"], rv["spent"]) == (True, 5 * 10**12)
    engine.close()


@pytest.mark.parametrize("https", (False, True))
def test_the_engine_logs_in_to_the_daemon(tmp_path, https):
    port, p2p_port = freePorts(2)
    fingerprint: str = ""
    tls_args: list[str] = ["--rpc-ssl=disabled"]
    if https:
        key, cert = str(tmp_path / "key.pem"), str(tmp_path / "cert.pem")
        subprocess.check_call(
            ["openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048"]
            + ["-keyout", key, "-out", cert, "-days", "2", "-subj", "/CN=monerod"],
            stderr=subprocess.DEVNULL,
        )
        with open(cert) as fp:
            fingerprint = hashlib.sha256(
                ssl.PEM_cert_to_DER_cert(fp.read())
            ).hexdigest()
        tls_args = [
            "--rpc-ssl=enabled",
            f"--rpc-ssl-private-key={key}",
            f"--rpc-ssl-certificate={cert}",
        ]
    args: list[str] = [
        os.path.join(BIN_DIR, "monerod"),
        "--regtest",
        "--offline",
        "--fixed-difficulty=1",
        "--non-interactive",
        "--no-zmq",
        f"--data-dir={tmp_path / 'monerod'}",
        "--rpc-bind-ip=127.0.0.1",
        f"--rpc-bind-port={port}",
        f"--p2p-bind-port={p2p_port}",
    ]
    daemon = subprocess.Popen(
        [*args, "--rpc-login=operator:right", *tls_args], stdout=subprocess.DEVNULL
    )

    def mine() -> bool:
        url = f"{'https' if https else 'http'}://127.0.0.1:{port}/json_rpc"
        params = {"amount_of_blocks": 20, "wallet_address": MINER_ADDRESS}
        body = {"jsonrpc": "2.0", "method": "generateblocks", "params": params}
        out = subprocess.check_output(
            ["curl", "-s", "-k", "--digest", "-u", "operator:right", url]
            + ["-H", "Content-Type: application/json", "-d", json.dumps(body)],
            stderr=subprocess.DEVNULL,
        )
        return "blocks" in json.loads(out)["result"]

    def engineWith(name: str, **daemon_config) -> tuple[XmrEngine, str]:
        log_file = str(tmp_path / f"{name}.log")
        url = f"{'https' if https else 'http'}://127.0.0.1:{port}"
        engine = XmrEngine(
            {
                "network": "regtest",
                "db_path": str(tmp_path / f"{name}.db"),
                "log_file": log_file,
                "daemons": [
                    {"url": url, "tls_fingerprint": fingerprint, **daemon_config}
                ],
            }
        )
        return engine, log_file

    def refused(name: str, reason: str, **daemon_config) -> None:
        engine, log_file = engineWith(name, **daemon_config)

        def logged() -> bool:
            with open(log_file) as fp:
                return reason in fp.read()

        waitFor(logged)
        assert engine.status()["chain_height"] < 0
        engine.close()

    try:
        waitFor(mine)
        engine, log_file = engineWith("good", username="operator", password="right")
        waitFor(lambda: engine.status()["chain_height"] == 20, 20)
        engine.close()
        with open(log_file) as fp:
            assert "right" not in fp.read()
        refused("wrong", "login refused", username="operator", password="wrong")
        refused("none", "login needed")
        if https:
            refused("other", "certificate refused", tls_fingerprint="ab" * 32)
            with pytest.raises(EngineError, match="tls_fingerprint"):
                engineWith("no_pin", tls_fingerprint="")
    finally:
        daemon.terminate()
        daemon.wait()
