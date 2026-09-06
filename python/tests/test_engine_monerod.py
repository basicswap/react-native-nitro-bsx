# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import json
import os
import socket
import subprocess
import time
import urllib.request

import pytest

from mbsx_engine import XmrEngine

BIN_DIR = os.environ.get("MONERO_BIN_DIR", "")
pytestmark = pytest.mark.skipif(not BIN_DIR, reason="MONERO_BIN_DIR is not set")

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


def freePort() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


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


def waitFor(check, timeout: float = 60.0):
    end = time.time() + timeout
    while True:
        try:
            rv = check()
            if rv:
                return rv
        except (OSError, RuntimeError):
            pass
        if time.time() > end:
            raise TimeoutError("timed out")
        time.sleep(0.5)


@pytest.fixture
def chain(tmp_path):
    daemon_port, wallet_port = freePort(), freePort()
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
                f"--p2p-bind-port={freePort()}",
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
