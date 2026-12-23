# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import hmac
import os
import signal
import sqlite3
import threading
import time

import pytest

from mbsx_engine import EngineError, EngineProcess, XmrEngine
from mbsx_engine.engine import loadLibrary, smsgSetPow

PLAIN_HEADER = b"SQLite format 3\x00"
VIEW_KEY = bytes(range(1, 33))
SPEND_PUBKEY = bytes.fromhex("58" + "66" * 31)
SPEND_KEY = bytes(range(2, 34))
OTHER_SPEND_KEY = bytes(range(3, 35))


def config(tmp_path, **fields) -> dict:
    return {
        "network": "regtest",
        "db_path": str(tmp_path / "xmr_engine.db"),
        "daemons": ["http://127.0.0.1:1"],
        **fields,
    }


def header(tmp_path) -> bytes:
    with open(tmp_path / "xmr_engine.db", "rb") as fp:
        return fp.read(16)


def test_a_watch_persists_until_removed(tmp_path):
    engine = XmrEngine(config(tmp_path))
    engine.addLockWatch(b"bid one", VIEW_KEY, SPEND_PUBKEY, 100)
    engine.addLockWatch(b"bid one", VIEW_KEY, SPEND_PUBKEY, 100)
    assert engine.watchOutputs(b"bid one")["outputs"] == []
    assert engine.status()["watches"] == 1
    engine.close()

    engine = XmrEngine(config(tmp_path))
    assert engine.watchOutputs(b"bid one")["outputs"] == []
    engine.removeWatch(b"bid one")
    with pytest.raises(EngineError, match="Unknown watch"):
        engine.watchOutputs(b"bid one")
    engine.close()

    engine = XmrEngine(config(tmp_path))
    assert engine.status()["watches"] == 0
    engine.close()


def test_an_idle_watch_is_dropped(tmp_path):
    engine = XmrEngine(config(tmp_path, watch_idle_seconds=2))
    engine.addLockWatch(b"idle", VIEW_KEY, SPEND_PUBKEY, 1)
    engine.addLockWatch(b"used", VIEW_KEY, SPEND_PUBKEY, 1)
    end = time.time() + 15
    while engine.status()["watches"] > 1:
        assert time.time() < end
        engine.watchOutputs(b"used")
        time.sleep(0.5)
    with pytest.raises(EngineError, match="Unknown watch"):
        engine.watchOutputs(b"idle")
    engine.close()


def test_fee_keys_are_kept_and_scanned_only_on_request(tmp_path):
    engine = XmrEngine(config(tmp_path))
    address = engine.openWallet(VIEW_KEY, SPEND_KEY, 5)["address"]
    engine.setFeeKeys([(address, VIEW_KEY)])
    watches = engine.status()["watches"]
    assert engine.feePayments() == {
        "scanning": False,
        "scanned_height": -1,
        "payments": [],
    }
    engine.feeScan(100)
    assert engine.status()["watches"] == watches + 1
    assert engine.feePayments()["scanned_height"] == 99
    engine.feeScan(50)
    assert engine.feePayments()["scanned_height"] == 49
    engine.feeScan(80)
    assert engine.feePayments()["scanned_height"] == 49
    assert engine.status()["watches"] == watches + 1
    engine.close()

    engine = XmrEngine(config(tmp_path))
    watches = engine.status()["watches"]
    assert engine.feePayments()["scanning"]
    engine.feeScan(-1)
    assert engine.status()["watches"] == watches - 1
    assert not engine.feePayments()["scanning"]
    engine.feeScan(50)
    engine.setFeeKeys([])
    assert engine.status()["watches"] == watches - 1
    assert not engine.feePayments()["scanning"]
    engine.feeScan(50)
    assert not engine.feePayments()["scanning"]
    engine.close()


def test_reading_fee_payments_keeps_the_fee_scan(tmp_path):
    engine = XmrEngine(config(tmp_path, watch_idle_seconds=2))
    address = engine.openWallet(VIEW_KEY, SPEND_KEY, 5)["address"]
    engine.setFeeKeys([(address, VIEW_KEY)])
    engine.feeScan(1)
    watches = engine.status()["watches"]
    engine.addLockWatch(b"idle", VIEW_KEY, SPEND_PUBKEY, 1)
    end = time.time() + 15
    while engine.status()["watches"] > watches:
        assert time.time() < end
        assert engine.feePayments()["scanning"]
        time.sleep(0.5)
    assert engine.feePayments()["scanning"]
    with pytest.raises(EngineError, match="Unknown watch"):
        engine.watchOutputs(b"idle")
    engine.close()


def test_a_fee_key_is_a_main_address_and_its_view_key(tmp_path):
    engine = XmrEngine(config(tmp_path))
    opened = engine.openWallet(VIEW_KEY, SPEND_KEY, 5)
    wallet, address = bytes.fromhex(opened["wallet"]), opened["address"]
    with pytest.raises(EngineError, match="isn't " + address):
        engine.setFeeKeys([(address, OTHER_SPEND_KEY)])
    with pytest.raises(EngineError, match="main address"):
        engine.setFeeKeys([(engine.walletAddress(wallet, True), VIEW_KEY)])
    with pytest.raises(EngineError, match="main address"):
        engine.setFeeKeys([("not an address", VIEW_KEY)])
    with pytest.raises(EngineError, match="32 bytes"):
        engine.setFeeKeys([(address, b"\x01")])
    engine.close()


def test_a_tx_match_reads_its_request(tmp_path):
    engine = EngineProcess(config(tmp_path), "pw")
    with pytest.raises(EngineError, match="txid"):
        engine.startTxMatch(b"\x01", [])
    with pytest.raises(EngineError, match="at most 1000"):
        engine.startTxMatch(bytes(32), [(b"k", VIEW_KEY, SPEND_PUBKEY)] * 1001)
    with pytest.raises(EngineError, match="32 byte view key"):
        engine.startTxMatch(bytes(32), [(b"k", b"\x01", SPEND_PUBKEY)])
    match = engine.startTxMatch(bytes(32), [(b"k", VIEW_KEY, SPEND_PUBKEY)])
    assert engine.txMatch(match)["state"] in ("checking", "failed")
    with pytest.raises(EngineError, match="Unknown tx match"):
        engine.txMatch(match + 1000)
    engine.close()


def test_a_watch_needs_32_byte_keys(tmp_path):
    engine = XmrEngine(config(tmp_path))
    with pytest.raises(EngineError, match="32 byte"):
        engine.addLockWatch(b"bid", VIEW_KEY[:31], SPEND_PUBKEY, 1)
    engine.close()


def test_a_password_encrypts_the_db(tmp_path):
    engine = XmrEngine(config(tmp_path), "first")
    engine.addLockWatch(b"bid", VIEW_KEY, SPEND_PUBKEY, 1)
    engine.close()
    assert header(tmp_path) != PLAIN_HEADER

    with pytest.raises(EngineError, match="no password was given"):
        XmrEngine(config(tmp_path))
    with pytest.raises(EngineError, match="did not open with this password"):
        XmrEngine(config(tmp_path), "wrong")

    engine = XmrEngine(config(tmp_path), "first")
    engine.rekey("second")
    engine.close()
    with pytest.raises(EngineError, match="did not open with this password"):
        XmrEngine(config(tmp_path), "first")

    engine = XmrEngine(config(tmp_path), "second")
    assert engine.status()["watches"] == 1
    engine.rekey("")
    engine.close()
    assert header(tmp_path) == PLAIN_HEADER
    engine = XmrEngine(config(tmp_path))
    assert engine.status()["watches"] == 1
    engine.close()


def test_a_plain_db_takes_a_password_later(tmp_path):
    engine = XmrEngine(config(tmp_path))
    engine.addLockWatch(b"bid", VIEW_KEY, SPEND_PUBKEY, 1)
    engine.close()
    assert header(tmp_path) == PLAIN_HEADER

    engine = XmrEngine(config(tmp_path), "pw")
    assert engine.status()["watches"] == 1
    engine.close()
    assert header(tmp_path) != PLAIN_HEADER


@pytest.mark.parametrize(
    "fields, message",
    [
        ({"network": "nonet"}, "network must be"),
        ({"daemons": ["https://127.0.0.1:1"]}, "needs its tls_fingerprint"),
        ({"daemons": ["ftp://127.0.0.1:1"]}, "Unable to parse daemon url 1"),
        ({"daemons": [{"username": "a"}]}, "A daemon needs a url"),
        (
            {"daemons": [{"url": "http://127.0.0.1:1", "username": 'a"b'}]},
            "username has a character",
        ),
        ({"daemons": []}, "No daemons"),
        ({"db_path": ""}, "No db_path"),
    ],
)
def test_a_bad_config_is_refused(tmp_path, fields, message):
    with pytest.raises(EngineError, match=message):
        XmrEngine(config(tmp_path, **fields))


def test_a_login_in_a_daemon_url_is_refused_and_not_logged(tmp_path):
    log_file = str(tmp_path / "engine.log")
    for url in ("http://operator:secret@127.0.0.1:1", "http://operator:secret@node"):
        with pytest.raises(EngineError) as e:
            XmrEngine(config(tmp_path, daemons=[url], log_file=log_file))
        assert "secret" not in str(e.value)
    with open(log_file) as fp:
        log = fp.read()
    assert "127.0.0.1:1: a daemon URL takes no login" in log
    assert "secret" not in log


def startHeight(engine, wallet: bytes) -> int:
    end = time.time() + 15
    while (height := engine.walletInfo(wallet)["start_height"]) < 0:
        assert time.time() < end
        time.sleep(0.2)
    return height


def test_a_wallet_is_named_by_its_spend_key_and_kept_across_restarts(tmp_path):
    engine = XmrEngine(config(tmp_path))
    opened = engine.openWallet(VIEW_KEY, SPEND_KEY, 5)
    wallet = bytes.fromhex(opened["wallet"])
    assert len(wallet) == 20
    assert engine.walletAddress(wallet) == opened["address"]
    first = engine.walletAddress(wallet, new_address=True)
    assert first != opened["address"]
    assert engine.openWallet(VIEW_KEY, SPEND_KEY, 5) == opened
    other = engine.openWallet(VIEW_KEY, OTHER_SPEND_KEY, 5)
    assert other["wallet"] != opened["wallet"]
    assert engine.status()["wallets"] == 2
    assert startHeight(engine, wallet) == 5
    engine.close()

    engine = XmrEngine(config(tmp_path))
    with pytest.raises(EngineError, match="No wallet .* is open"):
        engine.walletInfo(wallet)
    assert engine.openWallet(VIEW_KEY, SPEND_KEY, 9) == opened
    assert startHeight(engine, wallet) == 5
    second = engine.walletAddress(wallet, new_address=True)
    assert second not in (opened["address"], first)
    info = engine.walletInfo(wallet)
    assert info["balance"] == 0
    assert info["unlocked_balance"] == 0
    assert engine.walletHistory(wallet) == []
    engine.close()


def test_a_wallet_needs_32_byte_keys_and_keeps_its_view_key(tmp_path):
    engine = XmrEngine(config(tmp_path))
    with pytest.raises(EngineError, match="32 byte"):
        engine.openWallet(VIEW_KEY[:31], SPEND_KEY, 1)
    engine.openWallet(VIEW_KEY, SPEND_KEY, 1)
    with pytest.raises(EngineError, match="another view key"):
        engine.openWallet(bytes(range(4, 36)), SPEND_KEY, 1)
    engine.close()


def test_a_version_1_db_gains_the_wallet_tables(tmp_path):
    db = sqlite3.connect(tmp_path / "xmr_engine.db")
    db.execute("CREATE TABLE kv (name TEXT PRIMARY KEY, value INTEGER NOT NULL)")
    db.execute(
        "CREATE TABLE watches (watch_key BLOB PRIMARY KEY, view_key BLOB NOT NULL,"
        " spend_pubkey BLOB NOT NULL, start_height INTEGER NOT NULL,"
        " resume_height INTEGER NOT NULL, outputs TEXT NOT NULL DEFAULT '',"
        " last_used INTEGER NOT NULL DEFAULT 0)"
    )
    db.execute("INSERT INTO kv (name, value) VALUES ('db_version', 1)")
    db.commit()
    db.close()

    engine = XmrEngine(config(tmp_path))
    wallet = bytes.fromhex(engine.openWallet(VIEW_KEY, SPEND_KEY, 1)["wallet"])
    engine.walletAddress(wallet, new_address=True)
    engine.close()

    db = sqlite3.connect(tmp_path / "xmr_engine.db")
    assert db.execute("SELECT value FROM kv WHERE name = 'db_version'").fetchall() == [
        (5,)
    ]
    assert db.execute(
        "SELECT name, value FROM wallet_kv WHERE wallet = ? AND name = 'issued'",
        (wallet,),
    ).fetchall() == [("issued", 1)]
    db.close()


def test_a_version_2_db_gains_the_lock_fundings_and_block_times(tmp_path):
    engine = XmrEngine(config(tmp_path))
    engine.addLockWatch(b"bid one", VIEW_KEY, SPEND_PUBKEY, 100)
    engine.close()
    db = sqlite3.connect(tmp_path / "xmr_engine.db")
    db.execute("DROP TABLE lock_fundings")
    db.execute("ALTER TABLE watches DROP COLUMN funding_txid")
    db.execute("ALTER TABLE wallet_outputs DROP COLUMN block_time")
    db.execute("UPDATE kv SET value = 2 WHERE name = 'db_version'")
    db.commit()
    db.close()

    engine = XmrEngine(config(tmp_path))
    assert engine.lockFunding(b"bid one") == {"state": "none", "txid": ""}
    engine.close()
    db = sqlite3.connect(tmp_path / "xmr_engine.db")
    assert db.execute("SELECT value FROM kv WHERE name = 'db_version'").fetchall() == [
        (5,)
    ]
    assert db.execute("SELECT funding_txid FROM watches").fetchall() == [(None,)]
    assert db.execute("SELECT count(*) FROM lock_fundings").fetchall() == [(0,)]
    assert "block_time" in [
        row[1] for row in db.execute("PRAGMA table_info(wallet_outputs)")
    ]
    db.close()


def test_a_version_3_db_gains_the_fee_keys(tmp_path):
    engine = XmrEngine(config(tmp_path))
    engine.addLockWatch(b"bid one", VIEW_KEY, SPEND_PUBKEY, 100)
    engine.close()
    db = sqlite3.connect(tmp_path / "xmr_engine.db")
    db.execute("DROP TABLE fee_keys")
    db.execute("UPDATE kv SET value = 3 WHERE name = 'db_version'")
    db.commit()
    db.close()

    engine = XmrEngine(config(tmp_path))
    address = engine.openWallet(VIEW_KEY, SPEND_KEY, 5)["address"]
    engine.setFeeKeys([(address, VIEW_KEY)])
    assert engine.watchOutputs(b"bid one")["outputs"] == []
    engine.close()
    db = sqlite3.connect(tmp_path / "xmr_engine.db")
    assert db.execute("SELECT value FROM kv WHERE name = 'db_version'").fetchall() == [
        (5,)
    ]
    assert db.execute("SELECT address FROM fee_keys").fetchall() == [(address,)]
    db.close()


def test_a_version_4_db_gains_the_frozen_outputs(tmp_path):
    engine = XmrEngine(config(tmp_path))
    engine.addLockWatch(b"bid one", VIEW_KEY, SPEND_PUBKEY, 100)
    engine.close()
    db = sqlite3.connect(tmp_path / "xmr_engine.db")
    db.execute("DROP TABLE frozen_outputs")
    db.execute("UPDATE kv SET value = 4 WHERE name = 'db_version'")
    db.commit()
    db.close()

    engine = XmrEngine(config(tmp_path))
    wallet = bytes.fromhex(engine.openWallet(VIEW_KEY, SPEND_KEY, 5)["wallet"])
    assert engine.walletInfo(wallet)["frozen"] == 0
    with pytest.raises(EngineError, match="not the wallet's"):
        engine.walletFreeze(wallet, [("ab" * 32, 0)])
    with pytest.raises(EngineError, match="32 bytes of hex"):
        engine.walletFreeze(wallet, [("abcd", 0)])
    engine.walletFreeze(wallet, [("ab" * 32, 0)], False)
    assert engine.watchOutputs(b"bid one")["outputs"] == []
    engine.close()
    db = sqlite3.connect(tmp_path / "xmr_engine.db")
    assert db.execute("SELECT value FROM kv WHERE name = 'db_version'").fetchall() == [
        (5,)
    ]
    assert db.execute("SELECT COUNT(*) FROM frozen_outputs").fetchone() == (0,)
    db.close()


def test_funding_locks_needs_an_open_scanning_wallet_and_whole_locks(tmp_path):
    engine = XmrEngine(config(tmp_path))
    lock = {
        "key": b"bid one",
        "view_key": VIEW_KEY,
        "spend_pubkey": SPEND_PUBKEY,
        "start_height": 1,
        "amount": 10**12,
    }
    with pytest.raises(EngineError, match="No wallet .* is open"):
        engine.fundLocks(bytes(20), [lock])
    wallet = bytes.fromhex(engine.openWallet(VIEW_KEY, SPEND_KEY, 1)["wallet"])
    with pytest.raises(EngineError, match="No locks"):
        engine.fundLocks(wallet, [])
    with pytest.raises(EngineError, match="32 byte view key"):
        engine.fundLocks(wallet, [{**lock, "view_key": VIEW_KEY[:31]}])
    with pytest.raises(EngineError, match="an amount"):
        engine.fundLocks(wallet, [{**lock, "amount": 0}])
    # Without a daemon: before its first update, or after it
    with pytest.raises(EngineError, match="isn't scanning yet|No XMR fee estimate yet"):
        engine.fundLocks(wallet, [lock])
    with pytest.raises(EngineError, match="Unknown watch"):
        engine.lockFunding(b"bid one")
    engine.close()


def test_a_wallet_owns_its_primary_address_and_subaddresses_only(tmp_path):
    engine = XmrEngine(config(tmp_path))
    opened = engine.openWallet(VIEW_KEY, SPEND_KEY, 1)
    wallet = bytes.fromhex(opened["wallet"])
    other = engine.openWallet(VIEW_KEY, OTHER_SPEND_KEY, 1)
    subaddress = engine.walletAddress(wallet, new_address=True)
    end = time.time() + 15
    while not engine.walletOwnsAddress(wallet, opened["address"]):
        assert time.time() < end
        time.sleep(0.2)
    assert engine.walletOwnsAddress(wallet, subaddress)
    assert not engine.walletOwnsAddress(wallet, other["address"])
    assert not engine.walletOwnsAddress(wallet, "not an address")
    engine.close()


def test_a_wallet_send_needs_an_open_scanning_wallet(tmp_path):
    engine = XmrEngine(config(tmp_path))
    with pytest.raises(EngineError, match="No wallet .* is open"):
        engine.walletSend(bytes(20), "4address", 10**12)
    opened = engine.openWallet(VIEW_KEY, SPEND_KEY, 1)
    wallet = bytes.fromhex(opened["wallet"])
    # Without a daemon: before its first update, or after it
    with pytest.raises(EngineError, match="isn't scanning yet|No XMR fee estimate yet"):
        engine.walletSend(wallet, opened["address"], 10**12)
    with pytest.raises(EngineError, match="Unknown send"):
        engine.walletSendStatus(wallet, 1)
    with pytest.raises(EngineError, match="isn't scanning yet|No XMR fee estimate yet"):
        engine.walletLockEstimate(wallet, 10**12)
    with pytest.raises(EngineError, match="pick must be all, main_first or main"):
        engine.walletReserveProof(wallet, 10**12, "m", pick="subaddress")
    with pytest.raises(EngineError, match="Insufficient funds to prove"):
        engine.walletReserveProof(wallet, 10**12, "m")
    assert engine.walletOutputs(wallet) == []
    with pytest.raises(EngineError, match="Only V2 reserve proofs are read"):
        engine.checkReserveProof("address", "m", "ReserveProofV1abc")
    with pytest.raises(EngineError, match="Unknown reserve proof check"):
        engine.reserveProofCheck(12345)
    engine.walletDropSend(wallet, 1)
    engine.close()


def test_the_engine_process_restarts_after_a_crash(tmp_path):
    engine = EngineProcess(config(tmp_path), "pw")
    try:
        engine.addLockWatch(b"bid", VIEW_KEY, SPEND_PUBKEY, 1)
        first = engine.pid()
        os.kill(first, signal.SIGKILL)
        try:
            engine.status()
        except EngineError:
            pass
        assert engine.watchOutputs(b"bid")["outputs"] == []
        assert engine.pid() != first
        engine.refreshTip()
        with pytest.raises(EngineError, match="Unknown watch"):
            engine.watchOutputs(b"another bid")
    finally:
        engine.close()


def test_the_engine_process_reopens_its_wallets_after_a_crash(tmp_path):
    engine = EngineProcess(config(tmp_path), "pw")
    try:
        wallet = bytes.fromhex(engine.openWallet(VIEW_KEY, SPEND_KEY, 1)["wallet"])
        first = engine.pid()
        os.kill(first, signal.SIGKILL)
        try:
            engine.status()
        except EngineError:
            pass
        assert engine.walletInfo(wallet)["balance"] == 0
        assert engine.pid() != first
    finally:
        engine.close()


def test_the_engine_process_reports_a_failed_start(tmp_path):
    with pytest.raises(EngineError, match="network must be"):
        EngineProcess(config(tmp_path, network="nonet"))


def test_a_lock_sweep_needs_the_watch_and_its_spend_key(tmp_path):
    engine = XmrEngine(config(tmp_path))
    with pytest.raises(EngineError, match="Unknown watch"):
        engine.setLockSpendKey(b"bid one", bytes(32))
    engine.addLockWatch(b"bid one", VIEW_KEY, SPEND_PUBKEY, 100)
    found = engine.watchOutputs(b"bid one")
    assert found["spend_key_set"] is False
    assert found["spends"] == []
    with pytest.raises(EngineError, match="isn't the watch's"):
        engine.setLockSpendKey(b"bid one", VIEW_KEY)
    with pytest.raises(EngineError, match="no spend key"):
        engine.startLockSweep(b"bid one", "address")
    assert engine.lockSweep(b"bid one")["state"] == "none"
    engine.dropSweep(b"bid one")
    engine.refreshTip()
    engine.close()


def powMessage(size: int) -> bytes:
    return bytes(8) + bytes((i * 131 + 7) & 0xFF for i in range(8, size))


def powValue(msg: bytes) -> int:
    # As Particl checks it: keyed by the message's own nonce, over msg[4:]
    return int.from_bytes(hmac.new(msg[4:8] * 8, msg[4:], "sha256").digest(), "little")


def test_smsg_pow_sets_the_lowest_nonce_meeting_the_target():
    compact = 0x1F03FFFF
    target = (compact & 0x7FFFFF) << (8 * ((compact >> 24) - 3))
    msg = smsgSetPow(loadLibrary(), powMessage(2000), compact)
    nonce = int.from_bytes(msg[4:8], "little")
    assert powValue(msg) <= target
    assert msg[:4] == powValue(msg).to_bytes(32, "little")[:4]
    for n in range(nonce):
        assert powValue(msg[:4] + n.to_bytes(4, "little") + msg[8:]) > target


def test_smsg_pow_stops_on_abort():
    stop = threading.Event()
    threading.Timer(0.2, stop.set).start()
    with pytest.raises(EngineError, match="stopped"):
        smsgSetPow(loadLibrary(), powMessage(2000), 0x1B00FFFF, stop)
    with pytest.raises(EngineError, match="stopped"):
        smsgSetPow(loadLibrary(), powMessage(300), 0x2000FFFF, stop)


def test_smsg_pow_refuses_a_zero_target():
    with pytest.raises(EngineError, match="bad input"):
        smsgSetPow(loadLibrary(), powMessage(300), 0)
