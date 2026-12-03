# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import os
import signal
import time

import pytest

from mbsx_engine import EngineError, EngineProcess, XmrEngine

PLAIN_HEADER = b"SQLite format 3\x00"
VIEW_KEY = bytes(range(1, 33))
SPEND_PUBKEY = bytes.fromhex("58" + "66" * 31)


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
        ({"daemons": ["https://127.0.0.1:1"]}, "Only http:// daemons"),
        ({"daemons": []}, "No daemons"),
        ({"db_path": ""}, "No db_path"),
    ],
)
def test_a_bad_config_is_refused(tmp_path, fields, message):
    with pytest.raises(EngineError, match=message):
        XmrEngine(config(tmp_path, **fields))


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
