# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import multiprocessing
import threading

from mbsx_engine.engine import EngineError, XmrEngine

CALLS = (
    "addLockWatch",
    "removeWatch",
    "watchOutputs",
    "watchPool",
    "setLockSpendKey",
    "startLockSweep",
    "lockSweep",
    "dropSweep",
    "openWallet",
    "walletInfo",
    "walletAddress",
    "walletHistory",
    "walletFreeze",
    "fundLocks",
    "lockFunding",
    "walletOwnsAddress",
    "walletSend",
    "walletSendStatus",
    "walletLockEstimate",
    "walletReserveProof",
    "walletOutputs",
    "checkReserveProof",
    "reserveProofCheck",
    "setFeeKeys",
    "feeScan",
    "feePayments",
    "startTxMatch",
    "txMatch",
    "walletDropSend",
    "refreshTip",
    "status",
    "rekey",
)


def serve(conn, config: dict, password: str, lib_path: str | None) -> None:
    try:
        engine = XmrEngine(config, password, lib_path)
    except EngineError as e:
        conn.send(("error", str(e)))
        return
    conn.send(("ok", None))
    try:
        while True:
            try:
                name, args = conn.recv()
            except EOFError:
                return
            if name not in CALLS:
                conn.send(("error", f"Unknown call {name}"))
                continue
            try:
                conn.send(("ok", getattr(engine, name)(*args)))
            except EngineError as e:
                conn.send(("error", str(e)))
    finally:
        engine.close()


class EngineProcess:
    """XmrEngine in a child process; a call it dies in fails, the next restarts it."""

    def __init__(
        self,
        config: dict,
        password: str = "",
        lib_path: str | None = None,
        timeout: float = 60.0,
    ):
        self._config = config
        self._password = password
        self._lib_path = lib_path
        self._timeout = timeout
        self._ctx = multiprocessing.get_context("spawn")
        self._lock = threading.Lock()
        self._proc = None
        self._conn = None
        self._wallets = {}
        with self._lock:
            self._start()

    def _start(self) -> None:
        parent, child = self._ctx.Pipe()
        proc = self._ctx.Process(
            target=serve,
            args=(child, self._config, self._password, self._lib_path),
            daemon=True,
        )
        proc.start()
        child.close()
        self._proc, self._conn = proc, parent
        self._receive("start")
        # The engine keeps no wallet keys, so a restarted child is given them again
        for args in self._wallets.values():
            self._conn.send(("openWallet", args))
            self._receive("openWallet")

    def _stop(self) -> None:
        if self._conn is not None:
            self._conn.close()
        if self._proc is not None:
            self._proc.join(5)
            if self._proc.is_alive():
                self._proc.kill()
                self._proc.join()
        self._proc, self._conn = None, None

    def _receive(self, name: str):
        try:
            if not self._conn.poll(self._timeout):
                raise EngineError(f"{name}: no answer in {self._timeout}s")
            status, value = self._conn.recv()
        except (EOFError, OSError) as e:
            self._stop()
            raise EngineError(f"{name}: the engine process ended: {e}") from e
        except EngineError:
            self._stop()
            raise
        if status != "ok":
            if name == "start":
                self._stop()
            raise EngineError(value)
        return value

    def _call(self, name: str, *args):
        with self._lock:
            if self._proc is None or not self._proc.is_alive():
                self._stop()
                self._start()
            try:
                self._conn.send((name, args))
            except (BrokenPipeError, OSError) as e:
                self._stop()
                raise EngineError(f"{name}: the engine process ended: {e}") from e
            return self._receive(name)

    def pid(self) -> int | None:
        return None if self._proc is None else self._proc.pid

    def close(self) -> None:
        with self._lock:
            self._stop()

    def addLockWatch(
        self, key: bytes, view_key: bytes, spend_pubkey: bytes, start_height: int
    ) -> None:
        self._call("addLockWatch", key, view_key, spend_pubkey, start_height)

    def removeWatch(self, key: bytes) -> None:
        self._call("removeWatch", key)

    def watchOutputs(self, key: bytes) -> dict:
        return self._call("watchOutputs", key)

    def watchPool(self, key: bytes, refresh: bool = False) -> dict:
        return self._call("watchPool", key, refresh)

    def setLockSpendKey(self, key: bytes, spend_key: bytes) -> None:
        self._call("setLockSpendKey", key, spend_key)

    def startLockSweep(self, key: bytes, address: str, priority: int = 0) -> None:
        self._call("startLockSweep", key, address, priority)

    def lockSweep(self, key: bytes) -> dict:
        return self._call("lockSweep", key)

    def dropSweep(self, key: bytes) -> None:
        self._call("dropSweep", key)

    def openWallet(
        self, view_key: bytes, spend_key: bytes, restore_height: int
    ) -> dict:
        rv = self._call("openWallet", view_key, spend_key, restore_height)
        with self._lock:
            self._wallets[rv["wallet"]] = (view_key, spend_key, restore_height)
        return rv

    def walletInfo(self, wallet: bytes) -> dict:
        return self._call("walletInfo", wallet)

    def walletAddress(self, wallet: bytes, new_address: bool = False) -> str:
        return self._call("walletAddress", wallet, new_address)

    def walletHistory(self, wallet: bytes) -> list:
        return self._call("walletHistory", wallet)

    def walletOutputs(self, wallet: bytes) -> list:
        return self._call("walletOutputs", wallet)

    def walletFreeze(
        self, wallet: bytes, outputs: list[tuple[str, int]], frozen: bool = True
    ) -> None:
        self._call("walletFreeze", wallet, outputs, frozen)

    def fundLocks(
        self,
        wallet: bytes,
        locks: list[dict],
        outputs: list[dict] | None = None,
        priority: int = 0,
        inputs: list[tuple[str, int]] | None = None,
    ) -> dict:
        return self._call("fundLocks", wallet, locks, outputs, priority, inputs)

    def lockFunding(self, key: bytes) -> dict:
        return self._call("lockFunding", key)

    def walletOwnsAddress(self, wallet: bytes, address: str) -> bool:
        return self._call("walletOwnsAddress", wallet, address)

    def walletSend(
        self,
        wallet: bytes,
        address: str,
        amount: int = 0,
        subtract_fee: bool = False,
        sweep_all: bool = False,
        priority: int = 0,
        dry_run: bool = False,
    ) -> dict:
        return self._call(
            "walletSend",
            wallet,
            address,
            amount,
            subtract_fee,
            sweep_all,
            priority,
            dry_run,
        )

    def walletLockEstimate(
        self, wallet: bytes, amount: int = 0, payments: int = 1, priority: int = 0
    ) -> dict:
        return self._call("walletLockEstimate", wallet, amount, payments, priority)

    def walletReserveProof(
        self,
        wallet: bytes,
        amount: int,
        message: str,
        exclude=(),
        pick: str = "main_first",
    ) -> dict:
        return self._call(
            "walletReserveProof", wallet, amount, message, list(exclude), pick
        )

    def checkReserveProof(self, address: str, message: str, proof: str) -> int:
        return self._call("checkReserveProof", address, message, proof)

    def reserveProofCheck(self, check: int) -> dict:
        return self._call("reserveProofCheck", check)

    def setFeeKeys(self, fee_keys: list) -> None:
        self._call("setFeeKeys", fee_keys)

    def feeScan(self, from_height: int) -> None:
        self._call("feeScan", from_height)

    def feePayments(self) -> dict:
        return self._call("feePayments")

    def startTxMatch(self, txid: bytes, keys: list) -> int:
        return self._call("startTxMatch", txid, keys)

    def txMatch(self, match: int) -> dict:
        return self._call("txMatch", match)

    def walletSendStatus(self, wallet: bytes, send: int) -> dict:
        return self._call("walletSendStatus", wallet, send)

    def walletDropSend(self, wallet: bytes, send: int) -> None:
        self._call("walletDropSend", wallet, send)

    def refreshTip(self) -> None:
        self._call("refreshTip")

    def status(self) -> dict:
        return self._call("status")

    def rekey(self, password: str) -> None:
        self._call("rekey", password)
        self._password = password
