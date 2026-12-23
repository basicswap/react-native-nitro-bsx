# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import ctypes
import json
import os
import sys
import threading

LIB_NAME = (
    "libmbsx_xmr_engine.dylib" if sys.platform == "darwin" else "libmbsx_xmr_engine.so"
)
LIB_ENV = "MBSX_XMR_ENGINE_LIB"


class EngineError(Exception):
    pass


def libraryPath(lib_path: str | None = None) -> str:
    if lib_path:
        return lib_path
    return os.environ.get(LIB_ENV) or os.path.join(os.path.dirname(__file__), LIB_NAME)


def loadLibrary(lib_path: str | None = None) -> ctypes.CDLL:
    lib = ctypes.CDLL(libraryPath(lib_path))
    out = ctypes.POINTER(ctypes.c_void_p)
    handle = ctypes.c_void_p
    signatures = {
        "xe_open": [
            ctypes.POINTER(handle),
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_size_t,
            out,
        ],
        "xe_close": [handle],
        "xe_add_lock_watch": [
            handle,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_uint64,
            out,
        ],
        "xe_remove_watch": [handle, ctypes.c_char_p, ctypes.c_size_t, out],
        "xe_watch_outputs": [handle, ctypes.c_char_p, ctypes.c_size_t, out, out],
        "xe_watch_pool": [
            handle,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_int,
            out,
            out,
        ],
        "xe_set_lock_spend_key": [
            handle,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
            out,
        ],
        "xe_start_lock_sweep": [
            handle,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
            ctypes.c_uint32,
            out,
        ],
        "xe_lock_sweep": [handle, ctypes.c_char_p, ctypes.c_size_t, out, out],
        "xe_drop_sweep": [handle, ctypes.c_char_p, ctypes.c_size_t, out],
        "xe_open_wallet": [
            handle,
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_int64,
            out,
            out,
        ],
        "xe_wallet_info": [handle, ctypes.c_char_p, ctypes.c_size_t, out, out],
        "xe_wallet_address": [
            handle,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_int,
            out,
            out,
        ],
        "xe_wallet_history": [handle, ctypes.c_char_p, ctypes.c_size_t, out, out],
        "xe_wallet_outputs": [handle, ctypes.c_char_p, ctypes.c_size_t, out, out],
        "xe_wallet_freeze": [
            handle,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
            out,
        ],
        "xe_fund_locks": [
            handle,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
            out,
            out,
        ],
        "xe_lock_funding": [handle, ctypes.c_char_p, ctypes.c_size_t, out, out],
        "xe_wallet_owns_address": [
            handle,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
            out,
            out,
        ],
        "xe_wallet_send": [
            handle,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
            out,
            out,
        ],
        "xe_wallet_lock_estimate": [
            handle,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
            out,
            out,
        ],
        "xe_wallet_reserve_proof": [
            handle,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
            out,
            out,
        ],
        "xe_check_reserve_proof": [handle, ctypes.c_char_p, out, out],
        "xe_reserve_proof_check": [handle, ctypes.c_int64, out, out],
        "xe_set_fee_keys": [handle, ctypes.c_char_p, out],
        "xe_fee_scan": [handle, ctypes.c_int64, out],
        "xe_fee_payments": [handle, out, out],
        "xe_start_tx_match": [handle, ctypes.c_char_p, out, out],
        "xe_tx_match": [handle, ctypes.c_int64, out, out],
        "xe_wallet_send_status": [
            handle,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_int64,
            out,
            out,
        ],
        "xe_wallet_drop_send": [
            handle,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_int64,
            out,
        ],
        "xe_refresh_tip": [handle, out],
        "xe_status": [handle, out],
        "xe_rekey": [handle, ctypes.c_char_p, ctypes.c_size_t, out],
        "xe_free": [ctypes.c_void_p],
        "xe_smsg_set_pow": [
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_int),
        ],
    }
    for name, argtypes in signatures.items():
        fn = getattr(lib, name)
        fn.argtypes = argtypes
        fn.restype = None if name in ("xe_close", "xe_free") else ctypes.c_int
    return lib


SMSG_POW_ERRORS = {1: "bad input", 2: "stopped", 3: "no nonce meets the target"}


def smsgSetPow(lib: ctypes.CDLL, smsg: bytes, compact_target: int, abort=None) -> bytes:
    """smsg with its PoW hash and lowest nonce set by the engine's threads; abort, a
    threading.Event, stops it."""
    buf = ctypes.create_string_buffer(smsg, len(smsg))
    flag = ctypes.c_int(1 if abort is not None and abort.is_set() else 0)
    result: dict = {}

    def run() -> None:
        result["rv"] = lib.xe_smsg_set_pow(
            buf, len(smsg), compact_target, ctypes.byref(flag)
        )

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    while True:
        worker.join(0.1)
        if not worker.is_alive():
            break
        if abort is not None and abort.is_set():
            flag.value = 1
    rv: int = result.get("rv", 1)
    if rv != 0:
        raise EngineError(f"xe_smsg_set_pow: {SMSG_POW_ERRORS.get(rv, rv)}")
    return buf.raw


class XmrEngine:
    def __init__(self, config: dict, password: str = "", lib_path: str | None = None):
        self._lib = loadLibrary(lib_path)
        self._handle = ctypes.c_void_p()
        pw: bytes = password.encode()
        self._call(
            "xe_open",
            ctypes.byref(self._handle),
            json.dumps(config).encode(),
            pw,
            len(pw),
        )

    def _take(self, ptr: ctypes.c_void_p) -> str:
        if not ptr.value:
            return ""
        try:
            return ctypes.string_at(ptr.value).decode()
        finally:
            self._lib.xe_free(ptr)

    def _call(self, name: str, *args, result: bool = False) -> str:
        error = ctypes.c_void_p()
        out = ctypes.c_void_p()
        extra = (
            (ctypes.byref(out), ctypes.byref(error))
            if result
            else (ctypes.byref(error),)
        )
        rv: int = getattr(self._lib, name)(*args, *extra)
        if rv != 0:
            message: str = self._take(error)
            raise EngineError(f"{name}: {message or 'failed'}")
        return self._take(out) if result else ""

    def close(self) -> None:
        if self._handle:
            self._lib.xe_close(self._handle)
            self._handle = ctypes.c_void_p()

    def __del__(self):
        self.close()

    def addLockWatch(
        self, key: bytes, view_key: bytes, spend_pubkey: bytes, start_height: int
    ) -> None:
        """view_key big endian, as basicswap holds it."""
        if len(view_key) != 32 or len(spend_pubkey) != 32:
            raise EngineError(
                "A watch needs a 32 byte view key and a 32 byte spend pubkey"
            )
        self._call(
            "xe_add_lock_watch",
            self._handle,
            key,
            len(key),
            view_key,
            spend_pubkey,
            start_height,
        )

    def removeWatch(self, key: bytes) -> None:
        self._call("xe_remove_watch", self._handle, key, len(key))

    def watchOutputs(self, key: bytes) -> dict:
        return json.loads(
            self._call("xe_watch_outputs", self._handle, key, len(key), result=True)
        )

    def watchPool(self, key: bytes, refresh: bool = False) -> dict:
        """What txs still in a daemon's pool pay the watch: "payments", each txid, index,
        amount and unlock_time, and "reads", how often the whole pool was read, 0 until
        it was. With refresh the pool is read anew: what is in it now is in the payments
        once reads has gone up."""
        return json.loads(
            self._call(
                "xe_watch_pool", self._handle, key, len(key), int(refresh), result=True
            )
        )

    def setLockSpendKey(self, key: bytes, spend_key: bytes) -> None:
        """spend_key big endian; the watch rescans from its first start, finding its spends."""
        if len(spend_key) != 32:
            raise EngineError("A spend key is 32 bytes")
        self._call("xe_set_lock_spend_key", self._handle, key, len(key), spend_key)

    def startLockSweep(self, key: bytes, address: str, priority: int = 0) -> None:
        self._call(
            "xe_start_lock_sweep",
            self._handle,
            key,
            len(key),
            address.encode(),
            priority,
        )

    def lockSweep(self, key: bytes) -> dict:
        return json.loads(
            self._call("xe_lock_sweep", self._handle, key, len(key), result=True)
        )

    def dropSweep(self, key: bytes) -> None:
        self._call("xe_drop_sweep", self._handle, key, len(key))

    def openWallet(
        self, view_key: bytes, spend_key: bytes, restore_height: int
    ) -> dict:
        """Keys big endian; returns the wallet's hex key and its address."""
        if len(view_key) != 32 or len(spend_key) != 32:
            raise EngineError(
                "A wallet needs a 32 byte view key and a 32 byte spend key"
            )
        return json.loads(
            self._call(
                "xe_open_wallet",
                self._handle,
                view_key,
                spend_key,
                restore_height,
                result=True,
            )
        )

    def walletInfo(self, wallet: bytes) -> dict:
        return json.loads(
            self._call("xe_wallet_info", self._handle, wallet, len(wallet), result=True)
        )

    def walletAddress(self, wallet: bytes, new_address: bool = False) -> str:
        return json.loads(
            self._call(
                "xe_wallet_address",
                self._handle,
                wallet,
                len(wallet),
                1 if new_address else 0,
                result=True,
            )
        )["address"]

    def walletHistory(self, wallet: bytes) -> list:
        return json.loads(
            self._call(
                "xe_wallet_history", self._handle, wallet, len(wallet), result=True
            )
        )["transactions"]

    def walletOutputs(self, wallet: bytes) -> list:
        """Each unspent output: txid, index, amount, subaddress, key_image,
        global_index, height, spendable, frozen."""
        return json.loads(
            self._call(
                "xe_wallet_outputs", self._handle, wallet, len(wallet), result=True
            )
        )["outputs"]

    def walletFreeze(
        self, wallet: bytes, outputs: list[tuple[str, int]], frozen: bool = True
    ) -> None:
        """Freezes outputs, each (txid hex, index), or thaws them.  Frozen, they stay out
        of the wallet's balance, sends, estimates and proofs, after a restart too, until
        thawed or named in fundLocks' inputs.  Raises having frozen none when one is
        spent, in a send or frozen already."""
        request = {"outputs": [list(o) for o in outputs], "frozen": frozen}
        self._call(
            "xe_wallet_freeze",
            self._handle,
            wallet,
            len(wallet),
            json.dumps(request).encode(),
        )

    def fundLocks(
        self,
        wallet: bytes,
        locks: list[dict],
        outputs: list[dict] | None = None,
        priority: int = 0,
        inputs: list[tuple[str, int]] | None = None,
    ) -> dict:
        """One tx from wallet paying each lock {key, view_key (big endian),
        spend_pubkey, start_height, amount} and each output {address, amount}, in
        atomic units.  Locks funded before get their stored tx sent again; once that
        fails too, a tx spending all its inputs replaces it.  A new funding spends
        inputs, each (txid hex, index) and frozen or not, before any other output, as
        many as it needs, passing over those it can't spend.  Returns a new funding's
        planned fee, change and amount, else {txid} (empty while it's built) and
        replaces; lockFunding follows its progress."""
        request = {
            "locks": [
                {
                    "key": lock["key"].hex(),
                    "view_key": lock["view_key"].hex(),
                    "spend_pubkey": lock["spend_pubkey"].hex(),
                    "start_height": lock["start_height"],
                    "amount": lock["amount"],
                }
                for lock in locks
            ],
            "outputs": outputs or [],
            "inputs": [list(i) for i in inputs or []],
            "priority": priority,
        }
        return json.loads(
            self._call(
                "xe_fund_locks",
                self._handle,
                wallet,
                len(wallet),
                json.dumps(request).encode(),
                result=True,
            )
        )

    def walletOwnsAddress(self, wallet: bytes, address: str) -> bool:
        return json.loads(
            self._call(
                "xe_wallet_owns_address",
                self._handle,
                wallet,
                len(wallet),
                address.encode(),
                result=True,
            )
        )["mine"]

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
        """Starts a send, in atomic units, which may take several txs: {send, parts},
        or a dry run's plan {fee, change, amount, parts, weight}."""
        request = {
            "address": address,
            "amount": amount,
            "subtract_fee": subtract_fee,
            "sweep_all": sweep_all,
            "priority": priority,
            "dry_run": dry_run,
        }
        return json.loads(
            self._call(
                "xe_wallet_send",
                self._handle,
                wallet,
                len(wallet),
                json.dumps(request).encode(),
                result=True,
            )
        )

    def walletLockEstimate(
        self, wallet: bytes, amount: int = 0, payments: int = 1, priority: int = 0
    ) -> dict:
        """As a lock funding of amount over payments outputs: its fee, or error where it
        couldn't be built, and max_amount, the most one tx can pay."""
        request = {"amount": amount, "payments": payments, "priority": priority}
        return json.loads(
            self._call(
                "xe_wallet_lock_estimate",
                self._handle,
                wallet,
                len(wallet),
                json.dumps(request).encode(),
                result=True,
            )
        )

    def walletReserveProof(
        self,
        wallet: bytes,
        amount: int,
        message: str,
        exclude=(),
        pick: str = "main_first",
    ) -> dict:
        """wallet2's reserve proof (V2) of amount from this wallet's spendable outputs,
        naming none of exclude, (txid bytes, index) each: {proof, total, outputs}.
        pick: all, main_first or main; a subaddress output reveals its subaddress."""
        request = {
            "amount": amount,
            "message": message,
            "exclude": [[txid.hex(), index] for txid, index in exclude],
            "pick": pick,
        }
        return json.loads(
            self._call(
                "xe_wallet_reserve_proof",
                self._handle,
                wallet,
                len(wallet),
                json.dumps(request).encode(),
                result=True,
            )
        )

    def checkReserveProof(self, address: str, message: str, proof: str) -> int:
        """Starts wallet2's check_reserve_proof through the daemons; reserveProofCheck
        reads it by the id returned."""
        request = {"address": address, "message": message, "proof": proof}
        return json.loads(
            self._call(
                "xe_check_reserve_proof",
                self._handle,
                json.dumps(request).encode(),
                result=True,
            )
        )["check"]

    def reserveProofCheck(self, check: int) -> dict:
        """state: checking, done (with good, total and spent) or failed (with error). A
        finished check is dropped once read."""
        return json.loads(
            self._call("xe_reserve_proof_check", self._handle, check, result=True)
        )

    def setFeeKeys(self, fee_keys: list) -> None:
        """fee_keys: (address, view_key) pairs, main addresses and view keys big endian as
        basicswap holds them; the set the engine keeps, replacing the one before."""
        request = {
            "fee_keys": [
                {"address": address, "view_key": view_key.hex()}
                for address, view_key in fee_keys
            ]
        }
        self._call("xe_set_fee_keys", self._handle, json.dumps(request).encode())

    def feeScan(self, from_height: int) -> None:
        """Every block from from_height is scanned for payments to the fee keys; a
        negative height stops it."""
        self._call("xe_fee_scan", self._handle, from_height)

    def feePayments(self) -> dict:
        """scanning, scanned_height and payments: [{address, txid, index, height,
        amount}]."""
        return json.loads(self._call("xe_fee_payments", self._handle, result=True))

    def startTxMatch(self, txid: bytes, keys: list) -> int:
        """keys: (key, view_key, spend_pubkey) triples, view keys big endian; txMatch
        reads it by the id returned."""
        request = {
            "txid": txid.hex(),
            "keys": [
                {
                    "key": key.hex(),
                    "view_key": view_key.hex(),
                    "spend_pubkey": spend_pubkey.hex(),
                }
                for key, view_key, spend_pubkey in keys
            ],
        }
        return json.loads(
            self._call(
                "xe_start_tx_match",
                self._handle,
                json.dumps(request).encode(),
                result=True,
            )
        )["match"]

    def txMatch(self, match: int) -> dict:
        """state: checking, done (with outputs: [{key, index, amount}], each output a
        key decodes) or failed (with error). A finished match is dropped once read."""
        return json.loads(self._call("xe_tx_match", self._handle, match, result=True))

    def walletSendStatus(self, wallet: bytes, send: int) -> dict:
        """{parts: [{state, txid, amount, fee, error}]}, kept until walletDropSend."""
        return json.loads(
            self._call(
                "xe_wallet_send_status",
                self._handle,
                wallet,
                len(wallet),
                send,
                result=True,
            )
        )

    def walletDropSend(self, wallet: bytes, send: int) -> None:
        self._call("xe_wallet_drop_send", self._handle, wallet, len(wallet), send)

    def lockFunding(self, key: bytes) -> dict:
        """state: none, stored, building, built, sending, sent, mined or failed."""
        return json.loads(
            self._call("xe_lock_funding", self._handle, key, len(key), result=True)
        )

    def refreshTip(self) -> None:
        self._call("xe_refresh_tip", self._handle)

    def status(self) -> dict:
        out = ctypes.c_void_p()
        if self._lib.xe_status(self._handle, ctypes.byref(out)) != 0:
            raise EngineError("xe_status: failed")
        return json.loads(self._take(out))

    def rekey(self, password: str) -> None:
        pw: bytes = password.encode()
        self._call("xe_rekey", self._handle, pw, len(pw))
