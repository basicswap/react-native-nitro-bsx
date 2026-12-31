import type { AnyMap, HybridObject, Int64 } from "react-native-nitro-modules";

export type NotificationPair = {
  type: string;
  data: string;
};

// 'later': the host can't sign now and the module asks again; 'refused' ends that swap step
export type SignOutcome = "signed" | "refused" | "later";

export type SignTxResult = {
  outcome: SignOutcome;
  tx_hex: string;
};

// Nitro has no equivalent of the codegen EventEmitter, so the module takes a
// single callback per event instead. The public onMessage(cb) => {remove()} API
// is kept, implemented over these in TS, so consumers are unaffected by the
// change and multiple subscribers still work.
export interface NitroBSX extends HybridObject<{ ios: "c++"; android: "c++" }> {
  getVersionString(): string;
  getSqliteVersion(): string;
  /** Every coin this build has, by ticker. Readable before initialise(). */
  getCompiledCoins(): string[];

  setOnMessage(callback: (payload: NotificationPair) => void): void;
  setOnSettingsChanged(callback: (payload: NotificationPair) => void): void;
  setOnBridgeState(callback: (connected: boolean) => void): void;
  // The step initialise() is on: config, database, swaps, block_index, anchors, servers,
  // then bridge until the first bridge connect attempt returns, then ready
  setOnStartup(callback: (step: string) => void): void;

  /**
   * Answers for key ids the module does not own - the funding prevouts the app
   * holds. Keys under the module's own extkey never reach this.
   */
  setGetKey(callback: (key_id: string, coin: string) => string): void;
  /**
   * Signs a transaction spending prevouts the host owns. The psbt is v2 and
   * carries the transaction with a witness utxo per input, so the host has
   * everything it needs to sign without being told how to pair them. Only a
   * coin configured with a host wallet reaches this; the module signs
   * everything it owns itself. A throw refuses, its message the swap's error.
   *
   * The return is a Promise because signing is: it reaches lnd over rpc. A
   * callback declared `=> string` has its return value handed straight to
   * jsi::Value::asString, which rejects the Promise an async function returns.
   * Declaring it here is what makes nitro chain `.then` on it instead, at the
   * cost of a Promise<Promise<T>> the native side awaits twice.
   */
  setSignTx(
    callback: (psbt_hex: string, coin: string) => Promise<SignTxResult>
  ): void;
  /**
   * The spendable balance of a coin the host holds, in the smallest unit. Only a
   * coin configured with a host wallet asks: the module cannot see a wallet it
   * does not own, and there is no other way for it to know what is fundable.
   *
   * Promise for the same reason as setSignTx — the host reaches its wallet over
   * rpc, so the callback is genuinely async.
   */
  setGetBalance(callback: (coin: string) => Promise<Int64>): void;
  getPubkey(vk: string): string;
  getPubkeyID(pk: string): string;
  getKeyID(vk: string): string;
  setDataDir(datadir_path: string): number;
  /**
   * Which host this is, as a level of the module's key paths. Must be set before
   * initialise(), and a value must never be reused for a different app.
   */
  setAppType(app_type: number): number;
  /**
   * The module's main extended key, serialised as 74 bytes of hex. Everything the
   * module owns derives from it. Must be set before initialise(); a module given
   * one never writes it to disk, and never generates one of its own.
   */
  setMainExtkey(extkey_hex: string): number;
  /**
   * Seals the module's stored extended key. Only used by a module that stores one
   * - a host that supplies its own key never writes it. Must be set before
   * initialise(); without it a fixed, public default is used.
   */
  setMainKeyPassword(password: string): number;
  /**
   * Before initialise(), on a datadir with no key; birthday: its UTC "yyyy-mm-dd". passphrase is
   * the phrase's BIP39 passphrase; store_passphrase seals it with the phrase.
   */
  setRestoreMnemonic(
    mnemonic: string,
    birthday: string,
    passphrase?: string,
    store_passphrase?: boolean
  ): number;
  /**
   * Before initialise(), with setMainExtkey on a datadir new to the key; birthday: the UTC
   * "yyyy-mm-dd" the key was made. The deposit scans and swap recovery then run as after
   * setRestoreMnemonic.
   */
  setRestoreBirthday(birthday: string): number;
  /** After setRestoreMnemonic or setRestoreBirthday: where the coin's recovered deposits are refunded. */
  setRestoreRefundAddress(coin: string, address: string): number;
  /**
   * Before initialise(): every enabled coin's pay-in scan is recorded done and
   * the swap recovery answered, so a key the user chose not to recover scans
   * and asks nothing. A coin enabled later still gets its first scan.
   */
  setSkipRecovery(): number;
  /** The phrase, birthday and passphrase (empty when none is kept) kept by the store_mnemonic setting. */
  getMnemonic(password: string): AnyMap;
  changeMainKeyPassword(old_password: string, password: string): AnyMap;
  /**
   * Cryptographically strong bytes as hex. Hermes has no global crypto, and a
   * host that needs to generate a secret should not have to reach for a weaker
   * source than the one the module already uses.
   */
  getRandomBytes(num_bytes: number): string;
  /**
   * A decimal amount in whole coins to the coin's smallest unit. The inverse of
   * the formatting the module displays with, so a value shown by one side and
   * typed into the other round-trips exactly. Throws rather than rounding when
   * the amount has more decimals than the coin has. Needs the coin's interface,
   * so only after initialise().
   */
  parseAmount(coin: string, amount: string): Int64;
  /**
   * Whether decodeAddress accepts the address for the coin's configured
   * network - the same check requestSwap will apply, so the ui can reject a
   * wrong-chain address before anything is leased. Needs the coin's
   * interface, so only after initialise().
   */
  validateAddress(coin: string, address: string): boolean;
  /**
   * Why validateAddress refuses an address: '' when it doesn't, 'base58' for
   * a base58 address on a coin that takes none, 'witness_version' for a
   * segwit version the coin can't pay, else 'invalid'.
   */
  addressError(coin: string, address: string): string;
  /**
   * Start the debug rpc listener, on loopback, so test_glueserver.py can drive
   * this module the way it drives BSXStandalone - with the host in the loop, so
   * the signing callback into the app is exercised too.
   *
   * Tests only. The native side is **compiled out** of a release build rather
   * than disabled (BSX_DEBUG_RPC), so this returns non-zero there.
   */
  startDebugRpc(port: number): number;
  initialise(): Promise<number>;
  stop(): number;
  isRunning(): boolean;

  // AnyMap rather than a generated struct: these carry the module's json
  // verbatim, and porting them unchanged keeps the app working against the new
  // bridge. New methods should declare a real type instead.
  getInfo(): AnyMap;
  getMemStats(): AnyMap;
  /**
   * The glue server's fiat price per coin: {currency, updated_at, prices}, where
   * prices maps a coin name to a decimal string. A coin the server has no price
   * for is absent rather than zero, so a caller must handle a missing one - and
   * the whole set is replaced by each message, so nothing here goes stale
   * silently. Empty until the first handshake.
   */
  getCoinPrices(): AnyMap;
  getRequestInfo(request_id_hex: string): AnyMap;
  getSwapInfo(swap_id_hex: string): AnyMap;
  listSwaps(): AnyMap;
  listRequests(): AnyMap;
  getSettings(): AnyMap;
  setSettings(data: AnyMap): AnyMap;
  setDebugFlag(data: AnyMap): AnyMap;

  /**
   * Whether the database holds a swap that has not finished.
   *
   * Answerable with only setDataDir() called, so a host can decide whether to
   * start the core at all - starting it to find out is what this avoids. False
   * when there is no database yet, and equally valid on a running core.
   *
   * The answer comes from the swapstates table, which is the only definition of
   * "finished" there is. A host keeping its own list of terminal states keeps a
   * second one, and the two drift.
   */
  hasActiveSwaps(): AnyMap;

  /** The outputs lock tx a will carry, as {address, value}, for the host to fund. */
  getSwapFundingOutputs(coin: string, coinTo: string, amount: string): AnyMap;

  /**
   * The host wallet's lock on one coin funding a request.
   *
   * `handle` is opaque: whatever the wallet needs back to undo the lock, stored
   * as given and never interpreted. Recording it here rather than in the host
   * is what lets the right lock be undone for the right request after a
   * restart, and after the request itself is deleted - the rows outlive it.
   *
   * A coin locked again replaces its earlier row, so the last lock wins.
   */
  recordWalletLock(
    request_id_hex: string,
    coin: string,
    txid_hex: string,
    vout: number,
    handle_hex: string,
    value: Int64
  ): AnyMap;
  /** Every lock, or only those not yet released. */
  listWalletLocks(unreleased_only: boolean): AnyMap;
  /** Refused unless the lock is still held by this request. */
  markWalletLockReleased(
    request_id_hex: string,
    coin: string,
    txid_hex: string,
    vout: number
  ): AnyMap;

  /**
   * Purges a swap, or a request and every swap under it, from the database.
   */
  removeSwap(swap_id_hex: string): AnyMap;
  removeRequest(request_id_hex: string): AnyMap;
  /**
   * Stops a swap where it stands, as bsx's abandon bid does: nothing is refunded or swept.
   */
  abandonSwap(swap_id_hex: string): AnyMap;
  revokeOpenRequests(): AnyMap;

  /**
   * Trust anchors for verify_certs_mode optional and strict.
   *
   * An empty host makes the anchor general. A host confines it to that server,
   * and one that names a server replaces the general anchors for it rather than
   * adding to them: openssl req -x509 sets CA:TRUE, so supplying a self-signed
   * server certificate is meant to narrow what may vouch for it.
   */
  addCaCert(label: string, host: string, port: number, pem: string): AnyMap;
  listCaCerts(): AnyMap;
  removeCaCert(id: Int64): AnyMap;
  listPinnedCerts(): AnyMap;
  removePinnedCert(host: string, port: number): AnyMap;
  /** The coin's saved addresses, the most recently used first: {addresses: [{address, label, last_used_at}]}. */
  savedAddresses(coin: string): AnyMap;
  /** Saves the address, or marks it used; a label replaces the saved one, none keeps it. */
  rememberAddress(coin: string, address: string, label?: string): AnyMap;
  forgetAddress(coin: string, address: string): AnyMap;

  /**
   * Pay-in: an address of the module's own for the user to pay from another
   * wallet. Once the payment confirms the module requests a swap spending all
   * of it, and sweeps it back to refund_address when no swap takes it.
   *
   * data: coin_from, amount_from, coin_to, min_amount_to, refund_address,
   * address_to, and optionally referrer: who sent the user, "" for none;
   * letters, digits and ._-, at most 64 bytes. Also optional:
   * min_reputation: 0 to 100, the lowest an offer's offerer or provider may
   * have, 50 when left out; 50 is one without a record at this size.
   * min_lock_time: seconds, the shortest first lock an offer may have; 0, the
   * default, takes any the module does.
   */
  createDeposit(data: AnyMap): AnyMap;
  listDeposits(): AnyMap;
  /**
   * Asks the glue what a pay-in like this would be offered now, before it is
   * paid. data as createDeposit's. Returns message_id; asked again within 12
   * seconds with other amounts, an error and retry_in seconds.
   */
  requestOffersEstimate(data: AnyMap): AnyMap;
  /**
   * state: waiting, answered with num_private, num_providers, num_bridged and
   * num_below_minimum, or none when the glue never answered.
   */
  getOffersEstimate(message_id_hex: string): AnyMap;
  /** A new floor, in sats of coin_to, for a paused pay-in; a RECOVERED one also names coin_to. */
  requestDepositAgain(
    deposit_id_hex: string,
    min_amount_to: Int64,
    coin_to?: string,
    address_to?: string
  ): AnyMap;
  /** Refused once a swap is under way, or while the deposit has no refund address. */
  cancelDeposit(deposit_id_hex: string): AnyMap;
  /** Refused once the deposit has one. */
  setDepositRefundAddress(deposit_id_hex: string, address: string): AnyMap;
  /** Sweeps the listed coins to the refund address on the server's heights, unproven. */
  rescueDeposit(deposit_id_hex: string): AnyMap;
  /** Refused while the coin's scan runs; XMR needs from_height or from_date, a UTC "yyyy-mm-dd". */
  rescanDeposits(
    coin: string,
    from_date?: string,
    from_height?: number
  ): AnyMap;
  /** XMR only; stopped_at is where a rescan can pick up, -1 before the scan found its start. */
  stopDepositScan(coin: string): AnyMap;
  /** Asks the glue for this app's open swaps again; a restored app asks once by itself. */
  requestSwapRecovery(): AnyMap;
  /** Lets blocks refused for a fault in the block itself become best again, and verifies them anew. */
  clearFailedBlocks(coin: string): AnyMap;

  // Async because they can reach the getKey callback, and nitro callbacks are
  // always dispatched to the js thread: awaiting one from the js thread would
  // deadlock. Running them off it leaves the js thread free to answer. These
  // are the two methods that hold SyncJsiCallGuard in the TurboModule.
  /** data may name a referrer, min_reputation and min_lock_time, as createDeposit's does. */
  requestSwap(data: AnyMap): Promise<AnyMap>;
  /**
   * Accept one of the offers listed in getRequestInfo, private or bridged. This
   * is the user's one decision: the swap it brings back is signed without
   * another.
   */
  acceptOffer(offer_id_hex: string): Promise<AnyMap>;

  /**
   * Regtest only. Clears all swap and chain data, leaving the settings intact,
   * so a new test can run against a new chain.
   * Stays sync: it never calls out to js, and guards the joining thread with
   * m_stopping instead.
   */
  resetState(): AnyMap;
}
