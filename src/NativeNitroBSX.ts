import { NitroModules } from "react-native-nitro-modules";
import type {
  NitroBSX,
  NotificationPair,
  SignTxResult,
} from "./specs/NitroBSX.nitro";

export type {
  NotificationPair,
  SignOutcome,
  SignTxResult,
} from "./specs/NitroBSX.nitro";

const hybrid = NitroModules.createHybridObject<NitroBSX>("NitroBSX");

type Listener<T> = (payload: T) => void;
export type Subscription = { remove: () => void };

// Nitro takes a single callback per event, where the codegen EventEmitter took
// many and handed back a subscription. Both are restored here rather than
// pushed onto consumers: the native callback is registered once, on the first
// listener, and js fans out from there.
function makeEvent<T>(register: (callback: Listener<T>) => void) {
  const listeners = new Set<Listener<T>>();
  let registered = false;

  return (listener: Listener<T>): Subscription => {
    if (!registered) {
      // Snapshot before dispatch, so a listener removing itself while being
      // notified does not perturb the iteration.
      register((payload) => {
        for (const l of Array.from(listeners)) {
          l(payload);
        }
      });
      registered = true;
    }
    listeners.add(listener);
    return {
      remove: () => {
        listeners.delete(listener);
      },
    };
  };
}

export default {
  onMessage: makeEvent<NotificationPair>((cb) => hybrid.setOnMessage(cb)),
  onSettingsChanged: makeEvent<NotificationPair>((cb) =>
    hybrid.setOnSettingsChanged(cb)
  ),
  onBridgeState: makeEvent<boolean>((cb) => hybrid.setOnBridgeState(cb)),
  onStartup: makeEvent<string>((cb) => hybrid.setOnStartup(cb)),

  getVersionString: () => hybrid.getVersionString(),
  getSqliteVersion: () => hybrid.getSqliteVersion(),
  getCompiledCoins: () => hybrid.getCompiledCoins(),
  setGetKey: (callback: (key_id: string, coin: string) => string) =>
    hybrid.setGetKey(callback),
  // Promise, not string: nitro hands a callback's return value straight to
  // jsi::Value::asString and never awaits a thenable, so a sync signature turns
  // an async implementation into "Value is an object, expected a String".
  setSignTx: (
    callback: (psbt_hex: string, coin: string) => Promise<SignTxResult>
  ) => hybrid.setSignTx(callback),
  setGetBalance: (callback: (coin: string) => Promise<bigint>) =>
    hybrid.setGetBalance(callback),
  getPubkey: (vk: string) => hybrid.getPubkey(vk),
  getPubkeyID: (pk: string) => hybrid.getPubkeyID(pk),
  getKeyID: (vk: string) => hybrid.getKeyID(vk),
  setDataDir: (datadir_path: string) => hybrid.setDataDir(datadir_path),
  // All three must precede initialise(), as setDataDir does.
  setAppType: (app_type: number) => hybrid.setAppType(app_type),
  setMainExtkey: (extkey_hex: string) => hybrid.setMainExtkey(extkey_hex),
  setMainKeyPassword: (password: string) => hybrid.setMainKeyPassword(password),
  setRestoreMnemonic: (
    mnemonic: string,
    birthday: string,
    passphrase?: string,
    store_passphrase?: boolean
  ) =>
    hybrid.setRestoreMnemonic(mnemonic, birthday, passphrase, store_passphrase),
  setRestoreRefundAddress: (coin: string, address: string) =>
    hybrid.setRestoreRefundAddress(coin, address),
  setRestoreBirthday: (birthday: string) => hybrid.setRestoreBirthday(birthday),
  setSkipRecovery: () => hybrid.setSkipRecovery(),
  getMnemonic: (password: string) => hybrid.getMnemonic(password),
  changeMainKeyPassword: (old_password: string, password: string) =>
    hybrid.changeMainKeyPassword(old_password, password),
  getRandomBytes: (num_bytes: number) => hybrid.getRandomBytes(num_bytes),
  parseAmount: (coin: string, amount: string) =>
    hybrid.parseAmount(coin, amount),
  validateAddress: (coin: string, address: string) =>
    hybrid.validateAddress(coin, address),
  addressError: (coin: string, address: string) =>
    hybrid.addressError(coin, address),
  // Tests only, and absent from release builds; see the spec.
  startDebugRpc: (port: number) => hybrid.startDebugRpc(port),
  initialise: () => hybrid.initialise(),
  stop: () => hybrid.stop(),
  isRunning: () => hybrid.isRunning(),

  getInfo: () => hybrid.getInfo(),
  getMemStats: () => hybrid.getMemStats(),
  getCoinPrices: () => hybrid.getCoinPrices(),
  getRequestInfo: (request_id_hex: string) =>
    hybrid.getRequestInfo(request_id_hex),
  getSwapInfo: (swap_id_hex: string) => hybrid.getSwapInfo(swap_id_hex),
  listSwaps: () => hybrid.listSwaps(),
  listRequests: () => hybrid.listRequests(),
  getSettings: () => hybrid.getSettings(),
  setSettings: (data: any) => hybrid.setSettings(data),
  setDebugFlag: (data: any) => hybrid.setDebugFlag(data),
  /**
   * Whether the database holds an unfinished swap. Answerable with only
   * setDataDir() called, so a host can decide whether to start the core.
   */
  hasActiveSwaps: () => hybrid.hasActiveSwaps(),
  /** The outputs lock tx a will carry, as {address, value}, for the host to fund. */
  getSwapFundingOutputs: (coin: string, coinTo: string, amount: string) =>
    hybrid.getSwapFundingOutputs(coin, coinTo, amount),

  recordWalletLock: (
    request_id_hex: string,
    coin: string,
    txid_hex: string,
    vout: number,
    handle_hex: string,
    value: bigint
  ) =>
    hybrid.recordWalletLock(
      request_id_hex,
      coin,
      txid_hex,
      vout,
      handle_hex,
      value
    ),
  listWalletLocks: (unreleased_only: boolean) =>
    hybrid.listWalletLocks(unreleased_only),
  markWalletLockReleased: (
    request_id_hex: string,
    coin: string,
    txid_hex: string,
    vout: number
  ) => hybrid.markWalletLockReleased(request_id_hex, coin, txid_hex, vout),
  /**
   * Purges a swap, or a request and every swap under it, from the database.
   * Refused while the swap has not ended.
   */
  removeSwap: (swap_id_hex: string) => hybrid.removeSwap(swap_id_hex),
  removeRequest: (request_id_hex: string) =>
    hybrid.removeRequest(request_id_hex),
  abandonSwap: (swap_id_hex: string) => hybrid.abandonSwap(swap_id_hex),
  revokeOpenRequests: () => hybrid.revokeOpenRequests(),
  addCaCert: (label: string, host: string, port: number, pem: string) =>
    hybrid.addCaCert(label, host, port, pem),
  listCaCerts: () => hybrid.listCaCerts(),
  removeCaCert: (id: bigint) => hybrid.removeCaCert(id),
  listPinnedCerts: () => hybrid.listPinnedCerts(),
  removePinnedCert: (host: string, port: number) =>
    hybrid.removePinnedCert(host, port),
  savedAddresses: (coin: string) => hybrid.savedAddresses(coin),
  rememberAddress: (coin: string, address: string, label?: string) =>
    hybrid.rememberAddress(coin, address, label),
  forgetAddress: (coin: string, address: string) =>
    hybrid.forgetAddress(coin, address),
  createDeposit: (data: any) => hybrid.createDeposit(data),
  listDeposits: () => hybrid.listDeposits(),
  requestOffersEstimate: (data: any) => hybrid.requestOffersEstimate(data),
  getOffersEstimate: (message_id_hex: string) =>
    hybrid.getOffersEstimate(message_id_hex),
  requestDepositAgain: (
    deposit_id_hex: string,
    min_amount_to: bigint,
    coin_to?: string,
    address_to?: string
  ) =>
    hybrid.requestDepositAgain(
      deposit_id_hex,
      min_amount_to,
      coin_to,
      address_to
    ),
  cancelDeposit: (deposit_id_hex: string) =>
    hybrid.cancelDeposit(deposit_id_hex),
  setDepositRefundAddress: (deposit_id_hex: string, address: string) =>
    hybrid.setDepositRefundAddress(deposit_id_hex, address),
  rescueDeposit: (deposit_id_hex: string) =>
    hybrid.rescueDeposit(deposit_id_hex),
  rescanDeposits: (coin: string, from_date?: string, from_height?: number) =>
    hybrid.rescanDeposits(coin, from_date, from_height),
  stopDepositScan: (coin: string) => hybrid.stopDepositScan(coin),
  requestSwapRecovery: () => hybrid.requestSwapRecovery(),
  clearFailedBlocks: (coin: string) => hybrid.clearFailedBlocks(coin),
  /**
   * Regtest only. Clears all swap and chain data, leaving the settings intact,
   * so a new test can run against a new chain.
   */
  resetState: () => hybrid.resetState(),

  // Async: these can reach the getKey callback, which nitro always dispatches
  // to the js thread, so they must not themselves run on it.
  requestSwap: (data: any) => hybrid.requestSwap(data),
  acceptOffer: (offer_id_hex: string) => hybrid.acceptOffer(offer_id_hex),
};
