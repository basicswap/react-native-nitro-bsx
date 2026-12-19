"use strict";

Object.defineProperty(exports, "__esModule", {
  value: true
});
exports.default = void 0;
var _reactNativeNitroModules = require("react-native-nitro-modules");
const hybrid = _reactNativeNitroModules.NitroModules.createHybridObject("NitroBSX");
// Nitro takes a single callback per event, where the codegen EventEmitter took
// many and handed back a subscription. Both are restored here rather than
// pushed onto consumers: the native callback is registered once, on the first
// listener, and js fans out from there.
function makeEvent(register) {
  const listeners = new Set();
  let registered = false;
  return listener => {
    if (!registered) {
      // Snapshot before dispatch, so a listener removing itself while being
      // notified does not perturb the iteration.
      register(payload => {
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
      }
    };
  };
}
var _default = exports.default = {
  onMessage: makeEvent(cb => hybrid.setOnMessage(cb)),
  onSettingsChanged: makeEvent(cb => hybrid.setOnSettingsChanged(cb)),
  onBridgeState: makeEvent(cb => hybrid.setOnBridgeState(cb)),
  onStartup: makeEvent(cb => hybrid.setOnStartup(cb)),
  getVersionString: () => hybrid.getVersionString(),
  getSqliteVersion: () => hybrid.getSqliteVersion(),
  getCompiledCoins: () => hybrid.getCompiledCoins(),
  setGetKey: callback => hybrid.setGetKey(callback),
  // Promise, not string: nitro hands a callback's return value straight to
  // jsi::Value::asString and never awaits a thenable, so a sync signature turns
  // an async implementation into "Value is an object, expected a String".
  setSignTx: callback => hybrid.setSignTx(callback),
  setGetBalance: callback => hybrid.setGetBalance(callback),
  getPubkey: vk => hybrid.getPubkey(vk),
  getPubkeyID: pk => hybrid.getPubkeyID(pk),
  getKeyID: vk => hybrid.getKeyID(vk),
  setDataDir: datadir_path => hybrid.setDataDir(datadir_path),
  // All three must precede initialise(), as setDataDir does.
  setAppType: app_type => hybrid.setAppType(app_type),
  setMainExtkey: extkey_hex => hybrid.setMainExtkey(extkey_hex),
  setMainKeyPassword: password => hybrid.setMainKeyPassword(password),
  setRestoreMnemonic: (mnemonic, birthday, passphrase, store_passphrase) => hybrid.setRestoreMnemonic(mnemonic, birthday, passphrase, store_passphrase),
  setRestoreRefundAddress: (coin, address) => hybrid.setRestoreRefundAddress(coin, address),
  setRestoreBirthday: birthday => hybrid.setRestoreBirthday(birthday),
  setSkipRecovery: () => hybrid.setSkipRecovery(),
  getMnemonic: password => hybrid.getMnemonic(password),
  changeMainKeyPassword: (old_password, password) => hybrid.changeMainKeyPassword(old_password, password),
  getRandomBytes: num_bytes => hybrid.getRandomBytes(num_bytes),
  parseAmount: (coin, amount) => hybrid.parseAmount(coin, amount),
  validateAddress: (coin, address) => hybrid.validateAddress(coin, address),
  addressError: (coin, address) => hybrid.addressError(coin, address),
  // Tests only, and absent from release builds; see the spec.
  startDebugRpc: port => hybrid.startDebugRpc(port),
  initialise: () => hybrid.initialise(),
  stop: () => hybrid.stop(),
  isRunning: () => hybrid.isRunning(),
  getInfo: () => hybrid.getInfo(),
  getMemStats: () => hybrid.getMemStats(),
  getCoinPrices: () => hybrid.getCoinPrices(),
  getRequestInfo: request_id_hex => hybrid.getRequestInfo(request_id_hex),
  getSwapInfo: swap_id_hex => hybrid.getSwapInfo(swap_id_hex),
  listSwaps: () => hybrid.listSwaps(),
  listRequests: () => hybrid.listRequests(),
  getSettings: () => hybrid.getSettings(),
  setSettings: data => hybrid.setSettings(data),
  setDebugFlag: data => hybrid.setDebugFlag(data),
  /**
   * Whether the database holds an unfinished swap. Answerable with only
   * setDataDir() called, so a host can decide whether to start the core.
   */
  hasActiveSwaps: () => hybrid.hasActiveSwaps(),
  /** The outputs lock tx a will carry, as {address, value}, for the host to fund. */
  getSwapFundingOutputs: (coin, coinTo, amount) => hybrid.getSwapFundingOutputs(coin, coinTo, amount),
  recordWalletLock: (request_id_hex, coin, txid_hex, vout, handle_hex, value) => hybrid.recordWalletLock(request_id_hex, coin, txid_hex, vout, handle_hex, value),
  listWalletLocks: unreleased_only => hybrid.listWalletLocks(unreleased_only),
  markWalletLockReleased: (request_id_hex, coin, txid_hex, vout) => hybrid.markWalletLockReleased(request_id_hex, coin, txid_hex, vout),
  /**
   * Purges a swap, or a request and every swap under it, from the database.
   * Refused while the swap has not ended.
   */
  removeSwap: swap_id_hex => hybrid.removeSwap(swap_id_hex),
  removeRequest: request_id_hex => hybrid.removeRequest(request_id_hex),
  abandonSwap: swap_id_hex => hybrid.abandonSwap(swap_id_hex),
  revokeOpenRequests: () => hybrid.revokeOpenRequests(),
  addCaCert: (label, host, port, pem) => hybrid.addCaCert(label, host, port, pem),
  listCaCerts: () => hybrid.listCaCerts(),
  removeCaCert: id => hybrid.removeCaCert(id),
  listPinnedCerts: () => hybrid.listPinnedCerts(),
  removePinnedCert: (host, port) => hybrid.removePinnedCert(host, port),
  savedAddresses: coin => hybrid.savedAddresses(coin),
  rememberAddress: (coin, address, label) => hybrid.rememberAddress(coin, address, label),
  forgetAddress: (coin, address) => hybrid.forgetAddress(coin, address),
  createDeposit: data => hybrid.createDeposit(data),
  listDeposits: () => hybrid.listDeposits(),
  requestOffersEstimate: data => hybrid.requestOffersEstimate(data),
  getOffersEstimate: message_id_hex => hybrid.getOffersEstimate(message_id_hex),
  requestDepositAgain: (deposit_id_hex, min_amount_to, coin_to, address_to) => hybrid.requestDepositAgain(deposit_id_hex, min_amount_to, coin_to, address_to),
  cancelDeposit: deposit_id_hex => hybrid.cancelDeposit(deposit_id_hex),
  setDepositRefundAddress: (deposit_id_hex, address) => hybrid.setDepositRefundAddress(deposit_id_hex, address),
  rescueDeposit: deposit_id_hex => hybrid.rescueDeposit(deposit_id_hex),
  rescanDeposits: (coin, from_date, from_height) => hybrid.rescanDeposits(coin, from_date, from_height),
  stopDepositScan: coin => hybrid.stopDepositScan(coin),
  requestSwapRecovery: () => hybrid.requestSwapRecovery(),
  clearFailedBlocks: coin => hybrid.clearFailedBlocks(coin),
  /**
   * Regtest only. Clears all swap and chain data, leaving the settings intact,
   * so a new test can run against a new chain.
   */
  resetState: () => hybrid.resetState(),
  // Async: these can reach the getKey callback, which nitro always dispatches
  // to the js thread, so they must not themselves run on it.
  requestSwap: data => hybrid.requestSwap(data),
  acceptOffer: offer_id_hex => hybrid.acceptOffer(offer_id_hex)
};
//# sourceMappingURL=NativeNitroBSX.js.map