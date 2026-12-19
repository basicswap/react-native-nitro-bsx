#pragma once

#include "HybridNitroBSXSpec.hpp"

#include <atomic>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "BSXModule.h"
#ifdef BSX_DEBUG_RPC
#include "debug_rpc.h"
#endif

namespace margelo::nitro::nitrobsx {

// Nitro dispatches every callback to the js thread itself, so unlike the
// TurboModule this class never touches a CallInvoker and never holds a
// jsi::Runtime. The methods that can reach the getKey callback, initialise,
// requestSwap and acceptOffer, return a Promise and so run off the js thread -
// which is what makes awaiting that callback safe.
class HybridNitroBSX : public HybridNitroBSXSpec, public bsx::BSXModule {
  public:
    HybridNitroBSX() : HybridObject(TAG) {};
    ~HybridNitroBSX() override;

    void notifyMessage(const char *type, const std::string &message) override;
    void notifyEvent(const bsx::Event &event) override;
    void notifySettingsChanged() override;
    void notifyBridgeState(bool connected) override;
    void notifyStartup(const char *step) override;

    int getNewKey(std::vector<unsigned char> &key) override;

    std::string getVersionString() override;
    std::string getSqliteVersion() override;
    std::vector<std::string> getCompiledCoins() override;

    void setOnMessage(const std::function<void(const NotificationPair &)> &callback) override;
    void
    setOnSettingsChanged(const std::function<void(const NotificationPair &)> &callback) override;
    void setOnBridgeState(const std::function<void(bool)> &callback) override;
    void setOnStartup(const std::function<void(const std::string &)> &callback) override;
    void setGetKey(const std::function<std::shared_ptr<Promise<std::string>>(
                       const std::string &, const std::string &)> &callback) override;
    void
    setSignTx(const std::function<std::shared_ptr<Promise<std::shared_ptr<Promise<SignTxResult>>>>(
                  const std::string &, const std::string &)> &callback) override;
    void
    setGetBalance(const std::function<std::shared_ptr<Promise<std::shared_ptr<Promise<int64_t>>>>(
                      const std::string &)> &callback) override;

    std::string getPubkey(const std::string &vk) override;
    std::string getPubkeyID(const std::string &pk) override;
    std::string getKeyID(const std::string &vk) override;

    double setDataDir(const std::string &datadir_path) override;
    double setAppType(double app_type) override;
    double setMainExtkey(const std::string &extkey_hex) override;
    double setMainKeyPassword(const std::string &password) override;
    double setRestoreMnemonic(const std::string &mnemonic, const std::string &birthday,
                              const std::optional<std::string> &passphrase,
                              std::optional<bool> store_passphrase) override;
    double setRestoreBirthday(const std::string &birthday) override;
    double setRestoreRefundAddress(const std::string &coin, const std::string &address) override;
    double setSkipRecovery() override;
    std::shared_ptr<AnyMap> getMnemonic(const std::string &password) override;
    std::shared_ptr<AnyMap> changeMainKeyPassword(const std::string &old_password,
                                                  const std::string &password) override;
    bool validateAddress(const std::string &coin, const std::string &address) override;
    std::string addressError(const std::string &coin, const std::string &address) override;
    std::string getRandomBytes(double num_bytes) override;
    int64_t parseAmount(const std::string &coin, const std::string &amount) override;
    double startDebugRpc(double port) override;
    std::shared_ptr<Promise<double>> initialise() override;
    double stop() override;
    bool isRunning() override;

    std::shared_ptr<AnyMap> getInfo() override;
    std::shared_ptr<AnyMap> getMemStats() override;
    std::shared_ptr<AnyMap> getCoinPrices() override;
    std::shared_ptr<AnyMap> getRequestInfo(const std::string &request_id_hex) override;
    std::shared_ptr<AnyMap> getSwapInfo(const std::string &swap_id_hex) override;
    std::shared_ptr<AnyMap> listSwaps() override;
    std::shared_ptr<AnyMap> listRequests() override;
    std::shared_ptr<AnyMap> getSettings() override;
    std::shared_ptr<AnyMap> setSettings(const std::shared_ptr<AnyMap> &data) override;
    std::shared_ptr<AnyMap> setDebugFlag(const std::shared_ptr<AnyMap> &data) override;
    std::shared_ptr<AnyMap> hasActiveSwaps() override;
    std::shared_ptr<AnyMap> getSwapFundingOutputs(const std::string &coin,
                                                  const std::string &coinTo,
                                                  const std::string &amount) override;
    std::shared_ptr<AnyMap> recordWalletLock(const std::string &request_id_hex,
                                             const std::string &coin, const std::string &txid_hex,
                                             double vout, const std::string &handle_hex,
                                             int64_t value) override;
    std::shared_ptr<AnyMap> listWalletLocks(bool unreleased_only) override;
    std::shared_ptr<AnyMap> markWalletLockReleased(const std::string &request_id_hex,
                                                   const std::string &coin,
                                                   const std::string &txid_hex,
                                                   double vout) override;
    std::shared_ptr<AnyMap> removeSwap(const std::string &swap_id_hex) override;
    std::shared_ptr<AnyMap> abandonSwap(const std::string &swap_id_hex) override;
    std::shared_ptr<AnyMap> removeRequest(const std::string &request_id_hex) override;
    std::shared_ptr<AnyMap> revokeOpenRequests() override;
    std::shared_ptr<AnyMap> addCaCert(const std::string &label, const std::string &host,
                                      double port, const std::string &pem) override;
    std::shared_ptr<AnyMap> listCaCerts() override;
    std::shared_ptr<AnyMap> removeCaCert(int64_t id) override;
    std::shared_ptr<AnyMap> listPinnedCerts() override;
    std::shared_ptr<AnyMap> removePinnedCert(const std::string &host, double port) override;
    std::shared_ptr<AnyMap> savedAddresses(const std::string &coin) override;
    std::shared_ptr<AnyMap> rememberAddress(const std::string &coin, const std::string &address,
                                            const std::optional<std::string> &label) override;
    std::shared_ptr<AnyMap> forgetAddress(const std::string &coin,
                                          const std::string &address) override;
    std::shared_ptr<AnyMap> createDeposit(const std::shared_ptr<AnyMap> &data) override;
    std::shared_ptr<AnyMap> listDeposits() override;
    std::shared_ptr<AnyMap> requestOffersEstimate(const std::shared_ptr<AnyMap> &data) override;
    std::shared_ptr<AnyMap> getOffersEstimate(const std::string &message_id_hex) override;
    std::shared_ptr<AnyMap>
    requestDepositAgain(const std::string &deposit_id_hex, int64_t min_amount_to,
                        const std::optional<std::string> &coin_to,
                        const std::optional<std::string> &address_to) override;
    std::shared_ptr<AnyMap> cancelDeposit(const std::string &deposit_id_hex) override;
    std::shared_ptr<AnyMap> setDepositRefundAddress(const std::string &deposit_id_hex,
                                                    const std::string &address) override;
    std::shared_ptr<AnyMap> rescueDeposit(const std::string &deposit_id_hex) override;
    std::shared_ptr<AnyMap> rescanDeposits(const std::string &coin,
                                           const std::optional<std::string> &from_date,
                                           std::optional<double> from_height) override;
    std::shared_ptr<AnyMap> stopDepositScan(const std::string &coin) override;
    std::shared_ptr<AnyMap> requestSwapRecovery() override;
    std::shared_ptr<AnyMap> clearFailedBlocks(const std::string &coin) override;
    std::shared_ptr<AnyMap> resetState() override;

    std::shared_ptr<Promise<std::shared_ptr<AnyMap>>>
    requestSwap(const std::shared_ptr<AnyMap> &data) override;
    std::shared_ptr<Promise<std::shared_ptr<AnyMap>>>
    acceptOffer(const std::string &offer_id_hex) override;

  private:
    int savedAddressCoin(const std::string &coin);
    template <typename Fn> std::shared_ptr<AnyMap> guarded(const char *name, Fn &&fn);
    void refuseWhileStarting(const char *name);

    // The body of requestSwap, run on a background thread by the Promise.
    std::shared_ptr<AnyMap> requestSwapSync(const std::shared_ptr<AnyMap> &data);
    std::shared_ptr<AnyMap> acceptOfferSync(const std::string &offer_id_hex);

    // False once this object is going away. Every callback below reaches a js
    // runtime that is being torn down with it, and the engine calls them from
    // its own thread.
    std::atomic<bool> m_callbacks_live{true};
    std::function<void(const NotificationPair &)> m_cb_message, m_cb_settings;
    std::function<void(bool)> m_cb_bridge;
    std::function<void(const std::string &)> m_cb_startup;
    std::function<std::shared_ptr<Promise<std::string>>(const std::string &, const std::string &)>
        m_cb_getKey;
    // Promise<Promise<T>>: the outer is nitro dispatching onto the js thread, the
    // inner the async signing itself. See setSignTx in the spec.
    std::function<std::shared_ptr<Promise<std::shared_ptr<Promise<SignTxResult>>>>(
        const std::string &, const std::string &)>
        m_cb_signTx;
    std::function<std::shared_ptr<Promise<std::shared_ptr<Promise<int64_t>>>>(const std::string &)>
        m_cb_getBalance;
#ifdef BSX_DEBUG_RPC
    std::unique_ptr<bsx::DebugRpcServer> m_debug_rpc;
#endif
    // Handed to the wallets once initialise has built them.
    void installWalletCallbacks();
};

} // namespace margelo::nitro::nitrobsx
