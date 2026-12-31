#include "HybridNitroBSX.hpp"

#include "bsx/event.h"
#include "coins/registry.h"
#include "crypto/util.h"
#include "util/json.h"
#include "util/log.h"
#include "util/random.h"
#include "util/str.h"
#include "util/tinyformat.h"
#include "version.h"
#include "wallet/debug_wallet.h"
#include "wallet/host_wallet.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <future>
#include <stdexcept>
#ifdef __APPLE__
#include <sys/stat.h>
#endif
#include <string>

namespace margelo::nitro::nitrobsx {

// Every bridged method reports failure the same way: an "error" key on the map it
// returns rather than a thrown exception, so js branches on the result instead of
// wrapping each call. Nitro turns a thrown C++ exception into a js one, which is
// not what the existing screens expect.
template <typename Fn> std::shared_ptr<AnyMap> HybridNitroBSX::guarded(const char *name, Fn &&fn)
{
    auto rvo = AnyMap::make();
    if (this->BSXModule::m_starting) {
        rvo->setString("error", "The module is starting");
        return rvo;
    }
    try {
        fn(rvo);
    } catch (const std::exception &e) {
        LOGE("%s: %s", name, e.what());
        rvo->setString("error", e.what());
    } catch (...) {
        LOGE("%s: unknown exception", name);
        rvo->setString("error", "Unknown C++ exception");
    }
    return rvo;
}

// Waits for a js promise, giving up as soon as the module starts stopping.
//
// finalise() joins the engine thread from the js thread, so a callback still
// waiting here can never be answered - hence the sliced wait rather than one
// long deadline.
template <typename T>
static bool awaitFuture(std::future<T> &future, std::chrono::steady_clock::time_point deadline,
                        const std::atomic<bool> &stopping, const char *what)
{
    while (true) {
        if (stopping.load()) {
            LOGW("HybridNitroBSX: %s abandoned, the module is stopping", what);
            return false;
        }
        if (future.wait_for(std::chrono::milliseconds(50)) == std::future_status::ready) {
            return true;
        }
        if (std::chrono::steady_clock::now() >= deadline) {
            LOGE("HybridNitroBSX: %s timed out", what);
            return false;
        }
    }
}

static AnyValue convert_json_value(const nlohmann::json &value, int depth)
{
    if (value.is_string()) {
        return value.get<std::string>();
    }
    if (value.is_boolean()) {
        return value.get<bool>();
    }
    // Integers cross as int64 and reach js as bigint. A double cannot carry the
    // module's amounts, which is why those used to be sent as strings.
    if (value.is_number_integer()) {
        return value.get<int64_t>();
    }
    if (value.is_number()) {
        return value.get<double>();
    }
    // The TurboModule threw here. AnyMap can carry null, so a swap field that is
    // legitimately absent no longer fails the whole conversion.
    if (value.is_null()) {
        return null;
    }
    if (value.is_array()) {
        AnyArray rva;
        rva.reserve(value.size());
        for (const auto &element : value) {
            rva.push_back(convert_json_value(element, depth + 1));
        }
        return rva;
    }
    if (value.is_object()) {
        AnyObject rvo;
        for (const auto &[key, element] : value.items()) {
            rvo.emplace(key, convert_json_value(element, depth + 1));
        }
        return rvo;
    }
    throw std::runtime_error(strprintf("Unexpected json type at level %d", depth));
}

// Fills an existing map rather than returning one, so a caller can set its own
// keys alongside the converted json.
static void convert_json(const std::shared_ptr<AnyMap> &rvo, const nlohmann::json &sri, int depth)
{
    if (!sri.is_object()) {
        throw std::runtime_error(strprintf("Unexpected json type at level %d", depth));
    }
    for (const auto &[key, value] : sri.items()) {
        rvo->setAny(key, convert_json_value(value, depth + 1));
    }
}

// A js number arrives as a double and a js bigint as an int64. Either is
// acceptable wherever the module wants a whole number.
static int64_t getInt(const std::shared_ptr<AnyMap> &data, const std::string &key)
{
    if (!data->contains(key)) {
        throw std::runtime_error(strprintf("Missing required property: '%s'", key));
    }
    if (data->isInt64(key)) {
        return data->getInt64(key);
    }
    if (data->isDouble(key)) {
        return static_cast<int64_t>(data->getDouble(key));
    }
    throw std::runtime_error(strprintf("Unexpected type for property: '%s'", key));
}

template <typename Options>
static void getOfferLimits(const std::shared_ptr<AnyMap> &data, Options &options)
{
    if (data->contains("min_reputation")) {
        options.m_min_reputation =
            (int)std::clamp<int64_t>(getInt(data, "min_reputation"), -1, 101);
    }
    if (data->contains("min_lock_time")) {
        options.m_min_lock_time =
            (int)std::clamp<int64_t>(getInt(data, "min_lock_time"), -1, INT32_MAX);
    }
}

static std::string getStr(const std::shared_ptr<AnyMap> &data, const std::string &key)
{
    if (!data->contains(key)) {
        throw std::runtime_error(strprintf("Missing required property: '%s'", key));
    }
    if (!data->isString(key)) {
        throw std::runtime_error(strprintf("Unexpected type for property: '%s'", key));
    }
    return data->getString(key);
}

// An amount is either a whole number of the coin's smallest unit, or a decimal
// string in whole coins which the coin's own interface converts. A fractional
// double is refused rather than truncated: it is the shape a caller reaches for
// when it means "1.5 ltc", and silently paying 1 is worse than an error.
static int64_t getAmount(bsx::BSXModule &module, const std::shared_ptr<AnyMap> &data,
                         const std::string &key, int coin_type)
{
    if (!data->contains(key)) {
        throw std::runtime_error(strprintf("Missing required property: '%s'", key));
    }
    if (data->isString(key)) {
        auto ci = module.ci(coin_type);
        if (!ci) {
            throw std::runtime_error(strprintf("Unable to get coin interface for '%s'", key));
        }
        int64_t amount = 0;
        if (0 != ci->amountFromString(amount, data->getString(key))) {
            throw std::runtime_error(strprintf("Invalid amount for property: '%s'", key));
        }
        return amount;
    }
    if (data->isDouble(key)) {
        const double amount = data->getDouble(key);
        if (amount != std::floor(amount)) {
            throw std::runtime_error(strprintf(
                "Fractional amount for property: '%s', pass a string to give it in whole coins",
                key));
        }
    }
    return getInt(data, key);
}

// coin_from/coin_to take either the numeric type or the ticker. The module is
// passed in because coinTypeFromTicker is a non-static member.
static int getCoin(bsx::BSXModule &module, const std::shared_ptr<AnyMap> &data,
                   const std::string &key)
{
    if (!data->contains(key)) {
        throw std::runtime_error(strprintf("Missing required property: '%s'", key));
    }
    if (data->isString(key)) {
        std::string coin_str = data->getString(key);
        int coin_id = module.coinTypeFromTicker(coin_str.c_str());
        if (coin_id == 0) {
            throw std::runtime_error(strprintf("Unknown coin ticker: '%s'", coin_str));
        }
        return coin_id;
    }
    return static_cast<int>(getInt(data, key));
}

HybridNitroBSX::~HybridNitroBSX()
{
    // Logged because it answers a question nothing else can: whether the react
    // context, and with it the core, survives the app being swiped away.
    LOGI("HybridNitroBSX destroyed");
    // Before finalise, which joins the engine thread: until it returns the
    // engine is still running and still calling these.
    m_callbacks_live.store(false);
    m_stopping.store(true);
    BSXModule::finalise();
}

void HybridNitroBSX::setOnMessage(const std::function<void(const NotificationPair &)> &callback)
{
    m_cb_message = callback;
}

void HybridNitroBSX::setOnSettingsChanged(
    const std::function<void(const NotificationPair &)> &callback)
{
    m_cb_settings = callback;
}

void HybridNitroBSX::setOnBridgeState(const std::function<void(bool)> &callback)
{
    m_cb_bridge = callback;
}

void HybridNitroBSX::setOnStartup(const std::function<void(const std::string &)> &callback)
{
    m_cb_startup = callback;
}

void HybridNitroBSX::setGetKey(const std::function<std::shared_ptr<Promise<std::string>>(
                                   const std::string &, const std::string &)> &callback)
{
    m_cb_getKey = callback;
}

void HybridNitroBSX::setSignTx(
    const std::function<std::shared_ptr<Promise<std::shared_ptr<Promise<SignTxResult>>>>(
        const std::string &, const std::string &)> &callback)
{
    m_cb_signTx = callback;
}

void HybridNitroBSX::setGetBalance(
    const std::function<
        std::shared_ptr<Promise<std::shared_ptr<Promise<int64_t>>>>(const std::string &)> &callback)
{
    m_cb_getBalance = callback;
}

// No dispatch here: a void nitro callback is already safe to invoke from any
// thread, so the CallInvoker round trip the TurboModule needed is gone.
void HybridNitroBSX::notifyMessage(const char *type, const std::string &message)
{
    if (m_cb_message && m_callbacks_live.load()) {
        m_cb_message(NotificationPair(std::string(type), message));
    }
}

void HybridNitroBSX::notifyEvent(const bsx::Event &event)
{
    if (m_cb_message && m_callbacks_live.load()) {
        nlohmann::ordered_json event_j = bsx::describe_event(event);
        m_cb_message(NotificationPair("event", event_j.dump()));
    }
}

void HybridNitroBSX::notifySettingsChanged()
{
    if (m_cb_settings && m_callbacks_live.load()) {
        m_cb_settings(NotificationPair("settings", ""));
    }
}

void HybridNitroBSX::notifyBridgeState(bool connected)
{
    if (m_cb_bridge && m_callbacks_live.load()) {
        m_cb_bridge(connected);
    }
}

void HybridNitroBSX::notifyStartup(const char *step)
{
    if (m_cb_startup && m_callbacks_live.load()) {
        m_cb_startup(step);
    }
}

void HybridNitroBSX::refuseWhileStarting(const char *name)
{
    if (this->BSXModule::m_starting) {
        throw std::runtime_error(std::string(name) + ": the module is starting");
    }
}

int HybridNitroBSX::getNewKey(std::vector<unsigned char> &key) { return 1; }

// Only reached for key ids the wallet could not resolve itself. A debug wallet
// stands in for a wallet the host keeps in js; a host wallet derives everything
// it owns and signs its own transactions, so it never asks. The db lock is
// already released, and every bridged method that gets here runs on a Promise
// thread, so the js thread is free to answer.
void HybridNitroBSX::installWalletCallbacks()
{
    for (auto &w : this->BSXModule::wallets()) {
        if (w->walletType() == bsx::WalletTypes::HOST) {
            std::static_pointer_cast<bsx::HostWallet>(w)->setSignTxCallback(
                [this](std::vector<unsigned char> &tx_data, std::string &str_error,
                       const std::string &coin, const std::vector<unsigned char> &psbt) -> int {
                    if (!m_cb_signTx) {
                        LOGE("HybridNitroBSX: signTx callback is not set");
                        str_error = "The host has not set its signer yet";
                        return bsx::BaseWallet::SIGN_LATER;
                    }
                    if (m_stopping.load()) {
                        LOGW("HybridNitroBSX: signTx while stopping");
                        str_error = "Stopping";
                        return bsx::BaseWallet::SIGN_LATER;
                    }
                    // One deadline across both awaits. Longer than getKey: the
                    // host may reach a hardware wallet or prompt, where a key
                    // lookup is a local read.
                    const auto deadline =
                        std::chrono::steady_clock::now() + std::chrono::seconds(120);
                    SignTxResult result;
                    try {
                        // The outer promise is nitro reaching the js thread; the
                        // inner is the signing js does once it gets there.
                        std::future<std::shared_ptr<Promise<SignTxResult>>> called =
                            m_cb_signTx(bsx::hex_str(psbt), coin)->await();
                        if (!awaitFuture(called, deadline, m_stopping, "signTx reaching js")) {
                            str_error = "The host did not answer";
                            return bsx::BaseWallet::SIGN_LATER;
                        }
                        std::shared_ptr<Promise<SignTxResult>> signing = called.get();
                        if (!signing) {
                            LOGE("HybridNitroBSX: signTx returned no promise");
                            return 1;
                        }
                        std::future<SignTxResult> tx_future = signing->await();
                        if (!awaitFuture(tx_future, deadline, m_stopping, "signTx waiting on js")) {
                            str_error = "The host did not answer";
                            return bsx::BaseWallet::SIGN_LATER;
                        }
                        result = tx_future.get();
                    } catch (const std::exception &e) {
                        // A rejected promise surfaces from get(); it must not
                        // unwind into the main loop.
                        LOGE("HybridNitroBSX: signTx failed: %s", e.what());
                        const std::string what = e.what();
                        str_error = what.substr(0, what.find('\n'));
                        return 1;
                    }
                    if (result.outcome == SignOutcome::LATER) {
                        str_error = "The host can't sign now";
                        return bsx::BaseWallet::SIGN_LATER;
                    }
                    std::vector<unsigned char> signed_tx;
                    if (result.outcome != SignOutcome::SIGNED || result.tx_hex.empty()) {
                        LOGE("HybridNitroBSX: signTx refused by the host");
                        return 1;
                    }
                    if (0 != bsx::decode_hex(signed_tx, result.tx_hex)) {
                        LOGE("HybridNitroBSX: signTx returned undecodable hex");
                        return 1;
                    }
                    tx_data = std::move(signed_tx);
                    return 0;
                });
            std::static_pointer_cast<bsx::HostWallet>(w)->setGetBalanceCallback(
                [this](int64_t &balance, const std::string &coin) -> int {
                    if (!m_cb_getBalance) {
                        LOGE("HybridNitroBSX: getBalance callback is not set");
                        return 1;
                    }
                    if (m_stopping.load()) {
                        LOGW("HybridNitroBSX: getBalance while stopping");
                        return 1;
                    }
                    // Shorter than signTx's: this is a local wallet read, not a
                    // signature that may reach a device or prompt a user.
                    const auto deadline =
                        std::chrono::steady_clock::now() + std::chrono::seconds(30);
                    try {
                        std::future<std::shared_ptr<Promise<int64_t>>> called =
                            m_cb_getBalance(coin)->await();
                        if (!awaitFuture(called, deadline, m_stopping, "getBalance reaching js")) {
                            return 1;
                        }
                        std::shared_ptr<Promise<int64_t>> reading = called.get();
                        if (!reading) {
                            LOGE("HybridNitroBSX: getBalance returned no promise");
                            return 1;
                        }
                        std::future<int64_t> value = reading->await();
                        if (!awaitFuture(value, deadline, m_stopping, "getBalance waiting on js")) {
                            return 1;
                        }
                        balance = value.get();
                    } catch (const std::exception &e) {
                        LOGE("HybridNitroBSX: getBalance failed: %s", e.what());
                        return 1;
                    }
                    return 0;
                });
            continue;
        }
        if (w->walletType() != bsx::WalletTypes::DEBUG_WALLET) {
            continue;
        }
        std::static_pointer_cast<bsx::DebugWallet>(w)->setGetKeyCallback(
            [this](std::vector<unsigned char> &key, const std::string &coin,
                   const std::vector<unsigned char> &key_id) -> int {
                if (!m_cb_getKey) {
                    LOGE("HybridNitroBSX: getKey callback is not set");
                    return 1;
                }
                if (m_stopping.load()) {
                    // resetState is joining the main loop from the js thread, so
                    // the callback could never run. Fail closed rather than wait.
                    LOGW("HybridNitroBSX: getKey while stopping");
                    return 1;
                }

                std::string returned_hex;
                try {
                    const auto deadline =
                        std::chrono::steady_clock::now() + std::chrono::seconds(10);
                    std::future<std::string> key_future =
                        m_cb_getKey(bsx::hex_str(key_id), coin)->await();
                    if (!awaitFuture(key_future, deadline, m_stopping, "getKey waiting on js")) {
                        return 1;
                    }
                    returned_hex = key_future.get();
                } catch (const std::exception &e) {
                    LOGE("HybridNitroBSX: getKey failed: %s", e.what());
                    return 1;
                }
                if (returned_hex.empty() || 0 != bsx::decode_hex(key, returned_hex)) {
                    return 1;
                }
                return 0;
            });
    }
}

std::string HybridNitroBSX::getVersionString() { return std::string(NitroBSX_VERSION_FULL); }

std::string HybridNitroBSX::getSqliteVersion() { return std::string(sqliteVersion()); }

std::vector<std::string> HybridNitroBSX::getCompiledCoins()
{
    std::vector<std::string> tickers;
    for (int coin_type : bsx::compiledCoins()) {
        tickers.emplace_back(bsx::Coins::to_str(coin_type));
    }
    return tickers;
}

std::string HybridNitroBSX::getPubkey(const std::string &vk)
{
    bsx::secure_bytes key_data;
    if (0 != bsx::decode_hex(key_data, vk)) {
        throw std::runtime_error("Decode hex key failed");
    }
    if (key_data.size() != 32) {
        throw std::runtime_error("Invalid key size");
    }

    std::vector<unsigned char> pk_data;
    if (0 != this->BSXContext::getPubkey(pk_data, key_data)) {
        throw std::runtime_error("Pubkey from key failed");
    }
    std::string pk_out;
    if (0 != bsx::encode_hex(pk_out, pk_data)) {
        throw std::runtime_error("Encode pubkey to hex failed");
    }
    return pk_out;
}

std::string HybridNitroBSX::getPubkeyID(const std::string &pk)
{
    std::vector<unsigned char> pk_data;
    unsigned char key_id[20];
    if (0 != bsx::decode_hex(pk_data, pk)) {
        throw std::runtime_error("Decode hex pubkey failed");
    }
    if (pk_data.size() != 33) {
        throw std::runtime_error("Invalid pubkey size");
    }
    if (0 != bsx::get_pubkeyid(key_id, pk_data.data())) {
        throw std::runtime_error("get_pubkeyid failed");
    }
    return bsx::hex_str(key_id, 20);
}

std::string HybridNitroBSX::getKeyID(const std::string &vk)
{
    bsx::secure_bytes vk_data;
    std::vector<unsigned char> key_id;
    if (0 != bsx::decode_hex(vk_data, vk)) {
        throw std::runtime_error("Decode hex key failed");
    }
    if (vk_data.size() != 32) {
        throw std::runtime_error("Invalid key size");
    }
    if (0 != BSXContext::getKeyId(key_id, vk_data)) {
        throw std::runtime_error("getKeyId failed");
    }
    return bsx::hex_str(key_id);
}

double HybridNitroBSX::setDataDir(const std::string &datadir_path)
{
    refuseWhileStarting("setDataDir");
    this->BSXModule::setDataDir(datadir_path);
#ifdef __APPLE__
    // iOS sends stdout nowhere, so the log goes to a file the host reads for
    // its debug report. Reopened on every call, as the host may have deleted the
    // directory since. A failure keeps the previous stream.
    // initialise makes the directory too, but after this on a first launch.
    mkdir(datadir_path.c_str(), S_IRWXU);
    bsx::SetLogUtcTimes(true);
    if (0 != bsx::SetLogFile(datadir_path + "/debug.log", 4 * 1024 * 1024, 2)) {
        LOGE("setDataDir: cannot open %s/debug.log", datadir_path.c_str());
    }
#endif
    return 0;
}

double HybridNitroBSX::setAppType(double app_type)
{
    refuseWhileStarting("setAppType");
    this->BSXModule::setAppType(static_cast<int>(app_type));
    return 0;
}

double HybridNitroBSX::setMainExtkey(const std::string &extkey_hex)
{
    refuseWhileStarting("setMainExtkey");
    std::vector<unsigned char> extkey;
    if (0 != bsx::decode_hex(extkey, extkey_hex) || extkey.size() != bsx::ExtKey::SERIALISED_SIZE) {
        throw std::runtime_error("setMainExtkey expects a 74 byte extkey as hex");
    }
    int rv = this->BSXModule::setMainExtkey(extkey.data());
    bsx::memory_cleanse(extkey.data(), extkey.size());
    if (rv != 0) {
        throw std::runtime_error("setMainExtkey failed");
    }
    return 0;
}

double HybridNitroBSX::setMainKeyPassword(const std::string &password)
{
    refuseWhileStarting("setMainKeyPassword");
    if (0 != this->BSXModule::setMainKeyPassword(password)) {
        throw std::runtime_error("setMainKeyPassword rejected the password");
    }
    return 0;
}

double HybridNitroBSX::setRestoreMnemonic(const std::string &mnemonic, const std::string &birthday,
                                          const std::optional<std::string> &passphrase,
                                          std::optional<bool> store_passphrase)
{
    refuseWhileStarting("setRestoreMnemonic");
    const bsx::SecureString extra = passphrase
                                        ? bsx::SecureString(passphrase->begin(), passphrase->end())
                                        : bsx::SecureString();
    const int rv =
        this->BSXModule::setRestoreMnemonic(bsx::SecureString(mnemonic.begin(), mnemonic.end()),
                                            birthday, extra, store_passphrase.value_or(false));
    if (1 == rv) {
        throw std::runtime_error("setRestoreMnemonic: not a valid BIP39 phrase");
    }
    if (2 == rv) {
        throw std::runtime_error("setRestoreMnemonic: the birthday is not a yyyy-mm-dd date up to "
                                 "today");
    }
    if (0 != rv) {
        throw std::runtime_error("setRestoreMnemonic: the main key is already loaded");
    }
    return 0;
}

double HybridNitroBSX::setRestoreBirthday(const std::string &birthday)
{
    refuseWhileStarting("setRestoreBirthday");
    const int rv = this->BSXModule::setRestoreBirthday(birthday);
    if (2 == rv) {
        throw std::runtime_error("setRestoreBirthday: the birthday is not a yyyy-mm-dd date up to "
                                 "today");
    }
    if (0 != rv) {
        throw std::runtime_error("setRestoreBirthday: a phrase is being restored");
    }
    return 0;
}

double HybridNitroBSX::setSkipRecovery()
{
    refuseWhileStarting("setSkipRecovery");
    return this->BSXModule::setSkipRecovery();
}

double HybridNitroBSX::setRestoreRefundAddress(const std::string &coin, const std::string &address)
{
    refuseWhileStarting("setRestoreRefundAddress");
    const int coin_type = coinTypeFromTicker(coin.c_str());
    if (coin_type == 0) {
        throw std::runtime_error(strprintf("Unknown coin ticker: '%s'", coin));
    }
    if (0 != this->BSXModule::setRestoreRefundAddress(coin_type, address)) {
        throw std::runtime_error(
            "setRestoreRefundAddress: call setRestoreMnemonic or setRestoreBirthday first");
    }
    return 0;
}

std::shared_ptr<AnyMap> HybridNitroBSX::getMnemonic(const std::string &password)
{
    return guarded("getMnemonic", [&](const std::shared_ptr<AnyMap> &rvo) {
        bsx::SecureString mnemonic, passphrase;
        std::string birthday;
        const int rv = BSXModule::getMnemonic(mnemonic, passphrase, birthday,
                                              bsx::SecureString(password.begin(), password.end()));
        if (2 == rv) {
            throw std::runtime_error("No phrase is stored");
        }
        if (3 == rv) {
            throw std::runtime_error("The password does not open the phrase");
        }
        if (0 != rv) {
            throw std::runtime_error("getMnemonic failed");
        }
        rvo->setString("mnemonic", std::string(mnemonic.begin(), mnemonic.end()));
        rvo->setString("birthday", birthday);
        rvo->setString("passphrase", std::string(passphrase.begin(), passphrase.end()));
    });
}

std::shared_ptr<AnyMap> HybridNitroBSX::changeMainKeyPassword(const std::string &old_password,
                                                              const std::string &password)
{
    return guarded("changeMainKeyPassword", [&](const std::shared_ptr<AnyMap> &rvo) {
        const int rv = BSXModule::changeMainKeyPassword(
            bsx::SecureString(old_password.begin(), old_password.end()),
            bsx::SecureString(password.begin(), password.end()));
        if (2 == rv) {
            throw std::runtime_error("The host supplies the key, so there is no stored one to "
                                     "re-seal");
        }
        if (3 == rv) {
            throw std::runtime_error("The old password does not open the stored key");
        }
        if (0 != rv) {
            throw std::runtime_error("changeMainKeyPassword failed");
        }
        rvo->setString("result", "success");
    });
}

double HybridNitroBSX::startDebugRpc(double port)
{
    refuseWhileStarting("startDebugRpc");
#ifdef BSX_DEBUG_RPC
    const int port_n = static_cast<int>(port);
    if (port_n < 1 || port_n > 65535) {
        throw std::runtime_error("startDebugRpc: port out of range");
    }
    if (!m_debug_rpc) {
        m_debug_rpc = std::make_unique<bsx::DebugRpcServer>(*this);
    }
    return m_debug_rpc->start(port_n);
#else
    // Not merely disabled: the listener is not in this binary at all.
    LOGE("startDebugRpc: not built with BSX_DEBUG_RPC");
    return 1;
#endif
}

std::string HybridNitroBSX::getRandomBytes(double num_bytes)
{
    const int len = static_cast<int>(num_bytes);
    if (len < 1 || len > 1024) {
        throw std::runtime_error("getRandomBytes: length out of range");
    }
    std::vector<unsigned char> bytes(len);
    if (0 != bsx::get_strong_random_bytes(bytes.data(), bytes.size())) {
        throw std::runtime_error("getRandomBytes failed");
    }
    const std::string out = bsx::hex_str(bytes);
    bsx::memory_cleanse(bytes.data(), bytes.size());
    return out;
}

std::shared_ptr<Promise<double>> HybridNitroBSX::initialise()
{
    // The task outlives a torn down react context, so it keeps the object alive
    auto self = shared_cast<HybridNitroBSX>();
    if (this->BSXModule::m_running || this->BSXModule::m_starting.exchange(true)) {
        throw std::runtime_error("NitroBSX module is already running");
    }
    return Promise<double>::async([self]() -> double {
        int rv = self->BSXModule::initialiseClaimed();
        self->installWalletCallbacks();
        if (rv == 0) {
            self->notifyMessage("info", "Module initialised");
        }
        return rv;
    });
}

double HybridNitroBSX::stop()
{
    refuseWhileStarting("stop");
    if (!this->BSXModule::m_running) {
        throw std::runtime_error("NitroBSX module is not running");
    }
    int rv = this->BSXModule::finalise();
    if (rv == 0) {
        notifyMessage("info", "Module stopped");
    }
    return rv;
}

bool HybridNitroBSX::isRunning()
{
    return this->BSXModule::m_running && !this->BSXModule::m_starting;
}

int64_t HybridNitroBSX::parseAmount(const std::string &coin, const std::string &amount)
{
    refuseWhileStarting("parseAmount");
    const int coin_type = coinTypeFromTicker(coin.c_str());
    if (coin_type == 0) {
        throw std::runtime_error(strprintf("Unknown coin ticker: '%s'", coin));
    }
    auto ci = this->ci(coin_type);
    if (!ci) {
        throw std::runtime_error(strprintf("Unable to get coin interface for '%s'", coin));
    }
    int64_t rv = 0;
    if (0 != ci->amountFromString(rv, amount)) {
        throw std::runtime_error(strprintf("Invalid amount: '%s'", amount));
    }
    return rv;
}

bool HybridNitroBSX::validateAddress(const std::string &coin, const std::string &address)
{
    refuseWhileStarting("validateAddress");
    const int coin_type = coinTypeFromTicker(coin.c_str());
    if (coin_type == 0) {
        throw std::runtime_error(strprintf("Unknown coin ticker: '%s'", coin));
    }
    auto ci = this->ci(coin_type);
    if (!ci) {
        throw std::runtime_error(strprintf("Unable to get coin interface for '%s'", coin));
    }
    return ci->addressRefusal(address).empty();
}

std::string HybridNitroBSX::addressError(const std::string &coin, const std::string &address)
{
    refuseWhileStarting("addressError");
    const int coin_type = coinTypeFromTicker(coin.c_str());
    if (coin_type == 0) {
        throw std::runtime_error(strprintf("Unknown coin ticker: '%s'", coin));
    }
    auto ci = this->ci(coin_type);
    if (!ci) {
        throw std::runtime_error(strprintf("Unable to get coin interface for '%s'", coin));
    }
    return ci->addressRefusal(address);
}

std::shared_ptr<AnyMap> HybridNitroBSX::getInfo()
{
    refuseWhileStarting("getInfo");
    nlohmann::json j_info;
    if (0 != this->BSXModule::getInfo(j_info)) {
        throw std::runtime_error(bsx::json_error(j_info, "getInfo failed"));
    }
    auto rvo = AnyMap::make();
    convert_json(rvo, j_info, 0);
    return rvo;
}

std::shared_ptr<AnyMap> HybridNitroBSX::getMemStats()
{
    refuseWhileStarting("getMemStats");
    nlohmann::json j_stats;
    if (0 != this->BSXModule::getMemStats(j_stats)) {
        throw std::runtime_error("getMemStats failed");
    }
    // Logged here rather than from js: console.log does not reach logcat, and in a
    // release build it goes nowhere at all.
    LOGI("MEMSTATS %s", j_stats.dump().c_str());
    auto rvo = AnyMap::make();
    convert_json(rvo, j_stats, 0);
    return rvo;
}

std::shared_ptr<AnyMap> HybridNitroBSX::getCoinPrices()
{
    return guarded("getCoinPrices", [&](const std::shared_ptr<AnyMap> &rvo) {
        nlohmann::json jp;
        if (0 != BSXModule::getCoinPrices(jp)) {
            throw std::runtime_error(bsx::json_error(jp, "Unknown error"));
        }
        convert_json(rvo, jp, 0);
    });
}

std::shared_ptr<AnyMap> HybridNitroBSX::getRequestInfo(const std::string &request_id_hex)
{
    return guarded("getRequestInfo", [&](const std::shared_ptr<AnyMap> &rvo) {
        std::vector<unsigned char> request_id;
        if (0 != bsx::decode_hex(request_id, request_id_hex)) {
            throw std::runtime_error("Invalid request id hex");
        }
        nlohmann::json sri;
        if (0 != BSXModule::getSwapRequestInfo(sri, request_id)) {
            throw std::runtime_error(bsx::json_error(sri, "Unknown error"));
        }
        convert_json(rvo, sri, 0);
    });
}

std::shared_ptr<AnyMap> HybridNitroBSX::getSwapInfo(const std::string &swap_id_hex)
{
    return guarded("getSwapInfo", [&](const std::shared_ptr<AnyMap> &rvo) {
        std::vector<unsigned char> swap_id;
        if (0 != bsx::decode_hex(swap_id, swap_id_hex)) {
            throw std::runtime_error("Invalid swap id hex");
        }
        nlohmann::json sri;
        if (0 != BSXModule::getSwapInfo(sri, swap_id)) {
            throw std::runtime_error(bsx::json_error(sri, "Unknown error"));
        }
        convert_json(rvo, sri, 0);
    });
}

std::shared_ptr<AnyMap> HybridNitroBSX::listSwaps()
{
    return guarded("listSwaps", [&](const std::shared_ptr<AnyMap> &rvo) {
        nlohmann::json js;
        if (0 != BSXModule::listSwaps(js)) {
            throw std::runtime_error(bsx::json_error(js, "Unknown error"));
        }
        convert_json(rvo, js, 0);
    });
}

std::shared_ptr<AnyMap> HybridNitroBSX::listRequests()
{
    return guarded("listRequests", [&](const std::shared_ptr<AnyMap> &rvo) {
        nlohmann::json js;
        if (0 != BSXModule::listRequests(js)) {
            throw std::runtime_error(bsx::json_error(js, "Unknown error"));
        }
        convert_json(rvo, js, 0);
    });
}

std::shared_ptr<AnyMap> HybridNitroBSX::getSettings()
{
    refuseWhileStarting("getSettings");
    auto rvo = AnyMap::make();
    rvo->setString("bridge_pubkey", bsx::hex_str(m_settings.m_bridge_pubkey));
    rvo->setString("bridge_host", m_settings.m_bridge_host);
    rvo->setInt64("bridge_port", m_settings.m_bridge_port);
    return rvo;
}

std::shared_ptr<AnyMap> HybridNitroBSX::setSettings(const std::shared_ptr<AnyMap> &data)
{
    refuseWhileStarting("setSettings");
    return AnyMap::make();
}

std::shared_ptr<AnyMap> HybridNitroBSX::setDebugFlag(const std::shared_ptr<AnyMap> &data)
{
    return guarded("setDebugFlag", [&](const std::shared_ptr<AnyMap> &rvo) {
        if (m_settings.m_chain_type == bsx::ChainParams::MAINNET) {
            throw std::runtime_error("setDebugFlag is disabled on mainnet");
        }
        bool has_request = data->contains("request_id");
        bool has_swap = data->contains("swap_id");
        if (has_request && has_swap) {
            throw std::runtime_error("request_id and swap_id parameter found");
        }
        if (!has_request && !has_swap) {
            throw std::runtime_error("request_id and swap_id parameter not found");
        }

        std::vector<unsigned char> id;
        if (0 != bsx::decode_hex(id, getStr(data, has_request ? "request_id" : "swap_id"))) {
            throw std::runtime_error("Invalid id hex");
        }
        int flag = static_cast<int>(getInt(data, "flag"));

        int rv{1};
        {
            BSX_SCOPED_LOCK lock(m_mtx_db);
            openDB();
            // Qualified: the override above hides the inherited overload.
            rv = bsx::BSXDB::setDebugFlag(
                has_request ? bsx::Concepts::SWAP_REQUEST : bsx::Concepts::SWAP, id, flag);
            closeDB();
        }
        if (rv != 0) {
            throw std::runtime_error(strprintf("setDebugFlag failed, code %d", rv));
        }
        rvo->setString("result", "success");
    });
}

// resetState never calls getSigningKey, so it stays synchronous. The reverse
// hazard, the main loop holding locks while waiting on js, is handled by
// m_stopping.
std::shared_ptr<AnyMap> HybridNitroBSX::hasActiveSwaps()
{
    return guarded("hasActiveSwaps", [&](const std::shared_ptr<AnyMap> &rvo) {
        bool has_swaps{false};
        if (0 != BSXModule::hasActiveSwaps(has_swaps)) {
            throw std::runtime_error("Could not read the swap list");
        }
        rvo->setBoolean("has_swaps", has_swaps);
    });
}

std::shared_ptr<AnyMap> HybridNitroBSX::recordWalletLock(const std::string &request_id_hex,
                                                         const std::string &coin,
                                                         const std::string &txid_hex, double vout,
                                                         const std::string &handle_hex,
                                                         int64_t value)
{
    return guarded("recordWalletLock", [&](const std::shared_ptr<AnyMap> &rvo) {
        std::vector<unsigned char> request_id, txid, handle;
        if (0 != bsx::decode_hex(request_id, request_id_hex)) {
            throw std::runtime_error("Invalid request id hex");
        }
        if (0 != bsx::decode_hex(txid, txid_hex)) {
            throw std::runtime_error("Invalid txid hex");
        }
        if (0 != bsx::decode_hex(handle, handle_hex)) {
            throw std::runtime_error("Invalid handle hex");
        }
        const int coin_type = coinTypeFromTicker(coin.c_str());
        if (coin_type == 0) {
            throw std::runtime_error(strprintf("Unknown coin ticker: '%s'", coin));
        }
        if (0 !=
            BSXModule::recordWalletLock(request_id, coin_type, txid, (int)vout, handle, value)) {
            throw std::runtime_error("recordWalletLock failed");
        }
    });
}

std::shared_ptr<AnyMap> HybridNitroBSX::listWalletLocks(bool unreleased_only)
{
    return guarded("listWalletLocks", [&](const std::shared_ptr<AnyMap> &rvo) {
        nlohmann::json j;
        if (0 != BSXModule::listWalletLocks(j, unreleased_only)) {
            throw std::runtime_error(bsx::json_error(j, "Unknown error"));
        }
        convert_json(rvo, j, 0);
    });
}

std::shared_ptr<AnyMap> HybridNitroBSX::markWalletLockReleased(const std::string &request_id_hex,
                                                               const std::string &coin,
                                                               const std::string &txid_hex,
                                                               double vout)
{
    return guarded("markWalletLockReleased", [&](const std::shared_ptr<AnyMap> &rvo) {
        std::vector<unsigned char> request_id, txid;
        if (0 != bsx::decode_hex(request_id, request_id_hex)) {
            throw std::runtime_error("Invalid request id hex");
        }
        if (0 != bsx::decode_hex(txid, txid_hex)) {
            throw std::runtime_error("Invalid txid hex");
        }
        const int coin_type = coinTypeFromTicker(coin.c_str());
        if (coin_type == 0) {
            throw std::runtime_error(strprintf("Unknown coin ticker: '%s'", coin));
        }
        // 2 is a lock another request has taken over, which is not a failure.
        const int rv = BSXModule::markWalletLockReleased(coin_type, txid, (int)vout, request_id);
        if (0 != rv && 2 != rv) {
            throw std::runtime_error("markWalletLockReleased failed");
        }
    });
}

std::shared_ptr<AnyMap> HybridNitroBSX::getSwapFundingOutputs(const std::string &coin,
                                                              const std::string &coinTo,
                                                              const std::string &amount)
{
    return guarded("getSwapFundingOutputs", [&](const std::shared_ptr<AnyMap> &rvo) {
        const int coin_type = coinTypeFromTicker(coin.c_str());
        const int coin_to = coinTypeFromTicker(coinTo.c_str());
        if (coin_type == 0 || coin_to == 0) {
            throw std::runtime_error(strprintf("Unknown coin ticker: '%s' or '%s'", coin, coinTo));
        }
        nlohmann::json j;
        if (0 !=
            BSXModule::getSwapFundingOutputs(j, coin_type, coin_to, parseAmount(coin, amount))) {
            const std::string error = bsx::json_error(j, "Unknown error");
            LOGE("getSwapFundingOutputs: %s", error.c_str());
            j["error"] = error;
        }
        convert_json(rvo, j, 0);
    });
}

std::shared_ptr<AnyMap> HybridNitroBSX::removeSwap(const std::string &swap_id_hex)
{
    return guarded("removeSwap", [&](const std::shared_ptr<AnyMap> &rvo) {
        std::vector<unsigned char> swap_id;
        if (0 != bsx::decode_hex(swap_id, swap_id_hex)) {
            throw std::runtime_error("Invalid swap id hex");
        }
        int rv = BSXModule::removeSwap(swap_id);
        if (2 == rv) {
            throw std::runtime_error("The swap has not ended");
        }
        if (3 == rv) {
            throw std::runtime_error(
                "The swap sent its lock transaction and has not settled, so it is kept");
        }
        if (0 != rv) {
            throw std::runtime_error("Could not remove the swap");
        }
        rvo->setString("result", "success");
    });
}

std::shared_ptr<AnyMap> HybridNitroBSX::abandonSwap(const std::string &swap_id_hex)
{
    return guarded("abandonSwap", [&](const std::shared_ptr<AnyMap> &rvo) {
        std::vector<unsigned char> swap_id;
        if (0 != bsx::decode_hex(swap_id, swap_id_hex)) {
            throw std::runtime_error("Invalid swap id hex");
        }
        int rv = BSXModule::abandonSwap(swap_id);
        if (2 == rv) {
            throw std::runtime_error("The swap is already completed or abandoned");
        }
        if (0 != rv) {
            throw std::runtime_error("Could not abandon the swap");
        }
        rvo->setString("result", "success");
    });
}

std::shared_ptr<AnyMap> HybridNitroBSX::removeRequest(const std::string &request_id_hex)
{
    return guarded("removeRequest", [&](const std::shared_ptr<AnyMap> &rvo) {
        std::vector<unsigned char> request_id;
        if (0 != bsx::decode_hex(request_id, request_id_hex)) {
            throw std::runtime_error("Invalid request id hex");
        }
        int rv = BSXModule::removeRequest(request_id);
        if (2 == rv) {
            throw std::runtime_error("A swap under the request has not ended");
        }
        if (3 == rv) {
            throw std::runtime_error(
                "A swap under the request sent its lock transaction, so it is kept in case that "
                "confirms");
        }
        if (4 == rv) {
            throw std::runtime_error("A pay-in is waiting on the offer it accepted");
        }
        if (0 != rv) {
            throw std::runtime_error("Could not remove the request");
        }
        rvo->setString("result", "success");
    });
}

std::shared_ptr<AnyMap> HybridNitroBSX::revokeOpenRequests()
{
    return guarded("revokeOpenRequests", [&](const std::shared_ptr<AnyMap> &rvo) {
        nlohmann::json j;
        if (0 != BSXModule::revokeOpenRequests(j)) {
            throw std::runtime_error(bsx::json_error(j, "Unknown error"));
        }
        convert_json(rvo, j, 0);
    });
}

std::shared_ptr<AnyMap> HybridNitroBSX::addCaCert(const std::string &label, const std::string &host,
                                                  double port, const std::string &pem)
{
    return guarded("addCaCert", [&](const std::shared_ptr<AnyMap> &rvo) {
        if (pem.empty()) {
            throw std::runtime_error("The certificate is empty");
        }
        if (port < 0 || port > 65535 || port != std::floor(port) || (!host.empty() && port < 1)) {
            throw std::runtime_error("Bad port");
        }
        const int rv = BSXModule::addCaCert(label, host, static_cast<uint16_t>(port), pem);
        if (2 == rv) {
            throw std::runtime_error("That is not a valid certificate");
        }
        if (0 != rv) {
            throw std::runtime_error("Could not store the certificate");
        }
        rvo->setString("result", "success");
    });
}

std::shared_ptr<AnyMap> HybridNitroBSX::listCaCerts()
{
    return guarded("listCaCerts", [&](const std::shared_ptr<AnyMap> &rvo) {
        nlohmann::json jc;
        if (0 != BSXModule::listCaCerts(jc)) {
            throw std::runtime_error(bsx::json_error(jc, "Unknown error"));
        }
        convert_json(rvo, jc, 0);
    });
}

std::shared_ptr<AnyMap> HybridNitroBSX::removeCaCert(int64_t id)
{
    return guarded("removeCaCert", [&](const std::shared_ptr<AnyMap> &rvo) {
        const int rv = BSXModule::removeCaCert(id);
        if (2 == rv) {
            throw std::runtime_error("No such certificate");
        }
        if (0 != rv) {
            throw std::runtime_error("Could not remove the certificate");
        }
        rvo->setString("result", "success");
    });
}

std::shared_ptr<AnyMap> HybridNitroBSX::listPinnedCerts()
{
    return guarded("listPinnedCerts", [&](const std::shared_ptr<AnyMap> &rvo) {
        nlohmann::json jc;
        if (0 != BSXModule::listPinnedCerts(jc)) {
            throw std::runtime_error(bsx::json_error(jc, "Unknown error"));
        }
        convert_json(rvo, jc, 0);
    });
}

std::shared_ptr<AnyMap> HybridNitroBSX::removePinnedCert(const std::string &host, double port)
{
    return guarded("removePinnedCert", [&](const std::shared_ptr<AnyMap> &rvo) {
        if (port < 1 || port > 65535 || port != std::floor(port)) {
            throw std::runtime_error("Bad port");
        }
        const int rv = BSXModule::removePinnedCert(host, (uint16_t)port);
        if (2 == rv) {
            throw std::runtime_error("No pinned certificate for that server");
        }
        if (0 != rv) {
            throw std::runtime_error("Could not forget the certificate");
        }
        rvo->setString("result", "success");
    });
}

std::shared_ptr<AnyMap> HybridNitroBSX::createDeposit(const std::shared_ptr<AnyMap> &data)
{
    return guarded("createDeposit", [&](const std::shared_ptr<AnyMap> &rvo) {
        bsx::DepositOptions options;
        options.m_coin_from = getCoin(*this, data, "coin_from");
        options.m_coin_to = getCoin(*this, data, "coin_to");
        options.m_amount_from = getAmount(*this, data, "amount_from", options.m_coin_from);
        options.m_min_amount_to = getAmount(*this, data, "min_amount_to", options.m_coin_to);
        options.m_refund_address = getStr(data, "refund_address");
        options.m_address_to = getStr(data, "address_to");
        if (data->contains("referrer")) {
            options.m_referrer = getStr(data, "referrer");
        }
        getOfferLimits(data, options);
        nlohmann::json jr;
        if (0 != BSXModule::createDeposit(jr, options)) {
            throw std::runtime_error(bsx::json_error(jr, "Unknown error"));
        }
        convert_json(rvo, jr, 0);
    });
}

std::shared_ptr<AnyMap> HybridNitroBSX::listDeposits()
{
    return guarded("listDeposits", [&](const std::shared_ptr<AnyMap> &rvo) {
        nlohmann::json jr;
        if (0 != BSXModule::listDeposits(jr)) {
            throw std::runtime_error("Could not load the deposits");
        }
        convert_json(rvo, jr, 0);
    });
}

std::shared_ptr<AnyMap> HybridNitroBSX::requestOffersEstimate(const std::shared_ptr<AnyMap> &data)
{
    return guarded("requestOffersEstimate", [&](const std::shared_ptr<AnyMap> &rvo) {
        bsx::DepositOptions options;
        options.m_coin_from = getCoin(*this, data, "coin_from");
        options.m_coin_to = getCoin(*this, data, "coin_to");
        options.m_amount_from = getAmount(*this, data, "amount_from", options.m_coin_from);
        options.m_min_amount_to = getAmount(*this, data, "min_amount_to", options.m_coin_to);
        getOfferLimits(data, options);
        nlohmann::json jr;
        BSXModule::requestOffersEstimate(jr, options);
        convert_json(rvo, jr, 0);
    });
}

std::shared_ptr<AnyMap> HybridNitroBSX::getOffersEstimate(const std::string &message_id_hex)
{
    return guarded("getOffersEstimate", [&](const std::shared_ptr<AnyMap> &rvo) {
        std::vector<unsigned char> message_id;
        if (0 != bsx::decode_hex(message_id, message_id_hex)) {
            throw std::runtime_error("Invalid message id hex");
        }
        nlohmann::json jr;
        if (0 != BSXModule::getOffersEstimate(jr, message_id)) {
            throw std::runtime_error(bsx::json_error(jr, "Unknown error"));
        }
        convert_json(rvo, jr, 0);
    });
}

std::shared_ptr<AnyMap>
HybridNitroBSX::requestDepositAgain(const std::string &deposit_id_hex, int64_t min_amount_to,
                                    const std::optional<std::string> &coin_to,
                                    const std::optional<std::string> &address_to)
{
    return guarded("requestDepositAgain", [&](const std::shared_ptr<AnyMap> &rvo) {
        std::vector<unsigned char> deposit_id;
        if (0 != bsx::decode_hex(deposit_id, deposit_id_hex)) {
            throw std::runtime_error("Invalid deposit id hex");
        }
        int coin_type_to{0};
        if (coin_to && !coin_to->empty()) {
            coin_type_to = coinTypeFromTicker(coin_to->c_str());
            if (coin_type_to == 0) {
                throw std::runtime_error(strprintf("Unknown coin ticker: '%s'", *coin_to));
            }
        }
        nlohmann::json jr;
        if (0 != BSXModule::requestDepositAgain(jr, deposit_id, min_amount_to, coin_type_to,
                                                address_to.value_or(""))) {
            throw std::runtime_error(bsx::json_error(jr, "Unknown error"));
        }
        convert_json(rvo, jr, 0);
    });
}

std::shared_ptr<AnyMap> HybridNitroBSX::cancelDeposit(const std::string &deposit_id_hex)
{
    return guarded("cancelDeposit", [&](const std::shared_ptr<AnyMap> &rvo) {
        std::vector<unsigned char> deposit_id;
        if (0 != bsx::decode_hex(deposit_id, deposit_id_hex)) {
            throw std::runtime_error("Invalid deposit id hex");
        }
        nlohmann::json jr;
        if (0 != BSXModule::cancelDeposit(jr, deposit_id)) {
            throw std::runtime_error(bsx::json_error(jr, "Unknown error"));
        }
        convert_json(rvo, jr, 0);
    });
}

std::shared_ptr<AnyMap> HybridNitroBSX::setDepositRefundAddress(const std::string &deposit_id_hex,
                                                                const std::string &address)
{
    return guarded("setDepositRefundAddress", [&](const std::shared_ptr<AnyMap> &rvo) {
        std::vector<unsigned char> deposit_id;
        if (0 != bsx::decode_hex(deposit_id, deposit_id_hex)) {
            throw std::runtime_error("Invalid deposit id hex");
        }
        nlohmann::json jr;
        if (0 != BSXModule::setDepositRefundAddress(jr, deposit_id, address)) {
            throw std::runtime_error(bsx::json_error(jr, "Unknown error"));
        }
        convert_json(rvo, jr, 0);
    });
}

std::shared_ptr<AnyMap> HybridNitroBSX::rescueDeposit(const std::string &deposit_id_hex)
{
    return guarded("rescueDeposit", [&](const std::shared_ptr<AnyMap> &rvo) {
        std::vector<unsigned char> deposit_id;
        if (0 != bsx::decode_hex(deposit_id, deposit_id_hex)) {
            throw std::runtime_error("Invalid deposit id hex");
        }
        nlohmann::json jr;
        if (0 != BSXModule::rescueDeposit(jr, deposit_id)) {
            throw std::runtime_error(bsx::json_error(jr, "Unknown error"));
        }
        convert_json(rvo, jr, 0);
    });
}

std::shared_ptr<AnyMap> HybridNitroBSX::rescanDeposits(const std::string &coin,
                                                       const std::optional<std::string> &from_date,
                                                       std::optional<double> from_height)
{
    return guarded("rescanDeposits", [&](const std::shared_ptr<AnyMap> &rvo) {
        const int coin_type = coinTypeFromTicker(coin.c_str());
        if (coin_type == 0) {
            throw std::runtime_error(strprintf("Unknown coin ticker: '%s'", coin));
        }
        if (from_height && (*from_height < 0 || *from_height != std::floor(*from_height) ||
                            *from_height > (double)INT32_MAX)) {
            throw std::runtime_error("The height is not a block number");
        }
        const int rv = BSXModule::rescanDepositChain(
            coin_type, from_height ? (int64_t)*from_height : -1, from_date.value_or(""));
        if (2 == rv) {
            throw std::runtime_error("A deposit scan is already running for the coin");
        }
        if (3 == rv) {
            throw std::runtime_error("The coin's deposit scan needs a date to scan from");
        }
        if (4 == rv) {
            throw std::runtime_error("The date is not a UTC yyyy-mm-dd up to today");
        }
        if (0 != rv) {
            throw std::runtime_error("The coin has no native wallet to scan");
        }
        rvo->setString("result", "success");
    });
}

std::shared_ptr<AnyMap> HybridNitroBSX::stopDepositScan(const std::string &coin)
{
    return guarded("stopDepositScan", [&](const std::shared_ptr<AnyMap> &rvo) {
        const int coin_type = coinTypeFromTicker(coin.c_str());
        if (coin_type == 0) {
            throw std::runtime_error(strprintf("Unknown coin ticker: '%s'", coin));
        }
        int64_t stopped_at{-1};
        const int rv = BSXModule::stopDepositScan(stopped_at, coin_type);
        if (2 == rv) {
            throw std::runtime_error("No deposit scan is running for the coin");
        }
        if (3 == rv) {
            throw std::runtime_error("Only a Monero deposit scan can be stopped");
        }
        if (0 != rv) {
            throw std::runtime_error("Stopping the deposit scan failed");
        }
        rvo->setString("result", "success");
        rvo->setInt64("stopped_at", stopped_at);
    });
}

std::shared_ptr<AnyMap> HybridNitroBSX::requestSwapRecovery()
{
    return guarded("requestSwapRecovery", [&](const std::shared_ptr<AnyMap> &rvo) {
        std::string str_error;
        if (0 != BSXModule::requestSwapRecovery(str_error)) {
            throw std::runtime_error(str_error);
        }
        rvo->setString("result", "success");
    });
}

int HybridNitroBSX::savedAddressCoin(const std::string &coin)
{
    const int coin_type = coinTypeFromTicker(coin.c_str());
    if (coin_type == 0) {
        throw std::runtime_error(strprintf("Unknown coin ticker: '%s'", coin));
    }
    return coin_type;
}

std::shared_ptr<AnyMap> HybridNitroBSX::savedAddresses(const std::string &coin)
{
    return guarded("savedAddresses", [&](const std::shared_ptr<AnyMap> &rvo) {
        nlohmann::json list;
        if (0 != BSXModule::savedAddresses(list, savedAddressCoin(coin))) {
            throw std::runtime_error("Could not load the saved addresses");
        }
        convert_json(rvo, nlohmann::json{{"addresses", list}}, 0);
    });
}

std::shared_ptr<AnyMap> HybridNitroBSX::rememberAddress(const std::string &coin,
                                                        const std::string &address,
                                                        const std::optional<std::string> &label)
{
    return guarded("rememberAddress", [&](const std::shared_ptr<AnyMap> &rvo) {
        if (0 != BSXModule::rememberAddress(savedAddressCoin(coin), address,
                                            label ? &*label : nullptr)) {
            throw std::runtime_error("Could not save the address");
        }
        rvo->setString("result", "success");
    });
}

std::shared_ptr<AnyMap> HybridNitroBSX::forgetAddress(const std::string &coin,
                                                      const std::string &address)
{
    return guarded("forgetAddress", [&](const std::shared_ptr<AnyMap> &rvo) {
        if (0 != BSXModule::forgetAddress(savedAddressCoin(coin), address)) {
            throw std::runtime_error("Could not forget the address");
        }
        rvo->setString("result", "success");
    });
}

std::shared_ptr<AnyMap> HybridNitroBSX::clearFailedBlocks(const std::string &coin)
{
    return guarded("clearFailedBlocks", [&](const std::shared_ptr<AnyMap> &rvo) {
        const int coin_type = coinTypeFromTicker(coin.c_str());
        if (coin_type == 0) {
            throw std::runtime_error(strprintf("Unknown coin ticker: '%s'", coin));
        }
        const int rv = BSXModule::clearFailedBlocks(coin_type);
        if (2 == rv) {
            throw std::runtime_error("The coin is not enabled");
        }
        if (0 != rv) {
            throw std::runtime_error("Could not clear the coin's failed blocks");
        }
        rvo->setString("result", "success");
    });
}

std::shared_ptr<AnyMap> HybridNitroBSX::resetState()
{
    return guarded("resetState", [&](const std::shared_ptr<AnyMap> &rvo) {
        nlohmann::json jr;
        if (0 != BSXModule::resetState(jr)) {
            throw std::runtime_error(bsx::json_error(jr, "Unknown error"));
        }
        convert_json(rvo, jr, 0);
    });
}

std::shared_ptr<AnyMap> HybridNitroBSX::requestSwapSync(const std::shared_ptr<AnyMap> &data)
{
    return guarded("requestSwap", [&](const std::shared_ptr<AnyMap> &rvo) {
        bsx::SwapOptions swap_options;
        bsx::SwapRequestReturn srr;

        swap_options.m_coin_from = getCoin(*this, data, "coin_from");
        swap_options.m_coin_to = getCoin(*this, data, "coin_to");
        swap_options.m_amount_from =
            getAmount(*this, data, "amount_from", swap_options.m_coin_from);
        swap_options.m_amount_to = getAmount(*this, data, "amount_to", swap_options.m_coin_to);
        swap_options.m_address_to = getStr(data, "address_to");
        if (data->contains("change_address")) {
            swap_options.m_change_address = getStr(data, "change_address");
        }
        if (data->contains("referrer")) {
            swap_options.m_referrer = getStr(data, "referrer");
        }
        getOfferLimits(data, swap_options);

        if (!data->contains("outputs") || !data->isArray("outputs")) {
            throw std::runtime_error("Missing or invalid property: 'outputs'");
        }
        auto ci_from = this->ci(swap_options.m_coin_from);
        if (!ci_from) {
            throw std::runtime_error("Unable to get coin from interface");
        }

        AnyArray outputs = data->getArray("outputs");
        for (size_t i = 0; i < outputs.size(); i++) {
            if (!std::holds_alternative<std::string>(outputs[i])) {
                throw std::runtime_error(strprintf("Unexpected type for 'output', %d", i));
            }
            std::vector<unsigned char> output_bytes;
            if (0 != bsx::decode_hex(output_bytes, std::get<std::string>(outputs[i]))) {
                throw std::runtime_error(strprintf("Invalid hex: 'output', %d", i));
            }
            bsx::SwapInput prevout;
            prevout.m_outpoint = ci_from->getOutpoint();
            int rv = prevout.m_outpoint->from_bytes(output_bytes.data(), output_bytes.size());
            if (rv <= 0) {
                throw std::runtime_error(strprintf("Decoding outpoint failed: '%d'", i));
            }
            size_t o = rv;
            prevout.m_output = ci_from->getOutput();
            rv = prevout.m_output->from_bytes(output_bytes.data() + o, output_bytes.size() - o);
            if (rv <= 0) {
                throw std::runtime_error(strprintf("Decoding output failed: '%d'", i));
            }
            swap_options.m_outputs_from.push_back(std::move(prevout));
        }

        if (0 != BSXModule::requestSwap(swap_options, srr) || srr.m_str_error.size()) {
            throw std::runtime_error(srr.m_str_error);
        }
        rvo->setString("request_id", bsx::hex_str(srr.m_request_id, 28));
    });
}

std::shared_ptr<AnyMap> HybridNitroBSX::acceptOfferSync(const std::string &offer_id_hex)
{
    return guarded("acceptOffer", [&](const std::shared_ptr<AnyMap> &rvo) {
        std::vector<unsigned char> offer_id;
        if (0 != bsx::decode_hex(offer_id, offer_id_hex)) {
            throw std::runtime_error("Invalid offer id hex");
        }
        nlohmann::json ai;
        if (0 != BSXModule::acceptOffer(ai, offer_id)) {
            throw std::runtime_error(bsx::json_error(ai, "Unknown error"));
        }
        convert_json(rvo, ai, 0);
    });
}

// Run off the js thread so that awaiting the getKey callback cannot deadlock.
std::shared_ptr<Promise<std::shared_ptr<AnyMap>>>
HybridNitroBSX::requestSwap(const std::shared_ptr<AnyMap> &data)
{
    auto self = shared_cast<HybridNitroBSX>();
    return Promise<std::shared_ptr<AnyMap>>::async(
        [self, data]() { return self->requestSwapSync(data); });
}

std::shared_ptr<Promise<std::shared_ptr<AnyMap>>>
HybridNitroBSX::acceptOffer(const std::string &offer_id_hex)
{
    auto self = shared_cast<HybridNitroBSX>();
    return Promise<std::shared_ptr<AnyMap>>::async(
        [self, offer_id_hex]() { return self->acceptOfferSync(offer_id_hex); });
}

} // namespace margelo::nitro::nitrobsx
