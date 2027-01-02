/*Copyright (c) 2025-2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "BSXModule.h"
#include "BSXContext.h"
#include "arith_uint256.h"
#include "bsx/types.h"
#include "coins/btc_base/script.h"
#include "coins/registry.h"
#include "coins/types.h"
#include "crypto/common.h"
#include "crypto/merkle.h"
#include "crypto/scrypt.h"
#include "crypto/sealed_key.h"
#include "crypto/util.h"
#include "messages_npb.h"
#include "mnemonic/mnemonic.h"
#include "network/ca_roots.h"
#include "network/nostr_transport.h"
#include "network/pem.h"
#include "schema.h"
#include "smsg.h"
#include "uint256.h"
#include "util/int.h"
#include "util/json.h"
#include "util/log.h"
#include "util/platform.h"
#include "util/random.h"
#include "util/str.h"
#include "util/strencodings.h"
#include "util/thread.h"
#include "util/time.h"
#include "util/tinyformat.h"
#include "version.h"

#include "coin_config.h"

#include "wallet/account_wallet.h"
#include "wallet/debug_wallet.h"
#include "wallet/encrypted_seed.h"
#include "wallet/host_wallet.h"
#include "wallet/native_wallet.h"
#if BSX_WALLET_XMR
#include "coins/xmr/xmr.h"
#include "wallet/xmr/account_wallet.h"
#include "wallet/xmr/chain.h"
#endif

#include "compat/sockets.h"

#include <secp256k1.h>
#include <secp256k1_ed25519.h>

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <limits>
#include <map>
#include <string>
#include <sys/stat.h>
#include <vector>

#if defined(_WIN32)
#include <direct.h>
#elif defined(__APPLE__)
#include <malloc/malloc.h>
#include <unistd.h>
#else
#include <malloc.h>
#include <unistd.h>
#endif

// mallinfo2 replaced mallinfo in glibc 2.33, the older struct using int fields
// that wrap once the process passes 4GB.  Bionic's mallinfo is already 64 bit.
#if defined(__GLIBC__) && defined(__GLIBC_PREREQ)
#if __GLIBC_PREREQ(2, 33)
#define BSX_HAVE_MALLINFO2 1
#endif
#endif

namespace bsx {

static int file_exists(const char *filename)
{
    struct stat buffer;
    if (stat(filename, &buffer) == 0) {
        return 1;
    }
    if (errno == ENOENT) {
        return 0;
    }
    // file exists but can't be opened, continue so error is raised
    return 1;
}

static bool loopbackHost(const std::string &host)
{
    return host == "127.0.0.1" || host == "localhost" || host == "::1" || host == "[::1]";
}

static int decodePin(std::vector<unsigned char> &pin, const std::string &hex,
                     const std::string &url)
{
    if (0 != decode_hex(pin, hex) || pin.size() != 32) {
        LOGE("cert_sha256 for %s is not 32 bytes of hex", urlWithoutLogin(url).c_str());
        return 1;
    }
    return 0;
}

// A string, or a list of them for a rotation. Empty when the server names none.
static int pinsFrom(std::vector<std::vector<unsigned char>> &pins, const nlohmann::json &server,
                    const std::string &url)
{
    if (!server.contains("cert_sha256")) {
        return 0;
    }
    const auto &field = server["cert_sha256"];
    auto take = [&](const nlohmann::json &one) {
        if (!one.is_string()) {
            LOGE("cert_sha256 for %s must be hex or a list of hex", urlWithoutLogin(url).c_str());
            return 1;
        }
        std::vector<unsigned char> pin;
        if (0 != decodePin(pin, one.get<std::string>(), url)) {
            return 1;
        }
        pins.push_back(std::move(pin));
        return 0;
    };
    if (field.is_string()) {
        return take(field);
    }
    if (!field.is_array() || field.empty()) {
        LOGE("cert_sha256 for %s must be hex or a list of hex", urlWithoutLogin(url).c_str());
        return 1;
    }
    for (const auto &one : field) {
        if (0 != take(one)) {
            return 1;
        }
    }
    return 0;
}

static int tlsOptionsFrom(TlsOptions &tls_options, const nlohmann::json &server,
                          const std::string &url, int chain_type,
                          std::vector<std::vector<unsigned char>> *pins)
{
    if (server.contains("verify_certs_mode")) {
        const auto mode_name = server["verify_certs_mode"].get<std::string>();
        if (!verifyCertsModeFromString(mode_name, tls_options.mode)) {
            LOGE("Unknown verify_certs_mode %s for %s", mode_name.c_str(),
                 urlWithoutLogin(url).c_str());
            return 1;
        }
    }
    if (server.contains("verify_hostname")) {
        tls_options.verify_hostname = server["verify_hostname"].get<bool>();
    }
    if (pins && 0 != pinsFrom(*pins, server, url)) {
        return 1;
    }
    if (VerifyCertsMode::NONE == tls_options.mode && ChainParams::REGTEST != chain_type) {
        LOGE("verify_certs_mode none is refused off regtest: %s", urlWithoutLogin(url).c_str());
        return 1;
    }
    return 0;
}

// With require_server_identity, mainnet refuses a server that is neither pinned nor
// checked against a chain, and a cleartext server. A loopback glue on ws is the local rig.
static int requireServerIdentity(bool required, int chain_type, const std::string &url,
                                 const std::string &host, const std::string &scheme,
                                 VerifyCertsMode mode,
                                 const std::vector<std::vector<unsigned char>> &pins, bool glue)
{
    if (!required || ChainParams::MAINNET != chain_type) {
        return 0;
    }
    const bool tls = scheme == "ssl" || scheme == "https" || scheme == "wss";
    const bool local = loopbackHost(host);
    if (!tls && !(glue && scheme == "ws" && local)) {
        LOGE("%s is not TLS; mainnet refuses it", urlWithoutLogin(url).c_str());
        return 1;
    }
    const bool chained = VerifyCertsMode::STRICT == mode || VerifyCertsMode::OPTIONAL == mode;
    if (tls && pins.empty() && !chained) {
        LOGE("%s needs cert_sha256 or verify_certs_mode strict", urlWithoutLogin(url).c_str());
        return 1;
    }
    return 0;
}

BSXModule::BSXModule()
{
    // Built before the module completes, so a static module is destroyed before the pool it frees into
    LockedPoolManager::Instance();
    BSXDB::m_time = std::make_shared<TimeKeeper>();
    m_bridge = std::make_unique<Bridge>();
    m_bridge->m_time = m_time;
}

BSXModule::~BSXModule() { finalise(); }

// The providers the app names, by registry key; any other shows by fingerprint, with a warning
static std::vector<KnownProvider> listedProviders(int chain_type)
{
    struct Entry {
        int chain_type;
        const char *key_hex;
        const char *label;
    };
    static const std::vector<Entry> entries = {};
    std::vector<KnownProvider> listed;
    for (const auto &entry : entries) {
        KnownProvider provider;
        if (entry.chain_type != chain_type || 0 != decode_hex(provider.m_key, entry.key_hex) ||
            provider.m_key.size() != 33) {
            continue;
        }
        provider.m_label = entry.label;
        provider.m_listed = true;
        listed.push_back(std::move(provider));
    }
    return listed;
}

static std::string providerFingerprint(const std::vector<unsigned char> &key)
{
    unsigned char key_id[20];
    if (key.size() != 33 || 0 != get_pubkeyid(key_id, key.data())) {
        return "";
    }
    const std::string hex = hex_str(std::vector<unsigned char>(key_id, key_id + 8));
    return hex.substr(0, 4) + " " + hex.substr(4, 4) + " " + hex.substr(8, 4) + " " +
           hex.substr(12, 4);
}

int BSXModule::initialise(bool start_thread)
{
    if (m_starting.exchange(true)) {
        LOGE("BSXModule::initialise: Already starting");
        return 1;
    }
    return initialiseClaimed(start_thread);
}

int BSXModule::initialiseClaimed(bool start_thread)
{
    struct ClearStarting {
        std::atomic<bool> &flag;
        ~ClearStarting() { flag.store(false); }
    } clear{m_starting};
    return initialiseModule(start_thread);
}

int BSXModule::initialiseModule(bool start_thread)
{
    const auto started = std::chrono::steady_clock::now();
    auto mark = started;
    const auto lap = [&mark]() -> int64_t {
        const auto now = std::chrono::steady_clock::now();
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(now - mark);
        mark = now;
        return ms.count();
    };
    LOGI("Starting mBSX %s", NitroBSX_VERSION_FULL);
    LOGI("SQLite version: %s", sqliteVersion());
    platform_init();
    notifyStartup("config");
    if (m_running) {
        LOGE("BSXModule::initialise: Already running");
        return 1;
    }
    clearCoinRegistries();
    m_electrum_client_count = 0;
    m_stopping.store(false);
#if defined(_WIN32)
    const int mkdir_rv = _mkdir(m_settings.m_datadir.c_str());
#else
    const int mkdir_rv = mkdir(m_settings.m_datadir.c_str(), S_IRWXU);
#endif
    if (mkdir_rv == -1 && errno != EEXIST) {
        LOGE("BSXModule::initialise: mkdir failed");
        return 1;
    }

    if (m_random_context.initialise()) {
        LOGE("BSXModule::initialise: Failed to initialise random context");
        return 1;
    }

    {
        // Only the setters' fields carry over, so a key left out of the config is back to its default
        BSXSettings settings;
        settings.m_datadir = m_settings.m_datadir;
        settings.m_app_type = m_settings.m_app_type;
        settings.m_chain_type = m_settings.m_chain_type;
        m_settings = settings;
    }
    std::string config_path = m_settings.m_datadir + "/config.json";
    if (file_exists(config_path.c_str()) == 1) {
        LOGI("Loading config.");
        try {
            std::ifstream ifc(config_path);
            if (!ifc.is_open()) {
                throw std::runtime_error("Error opening config file");
            }
            nlohmann::json j = nlohmann::json::parse(ifc);
            ifc.close();
            if (j.contains("debug")) {
                m_settings.m_debug = j["debug"].get<bool>();
            }
            if (j.contains("altruistic")) {
                m_settings.m_altruistic = j["altruistic"].get<bool>();
            }
            if (j.contains("swipe_only_with_lock_b")) {
                m_settings.m_swipe_only_with_lock_b = j["swipe_only_with_lock_b"].get<bool>();
            }
            if (j.contains("store_mnemonic")) {
                m_settings.m_store_mnemonic = j["store_mnemonic"].get<bool>();
            }
            if (j.contains("encrypt_db")) {
                m_settings.m_encrypt_db = j["encrypt_db"].get<bool>();
            }
            if (j.contains("max_fee_bps")) {
                m_settings.m_max_fee_bps = j["max_fee_bps"].get<int64_t>();
            }
            if (j.contains("max_bridged_offers")) {
                int max_bridged_offers = j["max_bridged_offers"].get<int>();
                if (max_bridged_offers < 1) {
                    LOGE("BSXModule::initialise: Invalid max_bridged_offers %d",
                         max_bridged_offers);
                    return 1;
                }
                m_settings.m_max_bridged_offers = max_bridged_offers;
            }
            if (j.contains("bridged_rate_better_bps")) {
                int64_t bps = j["bridged_rate_better_bps"].get<int64_t>();
                if (bps < 0 || bps > 10000) {
                    LOGE("BSXModule::initialise: Invalid bridged_rate_better_bps %" PRId64, bps);
                    return 1;
                }
                m_settings.m_bridged_rate_better_bps = bps;
            }
            if (j.contains("offer_rate_worse_bps")) {
                int64_t bps = j["offer_rate_worse_bps"].get<int64_t>();
                if (bps < 0 || bps > 10000) {
                    LOGE("BSXModule::initialise: Invalid offer_rate_worse_bps %" PRId64, bps);
                    return 1;
                }
                m_settings.m_offer_rate_worse_bps = bps;
            }
            if (j.contains("proxy")) {
                const auto &proxy = j["proxy"];
                if (proxy.contains("host")) {
                    m_settings.m_proxy.host = proxy["host"].get<std::string>();
                    if (m_settings.m_proxy.host.empty()) {
                        LOGE("Proxy host is empty");
                        return 1;
                    }
                }
                if (proxy.contains("port")) {
                    const int port = proxy["port"].get<int>();
                    if (port < 1 || port > 65535) {
                        LOGE("Invalid proxy port %d", port);
                        return 1;
                    }
                    m_settings.m_proxy.port = (uint16_t)port;
                }
                if (proxy.contains("timeout_seconds")) {
                    const int timeout_seconds = proxy["timeout_seconds"].get<int>();
                    if (timeout_seconds < 1 || timeout_seconds > 600) {
                        LOGE("Invalid proxy timeout_seconds %d", timeout_seconds);
                        return 1;
                    }
                    m_settings.m_proxy.connect_timeout_millis = timeout_seconds * 1000;
                }
                if (m_settings.m_proxy.inUse() && 0 == m_settings.m_proxy.port) {
                    LOGE("A proxy host needs a port");
                    return 1;
                }
                if (m_settings.m_proxy.inUse()) {
                    LOGI("Connecting through %s:%d, timeout %ds", m_settings.m_proxy.host.c_str(),
                         m_settings.m_proxy.port, m_settings.m_proxy.connect_timeout_millis / 1000);
                }
            }
            if (j.contains("expire_data")) {
                m_settings.m_expire_data = j["expire_data"].get<bool>();
            }
            if (j.contains("verify_pos_headers")) {
                m_settings.m_verify_pos_headers = j["verify_pos_headers"].get<bool>();
            }
            if (j.contains("expire_data_after")) {
                m_settings.m_expire_data_after = j["expire_data_after"].get<int64_t>();
            }
            for (const auto &[key, setting] :
                 {std::pair<const char *, int *>{"min_lock_time_1", &m_settings.m_min_lock_time_1},
                  {"max_lock_time_1", &m_settings.m_max_lock_time_1},
                  {"min_lock_time_2", &m_settings.m_min_lock_time_2},
                  {"max_lock_time_2", &m_settings.m_max_lock_time_2},
                  {"min_lock_time_1_reverse", &m_settings.m_min_lock_time_1_reverse},
                  {"max_lock_time_1_reverse", &m_settings.m_max_lock_time_1_reverse},
                  {"min_lock_time_bridged", &m_settings.m_min_lock_time_bridged},
                  {"warn_lock_time_bridged", &m_settings.m_warn_lock_time_bridged},
                  {"max_lock_time_bridged", &m_settings.m_max_lock_time_bridged}}) {
                if (j.contains(key)) {
                    int lock_time = j[key].get<int>();
                    if (lock_time < 1) {
                        LOGE("BSXModule::initialise: Invalid %s %d", key, lock_time);
                        return 1;
                    }
                    *setting = lock_time;
                }
            }
            if (m_settings.m_max_lock_time_1 < m_settings.m_min_lock_time_1 ||
                m_settings.m_max_lock_time_2 < m_settings.m_min_lock_time_2 ||
                m_settings.m_max_lock_time_1_reverse < m_settings.m_min_lock_time_1_reverse ||
                m_settings.m_warn_lock_time_bridged < m_settings.m_min_lock_time_bridged ||
                m_settings.m_max_lock_time_bridged < m_settings.m_warn_lock_time_bridged) {
                LOGE("BSXModule::initialise: Invalid lock time range");
                return 1;
            }
            for (const auto &[key, setting] :
                 {std::pair<const char *, int *>{"sc_lock_release_min_margin",
                                                 &m_settings.m_sc_lock_release_min_margin},
                  {"sc_lock_spend_min_margin", &m_settings.m_sc_lock_spend_min_margin}}) {
                if (j.contains(key)) {
                    const int margin = j[key].get<int>();
                    *setting = std::clamp(margin, 10 * 60, 24 * 60 * 60);
                    if (*setting != margin) {
                        LOGW("BSXModule::initialise: %s %d out of range, using %d", key, margin,
                             *setting);
                    }
                }
            }
            if (!j.contains("chain")) {
                LOGE("BSXModule::initialise: Config is missing the chain type");
                return 1;
            }
            std::string chain_str = j["chain"].get<std::string>();
            chain_str = to_lower(chain_str);
            if (chain_str == "mainnet") {
                m_settings.m_chain_type = ChainParams::MAINNET;
            } else if (chain_str == "testnet") {
                m_settings.m_chain_type = ChainParams::TESTNET;
            } else if (chain_str == "regtest") {
                m_settings.m_chain_type = ChainParams::REGTEST;
            } else {
                LOGE("BSXModule::initialise: Unknown chain type %s", chain_str.c_str());
                return 1;
            }
            if (!j.contains("client") || !j["client"].is_string()) {
                LOGE("BSXModule::initialise: Config is missing the client name");
                return 1;
            }
            m_settings.m_client = j["client"].get<std::string>();
            if (m_settings.m_client.empty() ||
                m_settings.m_client.size() > npb::MAX_CLIENT_NAME_BYTES) {
                LOGE("BSXModule::initialise: Bad client name %s", m_settings.m_client.c_str());
                return 1;
            }
            if (j.contains("require_server_identity")) {
                m_settings.m_require_server_identity = j["require_server_identity"].get<bool>();
            }
            if (j.contains("bridge_pubkey")) {
                std::string s_bridge_pubkey = j["bridge_pubkey"].get<std::string>();
                int rv = decode_hex(m_settings.m_bridge_pubkey, s_bridge_pubkey);
                if (rv != 0) {
                    LOGE("BSXModule::initialise: Failed to set bridge pubkey");
                    return 1;
                }
            }
            if (j.contains("bridge_host")) {
                std::string bridge_host = j["bridge_host"].get<std::string>();
                if (bridge_host.find("://") != std::string::npos) {
                    Url parsed;
                    std::string str_error;
                    if (0 != parseUrl(bridge_host, parsed, str_error) ||
                        (parsed.protocol != "ws" && parsed.protocol != "wss")) {
                        LOGE("BSXModule::initialise: Bad bridge_host %s: %s", bridge_host.c_str(),
                             str_error.c_str());
                        return 1;
                    }
                    m_settings.m_bridge_host = parsed.host;
                    m_settings.m_bridge_port = parsed.port;
                    m_settings.m_bridge_use_ssl = parsed.protocol == "wss";
                } else {
                    m_settings.m_bridge_host = bridge_host;
                }
                LOGD("Bridge host setting: %s%s", m_settings.m_bridge_host.c_str(),
                     m_settings.m_bridge_use_ssl ? " (wss)" : "");
                nlohmann::json bridge_tls = nlohmann::json::object();
                if (j.contains("bridge_verify_certs_mode")) {
                    bridge_tls["verify_certs_mode"] = j["bridge_verify_certs_mode"];
                }
                if (j.contains("bridge_cert_sha256")) {
                    bridge_tls["cert_sha256"] = j["bridge_cert_sha256"];
                }
                std::vector<std::vector<unsigned char>> pins;
                const std::string scheme = m_settings.m_bridge_use_ssl ? "wss" : "ws";
                if (0 != tlsOptionsFrom(m_settings.m_bridge_tls_options, bridge_tls, bridge_host,
                                        m_settings.m_chain_type, &pins) ||
                    0 != requireServerIdentity(m_settings.m_require_server_identity,
                                               m_settings.m_chain_type, bridge_host,
                                               m_settings.m_bridge_host, scheme,
                                               m_settings.m_bridge_tls_options.mode, pins, true)) {
                    return 1;
                }
            }
            if (j.contains("bridge_port")) {
                m_settings.m_bridge_port = j["bridge_port"].get<size_t>();
                LOGD("Bridge port setting: %d", m_settings.m_bridge_port);
            }
            if (j.contains("bridge_host")) {
                nlohmann::json bridge_tls = nlohmann::json::object();
                if (j.contains("bridge_cert_sha256")) {
                    bridge_tls["cert_sha256"] = j["bridge_cert_sha256"];
                }
                std::vector<std::vector<unsigned char>> pins;
                if (0 != pinsFrom(pins, bridge_tls, j["bridge_host"].get<std::string>())) {
                    return 1;
                }
                notePins(m_settings.m_bridge_host, (uint16_t)m_settings.m_bridge_port,
                         std::move(pins));
            }
            if (j.contains("bridge_transport")) {
                const std::string transport = j["bridge_transport"].get<std::string>();
                if (transport != "nostr" && transport != "websocket") {
                    LOGE("BSXModule::initialise: Unknown bridge_transport %s", transport.c_str());
                    return 1;
                }
                m_settings.m_bridge_nostr = transport == "nostr";
                LOGD("Bridge transport setting: %s", transport.c_str());
            }
            if (j.contains("nostr_relays")) {
                std::vector<std::string> relays;
                for (const auto &entry : j["nostr_relays"]) {
                    const std::string url = entry.get<std::string>();
                    std::string host, path, str_error;
                    uint16_t port{0};
                    bool use_ssl{false};
                    if (0 != nostr::parseRelayUrl(url, host, port, path, use_ssl, str_error)) {
                        LOGE("BSXModule::initialise: Invalid nostr relay %s: %s", url.c_str(),
                             str_error.c_str());
                        return 1;
                    }
                    relays.push_back(url);
                }
                if (relays.empty()) {
                    LOGE("BSXModule::initialise: nostr_relays is empty");
                    return 1;
                }
                m_settings.m_nostr_relays = std::move(relays);
                LOGD("Nostr relays setting: %zu", m_settings.m_nostr_relays.size());
            }
            if (j.contains("keepalive_seconds")) {
                const int64_t keepalive_seconds = j["keepalive_seconds"].get<int64_t>();
                if (keepalive_seconds < 1) {
                    LOGE("BSXModule::initialise: Invalid keepalive_seconds %" PRId64,
                         keepalive_seconds);
                    return 1;
                }
                m_settings.m_keepalive_seconds = keepalive_seconds;
                LOGD("Keepalive seconds setting: %" PRId64, m_settings.m_keepalive_seconds);
            }
            if (j.contains("debug_rpc_port")) {
                m_settings.m_debug_rpc_port = j["debug_rpc_port"].get<size_t>();
                LOGD("Debug RPC port setting: %zu", m_settings.m_debug_rpc_port);
            }
            if (j.contains("check_update_seconds")) {
                int check_update_seconds = j["check_update_seconds"].get<int>();
                if (check_update_seconds < 1) {
                    LOGE("BSXModule::initialise: Invalid check_update_seconds %d",
                         check_update_seconds);
                    return 1;
                }
                m_settings.m_check_update_seconds = check_update_seconds;
                LOGD("Check update seconds setting: %d", m_settings.m_check_update_seconds);
            }
            if (j.contains("resend_msg_seconds")) {
                int resend_msg_seconds = j["resend_msg_seconds"].get<int>();
                if (resend_msg_seconds < 1) {
                    LOGE("BSXModule::initialise: Invalid resend_msg_seconds %d",
                         resend_msg_seconds);
                    return 1;
                }
                m_settings.m_resend_msg_seconds = resend_msg_seconds;
                LOGD("Resend message seconds setting: %d", m_settings.m_resend_msg_seconds);
            }
            if (j.contains("swap_request_valid_seconds")) {
                int swap_request_valid_seconds = j["swap_request_valid_seconds"].get<int>();
                if (swap_request_valid_seconds < 1) {
                    LOGE("BSXModule::initialise: Invalid swap_request_valid_seconds %d",
                         swap_request_valid_seconds);
                    return 1;
                }
                m_settings.m_swap_request_valid_seconds = swap_request_valid_seconds;
                LOGD("Swap request valid seconds setting: %d",
                     m_settings.m_swap_request_valid_seconds);
            }
            if (j.contains("retry_submit_delay")) {
                int retry_submit_delay = j["retry_submit_delay"].get<int>();
                if (retry_submit_delay < 1) {
                    LOGE("BSXModule::initialise: Invalid retry_submit_delay %d",
                         retry_submit_delay);
                    return 1;
                }
                m_settings.m_retry_submit_delay = retry_submit_delay;
                LOGD("Retry submit delay setting: %d", m_settings.m_retry_submit_delay);
            }
            if (j.contains("deposit_sweep_resign_seconds")) {
                int resign_seconds = j["deposit_sweep_resign_seconds"].get<int>();
                if (resign_seconds < 1) {
                    LOGE("BSXModule::initialise: Invalid deposit_sweep_resign_seconds %d",
                         resign_seconds);
                    return 1;
                }
                m_settings.m_deposit_sweep_resign_seconds = resign_seconds;
                LOGD("Deposit sweep resign seconds setting: %d",
                     m_settings.m_deposit_sweep_resign_seconds);
            }
            if (j.contains("electrum_poll_seconds")) {
                int electrum_poll_seconds = j["electrum_poll_seconds"].get<int>();
                if (electrum_poll_seconds < 1) {
                    LOGE("BSXModule::initialise: Invalid electrum_poll_seconds %d",
                         electrum_poll_seconds);
                    return 1;
                }
                m_settings.m_electrum_poll_seconds = electrum_poll_seconds;
                LOGD("Electrum poll seconds setting: %d", m_settings.m_electrum_poll_seconds);
            }
            if (j.contains("view_key_info_refresh_seconds")) {
                int view_key_info_refresh_seconds = j["view_key_info_refresh_seconds"].get<int>();
                if (view_key_info_refresh_seconds < 1) {
                    LOGE("BSXModule::initialise: Invalid view_key_info_refresh_seconds %d",
                         view_key_info_refresh_seconds);
                    return 1;
                }
                m_settings.m_view_key_info_refresh_seconds = view_key_info_refresh_seconds;
                LOGD("View key info refresh seconds setting: %d",
                     m_settings.m_view_key_info_refresh_seconds);
            }
            if (j.contains("view_key_tip_refresh_seconds")) {
                int view_key_tip_refresh_seconds = j["view_key_tip_refresh_seconds"].get<int>();
                if (view_key_tip_refresh_seconds < 1) {
                    LOGE("BSXModule::initialise: Invalid view_key_tip_refresh_seconds %d",
                         view_key_tip_refresh_seconds);
                    return 1;
                }
                m_settings.m_view_key_tip_refresh_seconds = view_key_tip_refresh_seconds;
                LOGD("View key tip refresh seconds setting: %d",
                     m_settings.m_view_key_tip_refresh_seconds);
            }
            if (j.contains("max_electrum_servers")) {
                int max_electrum_servers = j["max_electrum_servers"].get<int>();
                if (max_electrum_servers < 1) {
                    LOGE("BSXModule::initialise: Invalid max_electrum_servers %d",
                         max_electrum_servers);
                    return 1;
                }
                m_settings.m_max_electrum_servers = max_electrum_servers;
                LOGD("Max electrum servers setting: %d", m_settings.m_max_electrum_servers);
            }
            if (j.contains("coins")) {
                for (auto &[coin_ticker, coin_data] : j["coins"].items()) {
                    int coin_type = coinTypeFromTicker(coin_ticker.c_str());
                    if (coin_type < 1) {
                        LOGW("Skipping unknown coin type %s", coin_ticker.c_str());
                        continue;
                    }
                    if (!coin_data.value("enabled", false)) {
                        LOGI("Coin %s is disabled", coin_ticker.c_str());
                        continue;
                    }
                    if (0 != addCi(coin_type)) {
                        LOGW("Add_ci failed %s", coin_ticker.c_str());
                        continue;
                    }
                    auto ci_add = ci(coin_type);
                    LOGI("Adding Coin %s", ci_add->coinTicker());
                    ci_add->m_max_electrum_servers =
                        coin_data.value("max_electrum_servers", m_settings.m_max_electrum_servers);
                    if (ci_add->m_max_electrum_servers < 1) {
                        LOGE("BSXModule::initialise: Invalid max_electrum_servers %d for %s",
                             ci_add->m_max_electrum_servers, ci_add->coinTicker());
                        return 1;
                    }

                    if (!coin_data.value("verify_pos", true)) {
                        ci_add->setVerifyStake(false);
                        LOGI("PoS validation disabled for %s", ci_add->coinTicker());
                    }

                    int wallet_type = WalletTypes::NATIVE;
                    if (coin_data.contains("wallet") && coin_data["wallet"].contains("type")) {
                        std::string wallet_type_str =
                            coin_data["wallet"]["type"].get<std::string>();
                        wallet_type = WalletTypes::from_str(wallet_type_str.c_str());
                        if (wallet_type == 0) {
                            LOGE("BSXModule::initialise: Unknown wallet type %s for %s",
                                 wallet_type_str.c_str(), coin_ticker.c_str());
                            return 1;
                        }
                    }
                    const bool has_gap_limit =
                        coin_data.contains("wallet") && coin_data["wallet"].contains("gap_limit");
                    uint32_t gap_limit_set{AccountWallet::DEFAULT_GAP_LIMIT};
                    if (has_gap_limit) {
                        const auto &gap_limit = coin_data["wallet"]["gap_limit"];
                        if (!gap_limit.is_number_unsigned() || gap_limit.get<uint64_t>() == 0 ||
                            gap_limit.get<uint64_t>() > UINT32_MAX) {
                            LOGE("BSXModule::initialise: Invalid gap_limit for %s",
                                 coin_ticker.c_str());
                            return 1;
                        }
                        gap_limit_set = (uint32_t)gap_limit.get<uint64_t>();
                    }
                    if (ci_add->viewKeyChain()) {
                        if (0 != addViewKeyChain(*ci_add, coin_data)) {
                            return 1;
                        }
                        if (wallet_type == WalletTypes::ACCOUNT) {
                            m_xmr_wallet_gaps[coin_type] = gap_limit_set;
                        }
                        continue;
                    }
                    if (0 != addWallet(coin_type, wallet_type)) {
                        LOGW("addWallet failed %s", coin_ticker.c_str());
                    } else if (has_gap_limit) {
                        auto account = std::dynamic_pointer_cast<AccountWallet>(wallet(coin_type));
                        if (account) {
                            account->setGapLimit(gap_limit_set);
                        } else {
                            LOGW("BSXModule::initialise: gap_limit applies to account wallets, "
                                 "not %s's",
                                 coin_ticker.c_str());
                        }
                    }

                    const auto notify_main_loop = [this]() {
                        {
                            std::lock_guard<std::mutex> lk(m_mtx_cv);
                            m_data_woken = true;
                        }
                        m_cv.notify_all();
                    };
                    if (coin_data.contains("rpc")) {
                        const auto &rpc = coin_data["rpc"];
                        auto node = std::make_shared<NodeClient>(m_time);
                        if (!rpc.is_object() ||
                            0 != node->initialise(rpc.value("url", ""), ci_add.get(),
                                                  m_electrum_client_count++,
                                                  rpc.value("cookie_file", ""))) {
                            LOGE("BSXModule::initialise: Invalid rpc entry for %s",
                                 coin_ticker.c_str());
                            return 1;
                        }
                        node->setProxy(m_settings.m_proxy);
                        node->m_notify_main_loop = notify_main_loop;
                        ci_add->setNodeClient(node);
                        ci_add->setVerifyStake(false);
                        if (coin_data.contains("electrumx")) {
                            LOGI("%s is served by its node at %s, not its electrumx servers",
                                 coin_ticker.c_str(), node->m_url.c_str());
                        }
                    } else if (coin_data.contains("electrumx")) {
                        for (const auto &electrum_server : coin_data["electrumx"]) {
                            std::string server_url = electrum_server["url"].get<std::string>();
                            if (electrum_server.value("disabled", false)) {
                                LOGI("Electrum server %s is disabled",
                                     urlWithoutLogin(server_url).c_str());
                                continue;
                            }
                            auto client = std::make_shared<ElectrumClient>(m_time);

                            if (0 != client->initialise(server_url, ci_add.get(),
                                                        m_random_context.randomInt(),
                                                        m_electrum_client_count++)) {
                                LOGW("Unable to parse Electrum server URL %s",
                                     urlWithoutLogin(server_url).c_str());
                                continue;
                            }
                            client->setCertVerifier(
                                [this](const std::string &host, uint16_t port,
                                       const std::vector<unsigned char> &fingerprint,
                                       bool chain_valid) {
                                    return verifyServerCert(host, port, fingerprint, chain_valid);
                                });

                            TlsOptions tls_options;
                            std::vector<std::vector<unsigned char>> pins;
                            if (0 != tlsOptionsFrom(tls_options, electrum_server, server_url,
                                                    m_settings.m_chain_type, &pins) ||
                                0 != requireServerIdentity(m_settings.m_require_server_identity,
                                                           m_settings.m_chain_type, server_url,
                                                           client->m_host, client->m_protocol,
                                                           tls_options.mode, pins, false)) {
                                return 1;
                            }
                            notePins(client->m_host, (uint16_t)client->m_port, std::move(pins));
                            client->setTlsOptions(tls_options);
                            client->setProxy(m_settings.m_proxy);
                            if (electrum_server.contains("haveverbosetx")) {
                                client->m_have_verbose_tx =
                                    electrum_server["haveverbosetx"].get<bool>();
                            }
                            client->m_notify_main_loop = notify_main_loop;
                            ci_add->addElectrumServer(client);
                        }
                    }
                }
            }
        } catch (std::exception &e) {
            LOGW("Could not parse config file %s, error %s", config_path.c_str(), e.what());
            return 1;
        }
        notifySettingsChanged();
    } else {
        LOGW("Config file not found.");
    }

    if (m_settings.m_chain_type == ChainParams::MAINNET && m_settings.m_debug) {
        LOGE("BSXModule::initialise: Debug mode is disabled on mainnet");
        return 1;
    }

    const int64_t config_ms = lap();
    notifyStartup("database");
    m_db_path = m_settings.m_datadir + "/db.sqlite";
    if (0 != prepareDbKey()) {
        return 1;
    }
    if (db::check_db(m_db_path, m_db_key) != 0) {
        LOGE("BSXModule::initialise: check_db failed");
        return 1;
    }
    m_listed_providers = listedProviders(m_settings.m_chain_type);
    if (0 != seedKnownProviders()) {
        LOGE("BSXModule::initialise: seedKnownProviders failed");
        return 1;
    }
    const int64_t db_ms = lap();

    if (!m_have_main_key && m_main_key_password.empty() &&
        m_settings.m_chain_type == ChainParams::MAINNET) {
        LOGE("BSXModule::initialise: A main key password is required to store a seed on mainnet");
        return 1;
    }
    // After check_db: the config pass above only constructs the wallets, and the
    // seed cannot be stored before the schema exists.  Also sets m_key.
    const SecureString main_key_password =
        m_main_key_password.empty() ? SecureString(SEED_PASSWORD) : m_main_key_password;
    const uint32_t main_key_iterations =
        m_main_key_password.empty() ? SEED_ITERATIONS : encrypted_seed::DEFAULT_ITERATIONS;
    if (!m_have_main_key && 0 != loadOrCreateMainExtkey(main_key_password, main_key_iterations)) {
        LOGE("BSXModule::initialise: failed to load the main extkey");
        return 1;
    }
    if (0 != recordHostRestore()) {
        LOGE("BSXModule::initialise: failed to record the restore");
        return 1;
    }
    if (0 != recordSkippedRecovery()) {
        LOGE("BSXModule::initialise: failed to record the skipped recovery");
        return 1;
    }
    const int64_t key_ms = lap();
    notifyStartup("swaps");

    if (m_settings.m_bridge_pubkey.size() != 33) {
        LOGE("Bridge pubkey is not set");
        return 1;
    }
    if (!m_key) {
        LOGE("Identity key is not set");
        return 1;
    }

    if (0 != activateSwaps()) {
        LOGE("Activate swaps failed");
        return 1;
    }
    if (0 != activateDeposits()) {
        LOGE("Activate deposits failed");
        return 1;
    }
    const int64_t swaps_ms = lap();
    notifyStartup("block_index");
    for (auto &ci : coinInterfaces()) {
        if (ci->viewKeyChain()) {
            continue;
        }
        if (0 != ci->loadBlockIndex()) {
            LOGE("Failed to load %s block index", ci->coinTicker());
        }
    }
    const int64_t block_index_ms = lap();
    notifyStartup("anchors");
    {
        BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
        for (auto &ci : coinInterfaces()) {
            if (!ci->viewKeyChain()) {
                recheckChainAnchor(*ci);
            }
        }
    }
    const int64_t anchors_ms = lap();
    notifyStartup("servers");

    // After check_db: the anchors and the server's pin are both read from it, and
    // the config pass that built the clients runs before the schema exists.
    std::vector<CoopThread> starts;
    for (auto &ci : coinInterfaces()) {
        if (ci->viewKeyChain()) {
            continue;
        }
        if (auto node = ci->nodeClient()) {
            if (0 != loadNodeLogin(*ci, *node) || 0 != restoreNodeScan(*ci, *node) ||
                0 != node->start(getTime())) {
                LOGW("Unable to start the %s node client", ci->coinTicker());
            }
            continue;
        }
        if (0 != selectElectrumServers(*ci)) {
            LOGW("Unable to persist the %s electrum servers", ci->coinTicker());
        }
        for (auto &client : ci->electrumServers()) {
            if (!client->active()) {
                continue;
            }
            if (0 != loadServerAnchors(*client)) {
                LOGW("Unable to load trust anchors: %s %s", ci->coinTicker(),
                     client->m_host.c_str());
            }
            starts.emplace_back([this, ci, client]() {
                if (0 != client->start(getTime())) {
                    LOGW("Unable to start Electrum server: %s %s", ci->coinTicker(),
                         client->m_host.c_str());
                }
            });
        }
    }
    for (auto &start : starts) {
        start.join();
    }
    if (0 != loadViewKeyChainCaches()) {
        LOGW("Unable to load the view-key chains' caches");
    }
    {
        BSX_SCOPED_LOCK lock(m_mtx_view_key_chains);
        for (auto &[coin_type, chain] : m_view_key_chains) {
#if BSX_WALLET_XMR
            if (auto *xmr_chain = dynamic_cast<xmr::Chain *>(chain.get())) {
                for (auto &daemon : xmr_chain->daemons()) {
                    TlsOptions options = daemon->tlsOptions();
                    if (0 != applyTrustAnchors(daemon->host(), daemon->port(), options)) {
                        LOGE("Unable to load trust anchors for %s", daemon->host().c_str());
                        return 1;
                    }
                    daemon->setTlsOptions(options);
                }
            }
#endif
            if (0 != chain->start()) {
                LOGW("Unable to start the %s daemons", Coins::to_str(coin_type));
            }
        }
    }
    const int64_t electrum_ms = lap();
    LOGI("Initialised in %" PRId64 " ms: config %" PRId64 ", db %" PRId64 ", key %" PRId64
         ", swaps %" PRId64 ", block index %" PRId64 ", anchors %" PRId64 ", electrum %" PRId64
         " (%zu servers)",
         (int64_t)std::chrono::duration_cast<std::chrono::milliseconds>(mark - started).count(),
         config_ms, db_ms, key_ms, swaps_ms, block_index_ms, anchors_ms, electrum_ms,
         starts.size());

    const CertVerifier cert_verifier = [this](const std::string &host, uint16_t port,
                                              const std::vector<unsigned char> &fingerprint,
                                              bool chain_valid) {
        return verifyServerCert(host, port, fingerprint, chain_valid);
    };
    if (m_settings.m_bridge_nostr) {
        auto link = std::make_unique<nostr::NostrTransport>(m_ctx, m_time);
        if (0 != configureNostrBridge(*link, cert_verifier)) {
            LOGE("Unable to set up the Nostr link to the glue");
            return 1;
        }
        m_bridge = std::move(link);
    } else {
        auto link = std::make_unique<Bridge>();
        link->m_time = m_time;
        link->m_host = m_settings.m_bridge_host;
        link->m_port = m_settings.m_bridge_port;
        link->m_use_ssl = m_settings.m_bridge_use_ssl;
        link->m_tls_options = m_settings.m_bridge_tls_options;
        if (link->m_use_ssl &&
            0 != applyTrustAnchors(link->m_host, (uint16_t)link->m_port, link->m_tls_options)) {
            LOGE("Unable to load trust anchors for the glue");
            return 1;
        }
        link->setCertVerifier(cert_verifier);
        link->setProxy(m_settings.m_proxy);
        m_bridge = std::move(link);
    }
    m_bridge->setStateCallback([this](bool connected) { notifyBridgeState(connected); });
    m_bridge->setCloseCallback([this](const std::string &reason) { bridgeClosed(reason); });
    setBridgeProblem("");

    m_startup_bridge = start_thread && m_bridge_enabled;
    notifyStartup(m_startup_bridge ? "bridge" : "ready");

    // The main loop owns the bridge once it runs, first connect included
    int rv;
    if (start_thread) {
        m_running.store(true);
        m_threads.push_back(CoopThread(&BSXModule::mainLoop, this));
    } else if (m_bridge_enabled && (rv = m_bridge->connect()) != 0) {
        LOGW("Bridge connect failed: %d, retrying from the main loop", rv);
    }

    return 0;
}

void BSXModule::endBridgeStartup()
{
    if (m_startup_bridge.exchange(false)) {
        notifyStartup("ready");
    }
}

int BSXModule::finalise()
{
    LOGD("BSXModule::finalise");
    // Before the join: a host callback waiting on
    // js can only be answered by the thread that is about to block here.
    m_stopping.store(true);
    m_running.store(false);
    m_cv.notify_all();
    for (auto &t : m_threads) {
        if (t.joinable()) {
            t.join();
        }
    }
    m_threads.clear();
    {
        BSX_SCOPED_LOCK lock(m_mtx_swap_state);
        m_bridge->finalise();
        m_deposit_scans.clear();
        m_deposit_scans_stopped.clear();
        m_deposit_scans_started = false;
        m_deposit_watches.clear();
    }
    m_notified_balances.clear();
    {
        BSX_SCOPED_LOCK lock(m_mtx_db);
        m_anchor_checks.clear();
        m_anchor_disputes.clear();
        m_reported_swap_errors.clear();
        m_disputed_anchor_servers.clear();
        m_commitment_checks.clear();
        m_held_swap_setups.clear();
        secure_bytes().swap(m_db_key);
    }
    clearCoinRegistries();
    m_key.reset();
    m_wrap_key.reset();
    memory_cleanse(m_main_key_password.data(), m_main_key_password.size());
    m_main_key_password.clear();
    memory_cleanse(m_restore_mnemonic.data(), m_restore_mnemonic.size());
    SecureString().swap(m_restore_mnemonic);
    m_restore_birthday.clear();
    m_restore_refund_addresses.clear();
    memory_cleanse(m_new_mnemonic.data(), m_new_mnemonic.size());
    SecureString().swap(m_new_mnemonic);
    memory_cleanse(m_mnemonic_passphrase.data(), m_mnemonic_passphrase.size());
    SecureString().swap(m_mnemonic_passphrase);
    m_store_passphrase = false;
    m_main_key.reset();
    m_have_main_key = false;
    return 0;
}

int BSXModule::addCi(int coin_type)
{
    LOGD("BSXModule::addCi: %d", coin_type);
    if (ci(coin_type)) {
        LOGW("Coin interface exists: %d", coin_type);
        return 1;
    }
    const CoinDescriptor *descriptor = coinDescriptor(coin_type);
    if (!descriptor) {
        LOGE("Unknown coin type %d", coin_type);
        return 2;
    }
    auto new_ci = descriptor->make_interface(this, m_settings.m_chain_type);
    // getOutpoint and getOutput look the coin up by what it says it is, so a
    // coin registered under another value would build no primitives at all.
    if (new_ci->coinType() != descriptor->coin_type) {
        LOGE("Coin %d is registered as %d", new_ci->coinType(), descriptor->coin_type);
        return 3;
    }
    new_ci->setVerifyStake(m_settings.m_verify_pos_headers);
    {
        BSX_SCOPED_LOCK lock(m_mtx_registry);
        m_coin_interfaces.push_back(new_ci);
    }
    return 0;
}

std::vector<std::shared_ptr<CoinInterface>> BSXModule::coinInterfaces() const
{
    BSX_SCOPED_LOCK lock(m_mtx_registry);
    return m_coin_interfaces;
}

std::vector<std::shared_ptr<BaseWallet>> BSXModule::wallets() const
{
    BSX_SCOPED_LOCK lock(m_mtx_registry);
    return m_wallets;
}

std::shared_ptr<CoinInterface> BSXModule::ci(int coin_type)
{
    BSX_SCOPED_LOCK lock(m_mtx_registry);
    for (auto &ci : m_coin_interfaces) {
        if (ci->coinType() == coin_type) {
            return ci;
        }
    }
    // LOGE("Unknown coin type %d", coin_type);
    return std::shared_ptr<CoinInterface>(); // nullptr
}

int BSXModule::addViewKeyChain(CoinInterface &c_i, const nlohmann::json &coin_data)
{
#if BSX_WALLET_XMR
    auto *xmr_ci = dynamic_cast<xmr::Interface *>(&c_i);
    if (!xmr_ci) {
        LOGE("addViewKeyChain: %s has no chain of the module's", c_i.coinTicker());
        return 1;
    }
    std::vector<std::shared_ptr<xmr::DaemonClient>> daemons;
    const nlohmann::json no_daemons = nlohmann::json::array();
    const auto found_daemons = coin_data.find("monerod");
    for (const auto &entry : found_daemons != coin_data.end() ? *found_daemons : no_daemons) {
        const std::string url = entry["url"].get<std::string>();
        const std::string shown = urlWithoutLogin(url);
        if (entry.value("disabled", false)) {
            LOGI("Monero daemon %s is disabled", shown.c_str());
            continue;
        }
        Url parsed;
        std::string parse_error;
        if (!m_settings.m_proxy.inUse() && 0 == parseUrl(url, parsed, parse_error) &&
            parsed.host.ends_with(".onion")) {
            LOGI("Skipping Monero daemon %s: an onion address needs a proxy", shown.c_str());
            continue;
        }
        auto daemon = std::make_shared<xmr::DaemonClient>();
        if (0 != daemon->initialise(url, (int)daemons.size())) {
            LOGW("Unable to parse monerod URL %s", shown.c_str());
            continue;
        }
        const std::string username = entry.value("username", "");
        std::string password = entry.value("password", "");
        const int login_rv =
            username.empty()
                ? 0
                : daemon->setLogin(username, SecureString(password.begin(), password.end()));
        memory_cleanse(password.data(), password.size());
        if (0 != login_rv) {
            LOGW("Skipping Monero daemon %s: its username has a character it can't have",
                 shown.c_str());
            continue;
        }
        daemon->setCertVerifier([this](const std::string &host, uint16_t port,
                                       const std::vector<unsigned char> &fingerprint,
                                       bool chain_valid) {
            return verifyServerCert(host, port, fingerprint, chain_valid);
        });
        TlsOptions tls_options;
        std::vector<std::vector<unsigned char>> pins;
        if (0 != tlsOptionsFrom(tls_options, entry, url, m_settings.m_chain_type, &pins) ||
            0 != requireServerIdentity(m_settings.m_require_server_identity,
                                       m_settings.m_chain_type, url, daemon->host(),
                                       daemon->protocol() == "ssl" ? "https" : "http",
                                       tls_options.mode, pins, false)) {
            return 1;
        }
        notePins(daemon->host(), daemon->port(), std::move(pins));
        daemon->setTlsOptions(tls_options);
        daemon->setProxy(m_settings.m_proxy);
        daemon->setNotify([this]() {
            {
                std::lock_guard<std::mutex> lk(m_mtx_cv);
                m_data_woken = true;
            }
            m_cv.notify_all();
        });
        daemons.push_back(daemon);
    }
    if (daemons.empty()) {
        LOGW("addViewKeyChain: %s has no monerod daemons", c_i.coinTicker());
        return 0;
    }
    BSX_SCOPED_LOCK lock(m_mtx_view_key_chains);
    auto chain = std::make_shared<xmr::Chain>(*xmr_ci, daemons);
    chain->m_info_refresh_seconds = m_settings.m_view_key_info_refresh_seconds;
    chain->scanner().m_tip_refresh_seconds = m_settings.m_view_key_tip_refresh_seconds;
    m_view_key_chains[c_i.coinType()] = chain;
    publishViewKeyInfo(c_i.coinType(), *chain);
    m_view_key_reserve_proofs[c_i.coinType()] = coin_data.value("reserve_proof", true);
    return 0;
#else
    LOGW("addViewKeyChain: %s needs BSX_WALLET_XMR", c_i.coinTicker());
    return 0;
#endif
}

void BSXModule::publishViewKeyInfo(int coin_type, const ViewKeyChain &chain)
{
    nlohmann::json info = nlohmann::json::object();
    chain.getInfo(info);
    uint64_t sweep_fee{0};
    const bool have_fee = 0 == chain.estimateFee(sweep_fee, 1, 2);
    BSX_SCOPED_LOCK lock(m_mtx_view_key_info);
    m_view_key_info[coin_type] = std::move(info);
    if (have_fee) {
        m_view_key_sweep_fees[coin_type] = sweep_fee;
    } else {
        m_view_key_sweep_fees.erase(coin_type);
    }
}

int BSXModule::withViewKeyChain(int coin_type, const std::function<int(ViewKeyChain &)> &f)
{
    BSX_SCOPED_LOCK lock(m_mtx_view_key_chains);
    const auto it = m_view_key_chains.find(coin_type);
    if (it == m_view_key_chains.end()) {
        return 1;
    }
    return f(*it->second);
}

bool BSXModule::viewKeyReserveProof(int coin_type)
{
    BSX_SCOPED_LOCK lock(m_mtx_view_key_chains);
    const auto it = m_view_key_reserve_proofs.find(coin_type);
    return it == m_view_key_reserve_proofs.end() || it->second;
}

int64_t BSXModule::viewKeyChainHeight(int coin_type)
{
    BSX_SCOPED_LOCK lock(m_mtx_view_key_info);
    const auto it = m_view_key_info.find(coin_type);
    return it == m_view_key_info.end() ? -1 : it->second.value("chain_height", (int64_t)-1);
}

int64_t BSXModule::viewKeyId(const SwapId &swap_id) const
{
    for (const auto &[id, swap] : m_view_key_swaps) {
        if (swap.m_swap_id == swap_id) {
            return id;
        }
    }
    return 0;
}

int BSXModule::viewKeyLock(ViewKeyLock &lock, const SwapInfo &swap_info)
{
    auto ci_to = ci(swap_info.m_coin_to);
    const int own_type = swap_info.m_initiating ? KeyTypes::KBVL : KeyTypes::KBVF;
    const int sealed_type = swap_info.m_initiating ? KeyTypes::KBVF : KeyTypes::KBVL;
    secure_bytes own, other;
    std::vector<unsigned char> pk_own, other_sealed;
    if (!ci_to ||
        0 != getWalletlessSwapKey(
                 own, pk_own, swap_info.m_coin_to,
                 swapKeyPath(swap_info.m_created_at, swap_info.m_day_key_count, own_type)) ||
        0 != loadSwapKey(other_sealed, swap_info.m_swap_id, sealed_type) ||
        0 != unsealSwapKey(other, other_sealed, swap_info.m_swap_id, sealed_type) ||
        0 != ci_to->sumKeys(lock.m_view_key, own, other) ||
        0 != ci_to->sumPubkeys(lock.m_spend_pubkey, swap_info.m_Kbl, swap_info.m_Kbf)) {
        return 1;
    }
    SwapTx lock_b_tx;
    std::vector<FilterData> filters = {FilterData("swap_id", swap_info.m_swap_id),
                                       FilterData("tx_type", int(TxTypes::B_LOCK))};
    std::vector<std::string> fields = {"block_height"};
    const bool found =
        0 == loadSwapTx(lock_b_tx, filters, &fields) && lock_b_tx.m_block_height >= 0;
    lock.m_start_height = found ? lock_b_tx.m_block_height : swap_info.m_chain_to_height;
    if (!found && swap_info.m_lock_b_scan_height > 0 &&
        (uint64_t)swap_info.m_lock_b_scan_height > lock.m_start_height) {
        lock.m_start_height = (uint64_t)swap_info.m_lock_b_scan_height;
    }
    lock.m_amount = (uint64_t)swap_info.m_amount_to;
    lock.m_depth = (uint64_t)std::max(ci_to->m_blocks_confirmed, 1);
    return 0;
}

int BSXModule::watchViewKeyLock(const SwapInfo &swap_info)
{
    ViewKeyLock lock;
    if (0 != viewKeyLock(lock, swap_info)) {
        LOGE("watchViewKeyLock: no lock keys for swap %s", hex_str(swap_info.m_swap_id).c_str());
        return 1;
    }
    int64_t id = viewKeyId(swap_info.m_swap_id);
    if (id == 0) {
        id = m_next_view_key_id++;
        ViewKeySwap &added = m_view_key_swaps[id];
        added.m_swap_id = swap_info.m_swap_id;
        added.m_coin_type = swap_info.m_coin_to;
    }
    if (0 != withViewKeyChain(swap_info.m_coin_to, [&](ViewKeyChain &chain) {
            chain.watchLock(id, lock);
            return 0;
        })) {
        LOGW("watchViewKeyLock: no %s chain for swap %s", Coins::to_str(swap_info.m_coin_to),
             hex_str(swap_info.m_swap_id).c_str());
        return 1;
    }
    return 0;
}

void BSXModule::forgetViewKeyLock(const SwapId &swap_id)
{
    const int64_t id = viewKeyId(swap_id);
    if (id == 0) {
        return;
    }
    const int coin_type = m_view_key_swaps[id].m_coin_type;
    const int64_t build_id = m_view_key_swaps[id].m_lock_build_id;
    m_view_key_swaps.erase(id);
    withViewKeyChain(coin_type, [&](ViewKeyChain &chain) {
        chain.forget(id);
        if (build_id != 0) {
            chain.forget(build_id);
        }
        return 0;
    });
}

void BSXModule::checkViewKeyLocks()
{
    if (m_view_key_swaps.empty() || 0 != openDB()) {
        return;
    }
    const int64_t now = getTime();
    for (auto &[id, swap] : m_view_key_swaps) {
        ViewKeyLockStatus status;
        int64_t scanned{-1}, tip{-1};
        if (0 != withViewKeyChain(swap.m_coin_type, [&](ViewKeyChain &chain) {
                status = chain.lockStatus(id);
                scanned = chain.scannedHeight();
                tip = chain.chainHeight();
                return 0;
            })) {
            continue;
        }
        const SwapId &swap_id = swap.m_swap_id;
        if (status.m_state != swap.m_logged_state || status.m_depth != swap.m_logged_depth ||
            now - swap.m_logged_at >= VIEW_KEY_SCAN_LOG_SECONDS) {
            LOGD("checkViewKeyLocks: swap %s lock tx b %s at %llu, depth %llu, scanned %" PRId64
                 " of %" PRId64,
                 hex_str(swap_id).c_str(), ViewKeyLockStates::to_str(status.m_state),
                 (unsigned long long)status.m_height, (unsigned long long)status.m_depth, scanned,
                 tip);
            swap.m_logged_state = status.m_state;
            swap.m_logged_depth = status.m_depth;
            swap.m_logged_at = now;
        }
        if (status.m_state < ViewKeyLockStates::CONFIRMING) {
            const int64_t resume = scanned - VIEW_KEY_SCAN_RESUME_MARGIN;
            if (resume > swap.m_saved_resume &&
                0 == updateTableData("swapinfo", {FieldData("lock_b_scan_height", resume)},
                                     {FilterData("swap_id", swap_id)})) {
                swap.m_saved_resume = resume;
            }
        }
        if (status.m_invalid_seen && !swap.m_invalid_logged) {
            swap.m_invalid_logged = true;
            std::string msg = "Lock tx b was paid with an unlock time";
            logEvent(swap_id, EventLogTypes::ERROR, msg);
        }
        if (status.m_disputed && !swap.m_disputed_logged) {
            swap.m_disputed_logged = true;
            std::string msg = "The daemons disagree on lock tx b's block";
            logEvent(swap_id, EventLogTypes::ERROR, msg);
        }
        if (status.m_state < ViewKeyLockStates::CONFIRMING || status.m_txid.size() != 32) {
            continue;
        }
        SwapTx stx;
        std::vector<FilterData> filters = {FilterData("swap_id", swap_id),
                                           FilterData("tx_type", int(TxTypes::B_LOCK))};
        const bool have = 0 == loadSwapTx(stx, filters);
        const bool confirmed = status.m_state == ViewKeyLockStates::CONFIRMED;
        const int tx_state = confirmed ? TxStates::CONFIRMED : TxStates::IN_CHAIN;
        if (have && (stx.m_txid != status.m_txid || stx.m_state >= tx_state)) {
            continue;
        }
        Savepoint step(*this, "view_key_lock");
        if (!step.isOpen()) {
            continue;
        }
        stx.m_swap_id = swap_id;
        stx.m_coin_type = swap.m_coin_type;
        stx.m_tx_type = TxTypes::B_LOCK;
        stx.m_txid = status.m_txid;
        stx.m_txout_value = (int64_t)status.m_value;
        stx.m_block_height = (int)status.m_height;
        stx.m_state = tx_state;
        // A lock this side built keeps its whole tx, to resend
        if (stx.m_tx_data.empty()) {
            stx.m_tx_data = status.m_tx_data;
        }
        int64_t rowid;
        if (0 != saveSwapTx(rowid, stx)) {
            LOGE("checkViewKeyLocks: saveSwapTx failed for swap %s", hex_str(swap_id).c_str());
            continue;
        }
        logEvent(swap_id, Concepts::SWAP_TX, stx.m_txid, EventLogTypes::TX_STATE_CHANGED, tx_state,
                 TxTypes::B_LOCK);
        if (0 != step.release()) {
            LOGE("checkViewKeyLocks: release failed.");
            continue;
        }
        // releaseSwapLockA opens its own savepoint, and savepoints never nest
        if (confirmed) {
            swapLockBTxConfirmed(stx);
        }
    }
    closeDB();
}

int BSXModule::lockBSweepKeys(secure_bytes &spend_key, std::vector<unsigned char> &dest,
                              bool &no_refund_address, const SwapInfo &swap_info)
{
    const auto &swap_id = swap_info.m_swap_id;
    const int coin_type = swap_info.m_coin_to;
    auto ci_to = ci(coin_type);
    const bool leads = swap_info.m_initiating;
    const int own_type = leads ? KeyTypes::KBSL : KeyTypes::KBSF;
    const int sealed_type = leads ? KeyTypes::KBSF : KeyTypes::KBSL;
    secure_bytes own, other;
    std::vector<unsigned char> pk_own, other_sealed;
    if (!ci_to ||
        0 != getWalletlessSwapKey(
                 own, pk_own, coin_type,
                 swapKeyPath(swap_info.m_created_at, swap_info.m_day_key_count, own_type)) ||
        pk_own != (leads ? swap_info.m_Kbl : swap_info.m_Kbf) ||
        0 != loadSwapKey(other_sealed, swap_id, sealed_type) ||
        0 != unsealSwapKey(other, other_sealed, swap_id, sealed_type) ||
        0 != ci_to->sumKeys(spend_key, own, other)) {
        reportSwapError(swap_id, "Failed to load the lock tx b keys", "");
        return 1;
    }
    dest = swap_info.m_script_to;
    DepositInfo deposit;
    no_refund_address = !leads && (0 != loadSwapDeposit(deposit, swap_info) ||
                                   0 != ci_to->getScriptForAddress(dest, deposit.m_refund_address));
    return 0;
}

static constexpr int MAX_QUICK_TRIES = 60;
// A tx the daemons haven't answered for yet isn't sent again before this
static constexpr int64_t SEND_ANSWER_SECONDS = 30;

int64_t BSXModule::viewKeyStepInterval(ViewKeySwap &swap, int action_type)
{
    if (swap.m_quick_tries >= MAX_QUICK_TRIES) {
        return getActionInterval(action_type);
    }
    ++swap.m_quick_tries;
    return m_random_context.randomInt64(1, 4);
}

int BSXModule::sendLockBSweepTx(Action &action, int tx_type)
{
    const auto &swap_id = action.m_linked_id;
    const int64_t now = getTime();
    BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
    if (0 != openDB()) {
        return ReturnTypes::RETRY;
    }
    SwapInfo swap_info;
    auto ci_to = 0 == loadSwapInfo(swap_info, swap_id) ? ci(swap_info.m_coin_to) : nullptr;
    int64_t id = viewKeyId(swap_id);
    if (ci_to && id == 0 && 0 == watchViewKeyLock(swap_info)) {
        id = viewKeyId(swap_id);
    }
    if (!ci_to || id == 0) {
        closeDB();
        return ReturnTypes::RETRY;
    }
    ViewKeySwap &swap = m_view_key_swaps[id];
    const int coin_type = swap_info.m_coin_to;
    const auto send = [&](SwapTx &stx) REQUIRES(m_mtx_swap_state, m_mtx_db) {
        if (0 != recordPublishing(stx)) {
            return;
        }
        withViewKeyChain(coin_type, [&](ViewKeyChain &chain) {
            chain.sendTx(id, stx.m_txid, stx.m_tx_data);
            return 0;
        });
        swap.m_sent_at = now;
    };
    const auto retryAfter = [&](int64_t seconds) {
        action.m_num_tries++;
        action.m_trigger_at = now + seconds;
        std::vector<std::string> fields = {"num_tries", "trigger_at"};
        updateAction(action, &fields);
        closeDB();
        return ReturnTypes::SUCCESS;
    };
    const auto again = [&]() { return retryAfter(getActionInterval(action.m_action_type)); };
    const auto soon = [&]() REQUIRES(m_mtx_swap_state) {
        return retryAfter(viewKeyStepInterval(swap, action.m_action_type));
    };

    SwapTx stx;
    std::vector<FilterData> filters = {FilterData("swap_id", swap_id),
                                       FilterData("tx_type", tx_type)};
    const bool have_row = 0 == loadSwapTx(stx, filters, nullptr, /* newest */ true);
    ViewKeySweep sweep;
    withViewKeyChain(coin_type, [&](ViewKeyChain &chain) {
        sweep = chain.sweep(id);
        return 0;
    });

    secure_bytes spend_key;
    std::vector<unsigned char> dest;
    bool no_refund_address{false};

    int64_t height{-1};
    withViewKeyChain(coin_type, [&](ViewKeyChain &chain) {
        height = chain.chainHeight();
        return 0;
    });
    const int64_t depth = std::max(ci_to->m_blocks_confirmed, 1);
    SwapTx lock_b;
    std::vector<std::string> txid_field = {"txid"};
    const bool have_lock_b = 0 == loadSwapTx(lock_b,
                                             {FilterData("swap_id", swap_id),
                                              FilterData("tx_type", int(TxTypes::B_LOCK))},
                                             &txid_field);
    enum Finding { CHECKING, SPENT, UNSPENT, UNKNOWN };
    // Lock tx b's own output decides: what else the address holds may never be swept
    const auto lockBFinding = [&]() {
        const int64_t first = std::max(swap.m_spent_at, swap.m_unspent_at);
        if (!swap.m_checking_spent && first >= 0 && height < first + depth) {
            return CHECKING;
        }
        if (!swap.m_checking_spent) {
            withViewKeyChain(coin_type, [&](ViewKeyChain &chain) {
                chain.startSpentCheck(id, spend_key);
                return 0;
            });
            swap.m_checking_spent = true;
            return CHECKING;
        }
        ViewKeySpentCheck check;
        withViewKeyChain(coin_type, [&](ViewKeyChain &chain) {
            check = chain.spentCheck(id);
            return 0;
        });
        if (check.m_state == ViewKeySearchStates::SEARCHING) {
            return CHECKING;
        }
        swap.m_checking_spent = false;
        const auto holds = [&](const std::vector<ViewKeyOutput> &outputs) {
            return have_lock_b && check.m_state == ViewKeySearchStates::FOUND &&
                   std::any_of(outputs.begin(), outputs.end(),
                               [&](const ViewKeyOutput &o) { return o.m_txid == lock_b.m_txid; });
        };
        if (holds(check.m_spent)) {
            swap.m_unspent_at = -1;
            return SPENT;
        }
        if (holds(check.m_unspent)) {
            swap.m_spent_at = -1;
            return UNSPENT;
        }
        swap.m_spent_at = swap.m_unspent_at = -1;
        return UNKNOWN;
    };
    // A finding is acted on when a check a confirmation depth on agrees
    const auto decided = [&](int64_t &at, const char *what) {
        if (at < 0) {
            at = height;
            LOGI("Swap %s's %s at height %" PRId64 ", checked again %" PRId64 " blocks on",
                 hex_str(swap_id).c_str(), what, height, depth);
            return false;
        }
        at = -1;
        return true;
    };

    const bool built_another =
        sweep.m_state != ViewKeySweepStates::NONE &&
        !(sweep.m_state == ViewKeySweepStates::BUILT && sweep.m_txid == stx.m_txid);
    if (have_row && !built_another) {
        if (stx.m_state == TxStates::CONFIRMED) {
            closeDB();
            return ReturnTypes::REMOVE;
        }
        ViewKeyTxStatus status;
        withViewKeyChain(coin_type, [&](ViewKeyChain &chain) {
            status = chain.txStatus(id);
            return 0;
        });
        if (status.m_depth > 0 && stx.m_block_height != (int)status.m_height) {
            stx.m_block_height = (int)status.m_height;
            std::vector<std::string> height_fields = {"block_height"};
            updateSwapTx(stx, &height_fields);
        }
        std::vector<std::string> update_fields = {"state"};
        if (status.m_accepted && stx.m_state < TxStates::PUBLISHED) {
            stx.m_state = TxStates::PUBLISHED;
            updateSwapTx(stx, &update_fields);
            if (tx_type == TxTypes::B_LOCK_SPEND) {
                setSwapState(swap_id, SwapStates::NOSCRIPT_TX_REDEEMED);
            }
            logEvent(swap_id, Concepts::SWAP_TX, stx.m_txid, EventLogTypes::TX_STATE_CHANGED,
                     TxStates::PUBLISHED, tx_type);
        }
        if (status.m_depth >= (uint64_t)std::max(ci_to->m_blocks_confirmed, 1)) {
            stx.m_state = TxStates::CONFIRMED;
            updateSwapTx(stx, &update_fields);
            logEvent(swap_id, Concepts::SWAP_TX, stx.m_txid, EventLogTypes::TX_STATE_CHANGED,
                     TxStates::CONFIRMED, tx_type);
            if (tx_type == TxTypes::B_LOCK_SPEND) {
                swapLockBSpendTxConfirmed(stx);
            } else {
                swapLockBRefundTxConfirmed(stx);
            }
            closeDB();
            return ReturnTypes::REMOVE;
        }
        if (!status.m_accepted && !status.m_error.empty() && status.m_error != swap.m_sweep_error) {
            swap.m_sweep_error = status.m_error;
            std::string msg = "Lock tx b sweep refused: " + status.m_error;
            logEvent(swap_id, EventLogTypes::ERROR, msg);
        }
        if (status.m_missing) {
            if (0 != lockBSweepKeys(spend_key, dest, no_refund_address, swap_info)) {
                closeDB();
                return ReturnTypes::RETRY;
            }
            const Finding finding = lockBFinding();
            if (finding == SPENT && decided(swap.m_spent_at, "lock tx b is spent")) {
                endSweptLockB(swap_id, coin_type, tx_type);
                closeDB();
                return ReturnTypes::REMOVE;
            }
            if (finding == UNSPENT &&
                decided(swap.m_unspent_at, "lock tx b sweep is missing with lock tx b unspent")) {
                std::string msg = "Lock tx b sweep missing from the daemons, building another";
                logEvent(swap_id, EventLogTypes::WARNING, msg);
                withViewKeyChain(coin_type, [&](ViewKeyChain &chain) {
                    chain.dropSweep(id);
                    return chain.startLockSweep(id, spend_key, dest);
                });
                return again();
            }
        }
        const bool unanswered = !status.m_accepted && status.m_error.empty() && !status.m_missing;
        if (unanswered && now - swap.m_sent_at < SEND_ANSWER_SECONDS) {
            return soon();
        }
        if (!status.m_accepted || now - swap.m_sent_at >= m_settings.m_retry_submit_delay) {
            send(stx);
        }
        return unanswered ? soon() : again();
    }

    if (sweep.m_state == ViewKeySweepStates::BUILT) {
        SwapTx built;
        built.m_swap_id = swap_id;
        built.m_coin_type = coin_type;
        built.m_tx_type = tx_type;
        built.m_state = TxStates::CREATED;
        built.m_txid = sweep.m_txid;
        built.m_tx_data = sweep.m_tx_data;
        int64_t rowid;
        if (0 != saveSwapTx(rowid, built)) {
            LOGE("sendLockBSweepTx: saveSwapTx failed for swap %s", hex_str(swap_id).c_str());
            closeDB();
            return ReturnTypes::RETRY;
        }
        logEvent(swap_id, Concepts::SWAP_TX, built.m_txid, EventLogTypes::TX_STATE_CHANGED,
                 TxStates::CREATED, tx_type);
        swap.m_quick_tries = 0;
        send(built);
        return soon();
    }
    if (sweep.m_state == ViewKeySweepStates::BUILDING) {
        return soon();
    }
    if (sweep.m_state == ViewKeySweepStates::FAILED && sweep.m_error != swap.m_sweep_error) {
        swap.m_sweep_error = sweep.m_error;
        std::string msg = "Lock tx b sweep: " + sweep.m_error;
        logEvent(swap_id, EventLogTypes::ERROR, msg);
    }
    if (0 != lockBSweepKeys(spend_key, dest, no_refund_address, swap_info)) {
        closeDB();
        return ReturnTypes::RETRY;
    }
    if (no_refund_address || sweep.m_state == ViewKeySweepStates::FAILED) {
        const Finding finding = lockBFinding();
        if (finding == CHECKING) {
            return again();
        }
        if (finding == SPENT) {
            if (!decided(swap.m_spent_at, "lock tx b is spent")) {
                return again();
            }
            endSweptLockB(swap_id, coin_type, tx_type);
            closeDB();
            return ReturnTypes::REMOVE;
        }
        swap.m_spent_at = -1;
        if (no_refund_address) {
            reportSwapError(swap_id, "No refund address for lock tx b", "");
            closeDB();
            return ReturnTypes::RETRY;
        }
    }
    const int started = withViewKeyChain(
        coin_type, [&](ViewKeyChain &chain) { return chain.startLockSweep(id, spend_key, dest); });
    if (sweep.m_state == ViewKeySweepStates::FAILED) {
        return again();
    }
    if (started == 0) {
        swap.m_quick_tries = 0;
    }
    return soon();
}

static void appendOutpoint(std::vector<unsigned char> &out, const unsigned char *txid, int vout);
static bool hasSpentOutpoint(const std::vector<unsigned char> &outpoints,
                             const std::vector<unsigned char> &txid, uint32_t vout);

int BSXModule::recordSentLockB(int &tx_state, SwapTx &stx, const ViewKeyTxStatus &status,
                               int blocks_confirmed)
{
    tx_state = 0;
    if (status.m_depth == 0) {
        return 0;
    }
    const int state = status.m_depth >= (uint64_t)std::max(blocks_confirmed, 1)
                          ? TxStates::CONFIRMED
                          : TxStates::IN_CHAIN;
    if (stx.m_state >= state) {
        return 0;
    }
    stx.m_state = state;
    stx.m_block_height = (int)status.m_height;
    std::vector<std::string> fields = {"state", "block_height"};
    if (0 != updateSwapTx(stx, &fields)) {
        LOGE("recordSentLockB: updateSwapTx failed for swap %s", hex_str(stx.m_swap_id).c_str());
        return 1;
    }
    logEvent(stx.m_swap_id, Concepts::SWAP_TX, stx.m_txid, EventLogTypes::TX_STATE_CHANGED, state,
             TxTypes::B_LOCK);
    tx_state = state;
    return 0;
}

int BSXModule::sendViewKeyLockB(Action &action, const SwapInfo &swap_info,
                                const std::vector<SwapFeeOutput> &fee_outputs, bool resend)
{
    const auto &swap_id = swap_info.m_swap_id;
    const int coin_type = swap_info.m_coin_to;
    const int64_t now = getTime();
    auto ci_to = ci(coin_type);
    int64_t id = viewKeyId(swap_id);
    if (ci_to && id == 0 && 0 == watchViewKeyLock(swap_info)) {
        id = viewKeyId(swap_id);
    }
    if (!ci_to || id == 0) {
        return ReturnTypes::RETRY;
    }
    ViewKeySwap &swap = m_view_key_swaps[id];
    if (swap.m_lock_build_id == 0) {
        swap.m_lock_build_id = m_next_view_key_id++;
    }
    const int64_t build_id = swap.m_lock_build_id;
    const auto send = [&](SwapTx &stx) REQUIRES(m_mtx_swap_state, m_mtx_db) {
        if (0 != recordPublishing(stx)) {
            return;
        }
        withViewKeyChain(coin_type, [&](ViewKeyChain &chain) {
            chain.sendTx(build_id, stx.m_txid, stx.m_tx_data);
            return 0;
        });
        swap.m_sent_at = now;
    };
    const auto retryAfter = [&](int64_t seconds) {
        action.m_num_tries++;
        action.m_trigger_at = now + seconds;
        std::vector<std::string> fields = {"num_tries", "trigger_at"};
        updateAction(action, &fields);
        return ReturnTypes::SUCCESS;
    };
    const auto again = [&]() { return retryAfter(getActionInterval(action.m_action_type)); };
    const auto soon = [&]() REQUIRES(m_mtx_swap_state) {
        return retryAfter(viewKeyStepInterval(swap, action.m_action_type));
    };

    SwapTx stx;
    std::vector<FilterData> filters = {FilterData("swap_id", swap_id),
                                       FilterData("tx_type", int(TxTypes::B_LOCK))};
    if (0 == loadSwapTx(stx, filters)) {
        if (stx.m_state >= TxStates::IN_CHAIN) {
            return ReturnTypes::REMOVE;
        }
        ViewKeyTxStatus status;
        withViewKeyChain(coin_type, [&](ViewKeyChain &chain) {
            status = chain.txStatus(build_id);
            return 0;
        });
        if (status.m_accepted && stx.m_state < TxStates::PUBLISHED) {
            stx.m_state = TxStates::PUBLISHED;
            std::vector<std::string> update_fields = {"state"};
            updateSwapTx(stx, &update_fields);
            logEvent(swap_id, Concepts::SWAP_TX, stx.m_txid, EventLogTypes::TX_STATE_CHANGED,
                     TxStates::PUBLISHED, TxTypes::B_LOCK);
        }
        if (status.m_depth > 0) {
            Savepoint step(*this, "view_key_lock_b");
            int tx_state{0};
            if (step.isOpen() &&
                0 == recordSentLockB(tx_state, stx, status, ci_to->m_blocks_confirmed) &&
                0 == step.release()) {
                // releaseSwapLockA opens its own savepoint, and savepoints never nest
                if (tx_state == TxStates::CONFIRMED) {
                    swapLockBTxConfirmed(stx);
                }
                return ReturnTypes::REMOVE;
            }
            step.rollback();
            return again();
        }
        if (!status.m_accepted && !status.m_error.empty() && status.m_error != swap.m_sweep_error) {
            swap.m_sweep_error = status.m_error;
            std::string msg = "Lock tx b refused: " + status.m_error;
            logEvent(swap_id, EventLogTypes::ERROR, msg);
        }
        const bool unanswered = !status.m_accepted && status.m_error.empty() && !status.m_missing;
        if (unanswered && now - swap.m_sent_at < SEND_ANSWER_SECONDS) {
            return soon();
        }
        if (resend &&
            (!status.m_accepted || now - swap.m_sent_at >= m_settings.m_retry_submit_delay)) {
            send(stx);
        }
        return unanswered && resend ? soon() : again();
    }

    DepositInfo deposit;
    int64_t view_key_id{0};
    secure_bytes spend_key, view_key;
    ViewKeyLock lock;
    ViewKeySpend spend;
    if (0 != loadSwapDeposit(deposit, swap_info) ||
        0 != depositViewKeyId(view_key_id, deposit.m_deposit_id) ||
        0 != viewKeyDepositKeys(spend_key, view_key, deposit) ||
        0 != viewKeyLock(lock, swap_info) ||
        0 != ci_to->viewKeyScript(spend.m_dest, lock.m_view_key, lock.m_spend_pubkey)) {
        if (swap.m_sweep_error != "no deposit") {
            swap.m_sweep_error = "no deposit";
            std::string msg = "Lock tx b: no deposit to fund it";
            logEvent(swap_id, EventLogTypes::ERROR, msg);
        }
        return again();
    }
    std::vector<ViewKeyOutput> found;
    withViewKeyChain(coin_type, [&](ViewKeyChain &chain) {
        found = chain.outputs(view_key_id);
        return 0;
    });
    for (const auto &output : found) {
        if (output.m_spendable &&
            !hasSpentOutpoint(deposit.m_spent_outpoints, output.m_txid, output.m_index)) {
            spend.m_inputs.emplace_back(output.m_txid, output.m_index);
        }
    }
    spend.m_source = view_key_id;
    spend.m_spend_key = spend_key;
    spend.m_amount = (uint64_t)swap_info.m_amount_to;
    for (const auto &fee_output : fee_outputs) {
        spend.m_outputs.emplace_back(fee_output.m_script, (uint64_t)fee_output.m_value);
    }
    ViewKeySweep built;
    withViewKeyChain(coin_type, [&](ViewKeyChain &chain) {
        chain.startSpend(build_id, spend);
        built = chain.sweep(build_id);
        return 0;
    });
    if (built.m_state == ViewKeySweepStates::BUILT) {
        Savepoint step(*this, "view_key_lock_b");
        if (!step.isOpen()) {
            return ReturnTypes::RETRY;
        }
        stx.m_swap_id = swap_id;
        stx.m_coin_type = coin_type;
        stx.m_tx_type = TxTypes::B_LOCK;
        stx.m_state = TxStates::CREATED;
        stx.m_txid = built.m_txid;
        stx.m_tx_data = built.m_tx_data;
        stx.m_txout_value = swap_info.m_amount_to;
        for (const auto &[txid, index] : spend.m_inputs) {
            appendOutpoint(deposit.m_spent_outpoints, txid.data(), (int)index);
        }
        int64_t rowid;
        if (0 != saveSwapTx(rowid, stx) || 0 != updateDeposit(deposit)) {
            step.rollback();
            LOGE("sendViewKeyLockB: saving lock tx b failed for swap %s", hex_str(swap_id).c_str());
            return ReturnTypes::RETRY;
        }
        logEvent(swap_id, Concepts::SWAP_TX, stx.m_txid, EventLogTypes::TX_STATE_CHANGED,
                 TxStates::CREATED, TxTypes::B_LOCK);
        if (0 != step.release()) {
            return ReturnTypes::RETRY;
        }
        swap.m_quick_tries = 0;
        send(stx);
        return soon();
    }
    if (built.m_state == ViewKeySweepStates::BUILDING) {
        return soon();
    }
    if (built.m_state == ViewKeySweepStates::FAILED && built.m_error != swap.m_sweep_error) {
        swap.m_sweep_error = built.m_error;
        std::string msg = "Lock tx b: " + built.m_error;
        logEvent(swap_id, EventLogTypes::ERROR, msg);
    }
    return again();
}

int BSXModule::loadSwapDeposit(DepositInfo &deposit, const SwapInfo &swap_info)
{
    std::vector<DepositInfo> deposits;
    if (swap_info.m_request_id.empty() ||
        0 != loadDeposits(deposits, {FilterData("swap_request_id", swap_info.m_request_id),
                                     FilterData("coin_type", swap_info.m_coin_to)}) ||
        deposits.empty()) {
        return 1;
    }
    deposit = deposits.front();
    return 0;
}

int BSXModule::queueViewKeyRefund(const SwapId &swap_id, const secure_bytes &kbsl)
{
    Savepoint step(*this, "swap_step");
    if (!step.isOpen()) {
        LOGE("queueViewKeyRefund: savepoint failed.");
        return 1;
    }
    std::vector<unsigned char> kbsl_sealed;
    Action new_action = initSwapAction(swap_id, ActionTypes::SEND_LOCK_TXB_REFUND_TX);
    int64_t rowid;
    if (0 != sealSwapKey(kbsl_sealed, kbsl, swap_id, KeyTypes::KBSL) ||
        0 != saveSwapKey(kbsl_sealed, swap_id, KeyTypes::KBSL) ||
        0 != saveAction(rowid, new_action)) {
        step.rollback();
        reportSwapError(swap_id, "Failed to queue the lock tx b refund", "");
        return 1;
    }
    if (0 != step.release()) {
        LOGE("queueViewKeyRefund: release failed.");
        return 1;
    }
    return 0;
}

int BSXModule::loadViewKeyChainCaches()
{
    std::map<int, std::vector<unsigned char>> caches;
    {
        BSX_SCOPED_LOCK lock(m_mtx_db);
        if (0 != openDB()) {
            return 1;
        }
        const int rv = loadChainCaches(caches);
        closeDB();
        if (rv != 0) {
            return 1;
        }
    }
    BSX_SCOPED_LOCK lock(m_mtx_view_key_chains);
    for (auto &[coin_type, chain] : m_view_key_chains) {
        const auto it = caches.find(coin_type);
        chain->loadCache(it == caches.end() ? std::vector<unsigned char>() : it->second);
    }
    return 0;
}

void BSXModule::saveViewKeyChainCaches()
{
    std::map<int, std::vector<unsigned char>> taken;
    {
        BSX_SCOPED_LOCK lock(m_mtx_view_key_chains);
        for (auto &[coin_type, chain] : m_view_key_chains) {
            std::vector<unsigned char> data;
            if (chain->takeCache(data)) {
                taken[coin_type] = std::move(data);
            }
        }
    }
    if (taken.empty()) {
        return;
    }
    BSX_SCOPED_LOCK lock(m_mtx_db);
    if (0 != openDB()) {
        return;
    }
    for (const auto &[coin_type, data] : taken) {
        if (0 != saveChainCache(coin_type, data)) {
            LOGE("saveViewKeyChainCaches: saving %s's cache failed", Coins::to_str(coin_type));
        }
    }
    closeDB();
}

int BSXModule::addWallet(int coin_type, int wallet_type)
{
    if (wallet(coin_type)) {
        LOGW("Wallet exists: %d", coin_type);
        return 1;
    }
    auto ci_wallet = ci(coin_type);
    if (!ci_wallet) {
        LOGE("addWallet: no coin interface for %d", coin_type);
        return 2;
    }

    std::shared_ptr<BaseWallet> new_wallet;
    switch (wallet_type) {
        case WalletTypes::DEBUG_WALLET:
            new_wallet = std::make_shared<DebugWallet>(*this, ci_wallet, *this);
            break;
        case WalletTypes::HOST:
            new_wallet = std::make_shared<HostWallet>(*this, ci_wallet, *this);
            break;
        case WalletTypes::NATIVE:
            new_wallet = std::make_shared<NativeWallet>(*this, ci_wallet, *this);
            break;
        case WalletTypes::ACCOUNT:
            if (0 == ci_wallet->accountPurpose()) {
                LOGE("addWallet: %s has no account wallet", ci_wallet->coinTicker());
                return 2;
            }
            new_wallet = std::make_shared<AccountWallet>(*this, ci_wallet, *this);
            break;
        default:
            LOGE("addWallet: unknown wallet type %d", wallet_type);
            return 2;
    }
    {
        BSX_SCOPED_LOCK lock(m_mtx_registry);
        m_wallets.push_back(new_wallet);
    }
    if (m_have_main_key && 0 != setWalletAccountKey(new_wallet)) {
        return 1;
    }
    return 0;
}

int BSXModule::setWalletAccountKey(std::shared_ptr<BaseWallet> wallet)
{
    if (!m_have_main_key) {
        return 1;
    }
    auto ci_wallet = ci(wallet->coinType());
    if (!ci_wallet) {
        return 1;
    }
    ExtKey account(*this);
    const std::string path = strprintf("44h/%uh/0h", ci_wallet->slip44());
    if (0 != m_main_key->derivePath(account, path) || 0 != wallet->setAccountKey(account)) {
        LOGE("setWalletAccountKey: failed to derive account for coin %d", wallet->coinType());
        return 1;
    }
    const uint32_t purpose = ci_wallet->accountPurpose();
    if (wallet->walletType() != WalletTypes::ACCOUNT || purpose == BaseWallet::BIP44_PURPOSE) {
        return 0;
    }
    ExtKey chain_account(*this);
    if (0 != m_main_key->derivePath(chain_account,
                                    strprintf("%uh/%uh/0h", purpose, ci_wallet->slip44())) ||
        0 != std::static_pointer_cast<AccountWallet>(wallet)->setChainAccountKey(chain_account)) {
        LOGE("setWalletAccountKey: failed to derive the chain account for coin %d",
             wallet->coinType());
        return 1;
    }
    return 0;
}

int BSXModule::setMainExtkey(const unsigned char *data)
{
    if (!data) {
        return 1;
    }
    ExtKey main_key(*this);
    if (0 != main_key.decode(data)) {
        LOGE("setMainExtkey: decode failed.");
        return 1;
    }
    if (!main_key.haveKey()) {
        LOGE("setMainExtkey: a public extkey cannot derive the hardened tree.");
        return 1;
    }
    m_main_key.emplace(main_key);
    m_have_main_key = true;

    // Wallets built before the key arrives get their account here; those added
    // afterwards get it in addWallet.
    for (auto &w : wallets()) {
        if (0 != setWalletAccountKey(w)) {
            return 1;
        }
    }

    ExtKey wrap_key(*this);
    const std::string wrap_path = strprintf("44445555h/2h/%dh", m_settings.m_app_type);
    if (0 != m_main_key->derivePath(wrap_key, wrap_path) || !wrap_key.haveKey()) {
        LOGE("setMainExtkey: failed to derive the key wrapping key.");
        return 1;
    }
    memcpy(m_wrap_key.emplace().data(), wrap_key.key(), sealed_key::WRAP_KEY_LEN);

    ExtKey identity_key(*this);
    const std::string identity_path =
        strprintf("44445556h/1h/%dh/%dh/%d", m_settings.m_app_type, m_identity, m_identity_key_num);
    if (0 != m_main_key->derivePath(identity_key, identity_path) || !identity_key.haveKey()) {
        LOGE("setMainExtkey: failed to derive identity key.");
        return 1;
    }
    memcpy(m_key.emplace().data(), identity_key.key(), 32);
    return 0;
}

// The row's identity is the aad, so a sealed key cannot be moved to another swap
// or key type and still open.
static std::vector<unsigned char> swap_key_aad(const std::vector<unsigned char> &swap_id,
                                               int key_type)
{
    std::vector<unsigned char> aad(swap_id);
    aad.resize(swap_id.size() + 4);
    WriteLE32(aad.data() + swap_id.size(), (uint32_t)key_type);
    return aad;
}

int BSXModule::sealSwapKey(std::vector<unsigned char> &out, std::span<const unsigned char> key,
                           const std::vector<unsigned char> &swap_id, int key_type)
{
    if (!m_wrap_key) {
        LOGE("sealSwapKey: no wrapping key.");
        return 1;
    }
    const std::vector<unsigned char> aad = swap_key_aad(swap_id, key_type);
    return sealed_key::seal(out, m_wrap_key->data(), key.data(), key.size(), aad.data(),
                            aad.size());
}

int BSXModule::unsealSwapKey(secure_bytes &out, const std::vector<unsigned char> &sealed,
                             const std::vector<unsigned char> &swap_id, int key_type)
{
    if (!m_wrap_key) {
        LOGE("unsealSwapKey: no wrapping key.");
        return 1;
    }
    const std::vector<unsigned char> aad = swap_key_aad(swap_id, key_type);
    secure_bytes plain;
    int rv = sealed_key::unseal(plain, m_wrap_key->data(), sealed, aad.data(), aad.size());
    if (rv != 0) {
        return rv;
    }
    out.assign(plain.begin(), plain.end());
    return 0;
}

int BSXModule::getIdentityPubkey(std::vector<unsigned char> &out)
{
    if (!m_key) {
        return 1;
    }
    return getPubkey(out, *m_key);
}

int BSXModule::getIdentityPkh(std::vector<unsigned char> &out)
{
    std::vector<unsigned char> pubkey;
    if (0 != getIdentityPubkey(pubkey)) {
        return 1;
    }
    out.resize(20);
    return get_pubkeyid(out.data(), pubkey.data());
}

int BSXModule::setMainKeyPassword(const std::string &password)
{
    if (password.empty()) {
        return 1;
    }
    memory_cleanse(m_main_key_password.data(), m_main_key_password.size());
    m_main_key_password.assign(password.begin(), password.end());
    return 0;
}

// The seed is of the exact phrase, so a typed one is put in its canonical form first
static int canonicalMnemonic(SecureString &words, const SecureString &mnemonic,
                             std::string &str_error)
{
    words.clear();
    bool gap{false};
    for (const char c : mnemonic) {
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
            gap = !words.empty();
            continue;
        }
        if (gap) {
            words.push_back(' ');
            gap = false;
        }
        words.push_back(to_lower(c));
    }
    int language{-1};
    secure_bytes entropy;
    return mnemonic::Decode(language, words, entropy, str_error);
}

int BSXModule::setRestoreMnemonic(const SecureString &mnemonic, const std::string &birthday,
                                  const SecureString &passphrase, bool store_passphrase)
{
    if (m_have_main_key) {
        LOGE("setRestoreMnemonic: the main key is already loaded.");
        return 3;
    }
    SecureString words;
    std::string str_error;
    if (0 != canonicalMnemonic(words, mnemonic, str_error)) {
        LOGE("setRestoreMnemonic: %s", str_error.c_str());
        return 1;
    }
    int64_t birthday_time;
    if (0 != iso_date_to_unix(birthday_time, birthday) || birthday_time > getTime()) {
        LOGE("setRestoreMnemonic: the birthday is not a yyyy-mm-dd date up to today.");
        return 2;
    }
    m_restore_mnemonic = words;
    m_restore_birthday = birthday;
    m_mnemonic_passphrase = passphrase;
    m_store_passphrase = store_passphrase;
    return 0;
}

int BSXModule::newMnemonic(SecureString &mnemonic, int language)
{
    secure_bytes entropy(SEED_LEN);
    if (0 != get_strong_random_bytes(entropy.data(), entropy.size())) {
        LOGE("newMnemonic: no random bytes.");
        return 1;
    }
    std::string str_error;
    if (0 != mnemonic::Encode(language, entropy, mnemonic, str_error)) {
        LOGE("newMnemonic: %s", str_error.c_str());
        return 1;
    }
    return 0;
}

int BSXModule::setMnemonic(const SecureString &mnemonic, const SecureString &passphrase,
                           bool store_passphrase)
{
    if (m_have_main_key) {
        LOGE("setMnemonic: the main key is already loaded.");
        return 3;
    }
    SecureString words;
    std::string str_error;
    if (0 != canonicalMnemonic(words, mnemonic, str_error)) {
        LOGE("setMnemonic: %s", str_error.c_str());
        return 1;
    }
    m_new_mnemonic = words;
    m_mnemonic_passphrase = passphrase;
    m_store_passphrase = store_passphrase;
    return 0;
}

int BSXModule::setRestoreBirthday(const std::string &birthday)
{
    int64_t birthday_time;
    if (0 != iso_date_to_unix(birthday_time, birthday) || birthday_time > getTime()) {
        LOGE("setRestoreBirthday: the birthday is not a yyyy-mm-dd date up to today.");
        return 2;
    }
    if (!m_restore_mnemonic.empty()) {
        LOGE("setRestoreBirthday: a phrase being restored carries its own birthday.");
        return 3;
    }
    m_restore_birthday = birthday;
    return 0;
}

int BSXModule::setRestoreRefundAddress(int coin_type, const std::string &address)
{
    if (m_restore_mnemonic.empty() && m_restore_birthday.empty()) {
        LOGE("setRestoreRefundAddress: no key is being restored.");
        return 3;
    }
    m_restore_refund_addresses[coin_type] = address;
    return 0;
}

int BSXModule::getMnemonic(SecureString &mnemonic, SecureString &passphrase, std::string &birthday,
                           const SecureString &password)
{
    std::vector<unsigned char> envelope;
    int rv;
    {
        BSX_SCOPED_LOCK lock(m_mtx_db);
        if (0 != openDB()) {
            return 1;
        }
        rv = loadMainMnemonic(envelope, birthday);
        closeDB();
    }
    if (rv != 0) {
        return rv == 2 ? 2 : 1;
    }
    secure_bytes phrase;
    if (0 != encrypted_seed::decrypt(phrase, envelope, password)) {
        return 3;
    }
    // A canonical phrase has no newline, so the first one ends it
    const size_t split = std::find(phrase.begin(), phrase.end(), '\n') - phrase.begin();
    mnemonic.assign((const char *)phrase.data(), split);
    passphrase.clear();
    if (split < phrase.size()) {
        passphrase.assign((const char *)phrase.data() + split + 1, phrase.size() - split - 1);
    }
    return 0;
}

int BSXModule::resealMainKey(const secure_bytes &serialised, const SecureString &old_password,
                             const SecureString &password, uint32_t iterations)
{
    BSX_SCOPED_LOCK lock(m_mtx_db);
    if (0 != openDB()) {
        return 1;
    }
    std::vector<unsigned char> envelope, mnemonic_envelope;
    std::string birthday;
    int rv = loadMainMnemonic(mnemonic_envelope, birthday);
    if (rv == 0) {
        secure_bytes phrase;
        if (0 != encrypted_seed::decrypt(phrase, mnemonic_envelope, old_password) ||
            0 != encrypted_seed::encrypt(mnemonic_envelope, phrase.data(), phrase.size(), password,
                                         iterations)) {
            rv = 1;
        }
    } else if (rv == 2) {
        mnemonic_envelope.clear();
        rv = 0;
    }
    if (rv == 0 && (0 != encrypted_seed::encrypt(envelope, serialised.data(), serialised.size(),
                                                 password, iterations) ||
                    0 != updateMainExtkey(envelope, mnemonic_envelope))) {
        rv = 1;
    }
    closeDB();
    return rv;
}

int BSXModule::openStoredMainKey(secure_bytes &serialised, const SecureString &password)
{
    std::vector<unsigned char> envelope;
    int rv;
    {
        BSX_SCOPED_LOCK lock(m_mtx_db);
        if (0 != openDB()) {
            return 1;
        }
        rv = loadMainExtkey(envelope);
        closeDB();
    }
    if (rv == 2) {
        return 2;
    }
    if (rv != 0) {
        return 1;
    }
    return 0 == encrypted_seed::decrypt(serialised, envelope, password) ? 0 : 3;
}

int BSXModule::checkMainKeyPassword(const SecureString &password)
{
    secure_bytes serialised;
    return openStoredMainKey(serialised, password);
}

int BSXModule::changeMainKeyPassword(const SecureString &old_password, const SecureString &password)
{
    if (password.empty()) {
        return 1;
    }
    secure_bytes serialised;
    const int rv = openStoredMainKey(serialised, old_password);
    if (rv != 0) {
        return rv;
    }
    if (m_db_key.empty() ? 0 != resealMainKey(serialised, old_password, password,
                                              encrypted_seed::DEFAULT_ITERATIONS)
                         : 0 != changeEncryptedDbPassword(serialised, old_password, password)) {
        return 1;
    }
    memory_cleanse(m_main_key_password.data(), m_main_key_password.size());
    m_main_key_password.assign(password.begin(), password.end());
    LOGI("Changed the main key password.");
    return 0;
}

int BSXModule::deriveDbKey(secure_bytes &key, const unsigned char *salt,
                           const SecureString &password)
{
    key.resize(DB_KEY_LEN + DB_SALT_LEN);
    PBKDF2_SHA256((const uint8_t *)password.data(), password.size(), salt, DB_SALT_LEN,
                  DB_KEY_ITERATIONS, key.data(), DB_KEY_LEN);
    memcpy(key.data() + DB_KEY_LEN, salt, DB_SALT_LEN);
    return 0;
}

int BSXModule::prepareDbKey()
{
    secure_bytes().swap(m_db_key);
    static_assert(DB_SALT_LEN == db::DB_HEADER_LEN);
    unsigned char header[db::DB_HEADER_LEN]{};
    bool have_header{false}, encrypted{false};
    db::read_db_header(m_db_path, header, have_header, encrypted);
    if (!encrypted && !m_settings.m_encrypt_db) {
        return 0;
    }
    if (m_main_key_password.empty()) {
        LOGE("BSXModule::initialise: %s", encrypted
                                              ? "the db is encrypted and no password was given"
                                              : "encrypt_db needs a main key password");
        return 1;
    }
    const SecureString password = m_main_key_password;
    unsigned char salt[DB_SALT_LEN];
    if (encrypted) {
        memcpy(salt, header, sizeof(salt));
    } else if (0 != get_strong_random_bytes(salt, sizeof(salt))) {
        return 1;
    }
    secure_bytes key;
    if (0 != deriveDbKey(key, salt, password)) {
        return 1;
    }
    // A new db stores the salt with its first write
    if (!have_header) {
        m_db_key.swap(key);
        return 0;
    }
    sqlite3 *db;
    if (0 != db::open_db(&db, m_db_path, encrypted ? key : secure_bytes())) {
        return 1;
    }
    int rv = 0;
    if (encrypted &&
        SQLITE_OK != sqlite3_exec(db, "SELECT count(*) FROM sqlite_master;", 0, 0, 0)) {
        LOGE("BSXModule::initialise: the db did not open with this password");
        rv = 1;
    } else if (encrypted != m_settings.m_encrypt_db) {
        if (0 != db::rekey_db(db, encrypted ? secure_bytes() : key)) {
            rv = 1;
        } else {
            LOGI("%s the db.", encrypted ? "Decrypted" : "Encrypted");
        }
    }
    sqlite3_close(db);
    if (rv == 0 && m_settings.m_encrypt_db) {
        m_db_key.swap(key);
    }
    return rv;
}

int BSXModule::promotePendingMainKey(secure_bytes &serialised, const SecureString &password)
{
    BSX_SCOPED_LOCK lock(m_mtx_db);
    if (0 != openDB()) {
        return 1;
    }
    std::string extkey_hex, mnemonic_hex;
    std::vector<unsigned char> envelope, mnemonic_envelope;
    int rv = 1;
    if (0 == getKVString(PENDING_EXTKEY_KEY, extkey_hex) &&
        0 == getKVString(PENDING_MNEMONIC_KEY, mnemonic_hex) &&
        0 == decode_hex(envelope, extkey_hex) && 0 == decode_hex(mnemonic_envelope, mnemonic_hex) &&
        0 == encrypted_seed::decrypt(serialised, envelope, password)) {
        Savepoint step(*this, "promote_main_key");
        if (step.isOpen() && 0 == updateMainExtkey(envelope, mnemonic_envelope) &&
            0 == deleteKVString(PENDING_EXTKEY_KEY) && 0 == deleteKVString(PENDING_MNEMONIC_KEY) &&
            0 == step.release()) {
            LOGI("Finished an interrupted main key password change.");
            rv = 0;
        }
    }
    closeDB();
    return rv;
}

static std::string nodeUserKey(int coin_type) { return strprintf("node_rpc_user_%d", coin_type); }

static std::string nodePasswordKey(int coin_type)
{
    return strprintf("node_rpc_password_%d", coin_type);
}

int BSXModule::setNodeLogin(int coin_type, const std::string &user, const SecureString &password)
{
    const auto compiled = compiledCoins();
    if (std::find(compiled.begin(), compiled.end(), coin_type) == compiled.end()) {
        LOGE("setNodeLogin: Unknown coin type %d", coin_type);
        return 1;
    }
    {
        BSX_SCOPED_LOCK lock(m_mtx_db);
        if (0 != openDB()) {
            return 1;
        }
        int rv = 1;
        {
            Savepoint step(*this, "set_node_login");
            std::string password_str(password.begin(), password.end());
            const bool stored =
                user.empty() ? 0 == deleteKVString(nodeUserKey(coin_type)) &&
                                   0 == deleteKVString(nodePasswordKey(coin_type))
                             : 0 == setKVString(nodeUserKey(coin_type), user) &&
                                   0 == setKVString(nodePasswordKey(coin_type), password_str);
            memory_cleanse(password_str.data(), password_str.size());
            if (step.isOpen() && stored && 0 == step.release()) {
                rv = 0;
            }
        }
        closeDB();
        if (0 != rv) {
            LOGE("setNodeLogin: Unable to store the %s node login", Coins::to_str(coin_type));
            return 1;
        }
    }
    auto c_i = ci(coin_type);
    if (auto node = c_i ? c_i->nodeClient() : nullptr) {
        node->setLogin(user, user.empty() ? SecureString() : password);
    }
    return 0;
}

int BSXModule::restoreNodeScan(CoinInterface &c_i, NodeClient &node)
{
    NodeScan scan;
    {
        BSX_SCOPED_LOCK lock(m_mtx_db);
        if (0 != openDB()) {
            return 1;
        }
        const int rv = loadNodeScan(scan, c_i.coinType());
        closeDB();
        if (rv != 0) {
            LOGE("Reading the %s node scan failed", c_i.coinTicker());
            return 1;
        }
    }
    node.restoreScan(scan);
    return 0;
}

int BSXModule::storeNodeScan(CoinInterface &c_i, NodeClient &node)
{
    const auto scan = node.takeScan();
    if (!scan) {
        return 0;
    }
    BSX_SCOPED_LOCK lock(m_mtx_db);
    if (0 != openDB()) {
        return 1;
    }
    const int rv = saveNodeScan(c_i.coinType(), *scan);
    closeDB();
    if (rv != 0) {
        LOGE("Recording the %s node scan failed", c_i.coinTicker());
    }
    return rv;
}

int BSXModule::loadNodeLogin(CoinInterface &c_i, NodeClient &node)
{
    std::string user, password;
    {
        BSX_SCOPED_LOCK lock(m_mtx_db);
        if (0 != openDB()) {
            return 1;
        }
        if (0 != getKVString(nodeUserKey(c_i.coinType()), user) ||
            0 != getKVString(nodePasswordKey(c_i.coinType()), password)) {
            user.clear();
        }
        closeDB();
    }
    node.setLogin(user,
                  user.empty() ? SecureString() : SecureString(password.begin(), password.end()));
    memory_cleanse(password.data(), password.size());
    return 0;
}

int BSXModule::dropPendingMainKey()
{
    BSX_SCOPED_LOCK lock(m_mtx_db);
    if (0 != openDB()) {
        return 1;
    }
    std::string extkey_hex;
    int rv = 0;
    if (0 == getKVString(PENDING_EXTKEY_KEY, extkey_hex)) {
        Savepoint step(*this, "drop_pending_main_key");
        if (!step.isOpen() || 0 != deleteKVString(PENDING_EXTKEY_KEY) ||
            0 != deleteKVString(PENDING_MNEMONIC_KEY) || 0 != step.release()) {
            rv = 1;
        } else {
            LOGI("Dropped a main key password change that never took effect.");
        }
    }
    closeDB();
    return rv;
}

int BSXModule::changeEncryptedDbPassword(const secure_bytes &serialised,
                                         const SecureString &old_password,
                                         const SecureString &password)
{
    std::vector<unsigned char> envelope, mnemonic_envelope;
    unsigned char salt[DB_SALT_LEN];
    secure_bytes key;
    if (0 != encrypted_seed::encrypt(envelope, serialised.data(), serialised.size(), password,
                                     encrypted_seed::DEFAULT_ITERATIONS) ||
        0 != get_strong_random_bytes(salt, sizeof(salt)) || 0 != deriveDbKey(key, salt, password)) {
        return 1;
    }

    BSX_SCOPED_LOCK lock(m_mtx_db);
    if (0 != openDB()) {
        return 1;
    }
    std::string birthday;
    int rv = loadMainMnemonic(mnemonic_envelope, birthday);
    if (rv == 0) {
        secure_bytes phrase;
        if (0 != encrypted_seed::decrypt(phrase, mnemonic_envelope, old_password) ||
            0 != encrypted_seed::encrypt(mnemonic_envelope, phrase.data(), phrase.size(), password,
                                         encrypted_seed::DEFAULT_ITERATIONS)) {
            rv = 1;
        }
    } else if (rv == 2) {
        mnemonic_envelope.clear();
        rv = 0;
    }
    if (rv == 0) {
        Savepoint step(*this, "pending_main_key");
        if (!step.isOpen() || 0 != setKVString(PENDING_EXTKEY_KEY, hex_str(envelope)) ||
            0 != setKVString(PENDING_MNEMONIC_KEY, hex_str(mnemonic_envelope)) ||
            0 != step.release()) {
            rv = 1;
        }
    }
    if (rv == 0) {
        if (0 != db::rekey_db(m_db, key)) {
            deleteKVString(PENDING_EXTKEY_KEY);
            deleteKVString(PENDING_MNEMONIC_KEY);
            rv = 1;
        } else {
            m_db_key.swap(key);
        }
    }
    if (rv == 0) {
        Savepoint step(*this, "promote_main_key");
        if (!step.isOpen() || 0 != updateMainExtkey(envelope, mnemonic_envelope) ||
            0 != deleteKVString(PENDING_EXTKEY_KEY) || 0 != deleteKVString(PENDING_MNEMONIC_KEY) ||
            0 != step.release()) {
            LOGW("changeMainKeyPassword: the next unlock finishes the change.");
        }
    }
    closeDB();
    return rv;
}

static std::string restoreRefundKey(int coin_type)
{
    return strprintf("restore_refund_%d", coin_type);
}

static const char *refundAddressError(CoinInterface &c_i, const std::string &address)
{
    std::vector<unsigned char> refund_script;
    if (0 != c_i.getScriptForAddress(refund_script, address)) {
        return "Invalid refund_address";
    }
    return nullptr;
}

int BSXModule::setSkipRecovery()
{
    m_skip_recovery = true;
    return 0;
}

int BSXModule::recordHostRestore()
{
    if (m_restore_birthday.empty()) {
        return 0;
    }
    for (const auto &[coin_type, address] : m_restore_refund_addresses) {
        auto c_i = ci(coin_type);
        const char *error = c_i ? refundAddressError(*c_i, address) : "the coin is not enabled";
        if (error) {
            LOGE("recordHostRestore: %s restore refund address: %s.", Coins::to_str(coin_type),
                 error);
            return 1;
        }
    }
    BSX_SCOPED_LOCK lock(m_mtx_db);
    if (0 != openDB()) {
        return 1;
    }
    int64_t birthday_time{0};
    const int rv_stored = getKVInt(RESTORE_BIRTHDAY_KEY, birthday_time);
    int rv = 0 == rv_stored || 2 == rv_stored ? 0 : 1;
    if (rv != 0) {
        LOGE("recordHostRestore: reading the restore birthday failed.");
    }
    // Once per db: a later start with the same call must not move where the scans began
    if (2 == rv_stored) {
        if (0 != iso_date_to_unix(birthday_time, m_restore_birthday) ||
            0 != setKVInt(RESTORE_BIRTHDAY_KEY, birthday_time)) {
            LOGE("recordHostRestore: recording the birthday for the deposit scans failed.");
            rv = 1;
        }
        for (const auto &[coin_type, address] : m_restore_refund_addresses) {
            if (rv == 0 && 0 != setKVString(restoreRefundKey(coin_type), address)) {
                LOGE("recordHostRestore: recording the %s restore refund address failed.",
                     Coins::to_str(coin_type));
                rv = 1;
            }
        }
        if (rv == 0) {
            LOGI("Restoring a host's key, made %s.", m_restore_birthday.c_str());
        }
    }
    closeDB();
    m_restore_birthday.clear();
    m_restore_refund_addresses.clear();
    return rv;
}

int BSXModule::loadOrCreateMainExtkey(const SecureString &password, uint32_t iterations)
{
    std::vector<unsigned char> envelope;
    int rv;
    {
        BSX_SCOPED_LOCK lock(m_mtx_db);
        if (0 != openDB()) {
            return 1;
        }
        rv = loadMainExtkey(envelope);
        closeDB();
    }
    if (rv != 0 && rv != 2) {
        return 1;
    }

    secure_bytes serialised;
    if (rv == 0) {
        if (!m_restore_mnemonic.empty() || !m_new_mnemonic.empty()) {
            LOGE("loadOrCreateMainExtkey: the db already has a key, so the phrase is not used.");
            return 1;
        }
        if (0 != encrypted_seed::decrypt(serialised, envelope, password)) {
            if (0 != promotePendingMainKey(serialised, password)) {
                LOGE("loadOrCreateMainExtkey: stored extkey did not decrypt.");
                return 1;
            }
        } else if (0 != dropPendingMainKey()) {
            return 1;
        }
        if (serialised.size() != ExtKey::SERIALISED_SIZE) {
            LOGE("loadOrCreateMainExtkey: unexpected stored extkey size.");
            return 1;
        }
        if (encrypted_seed::iterations(envelope) < iterations) {
            if (0 != resealMainKey(serialised, password, password, iterations)) {
                LOGE("loadOrCreateMainExtkey: re-sealing the stored key failed.");
            } else {
                LOGI("Re-sealed the stored key at %u iterations.", iterations);
            }
        }
        return setMainExtkey(serialised.data());
    }

    // First run: a mnemonic rather than raw entropy, so the tree can be written
    // down and restored elsewhere.
    secure_bytes seed;
    if (!m_restore_mnemonic.empty() && !m_new_mnemonic.empty()) {
        LOGE("loadOrCreateMainExtkey: both a new and a restored phrase were given.");
        return 1;
    }
    SecureString mnemonic;
    std::string birthday;
    if (!m_restore_mnemonic.empty()) {
        for (const auto &[coin_type, address] : m_restore_refund_addresses) {
            auto c_i = ci(coin_type);
            const char *error = c_i ? refundAddressError(*c_i, address) : "the coin is not enabled";
            if (error) {
                LOGE("loadOrCreateMainExtkey: %s restore refund address: %s.",
                     Coins::to_str(coin_type), error);
                return 1;
            }
        }
        mnemonic = m_restore_mnemonic;
        birthday = m_restore_birthday;
    } else if (!m_new_mnemonic.empty()) {
        mnemonic = m_new_mnemonic;
        birthday = unix_to_iso_date(getTime());
    } else {
        if (0 != newMnemonic(mnemonic, mnemonic::WLL_ENGLISH)) {
            return 1;
        }
        birthday = unix_to_iso_date(getTime());
    }
    if (0 != mnemonic::ToSeed(mnemonic, m_mnemonic_passphrase, seed)) {
        LOGE("loadOrCreateMainExtkey: mnemonic to seed failed.");
        return 1;
    }

    ExtKey main_key(*this);
    serialised.resize(ExtKey::SERIALISED_SIZE);
    if (0 != main_key.setSeed(seed.data(), seed.size()) ||
        0 != main_key.encodeV(serialised.data())) {
        LOGE("loadOrCreateMainExtkey: failed to build the main extkey.");
        return 1;
    }
    if (0 != encrypted_seed::encrypt(envelope, serialised.data(), serialised.size(), password,
                                     iterations) ||
        0 != setMainExtkey(serialised.data())) {
        return 1;
    }
    SecureString sealed = mnemonic;
    if (m_store_passphrase && !m_mnemonic_passphrase.empty()) {
        sealed += '\n';
        sealed += m_mnemonic_passphrase;
    }
    std::vector<unsigned char> mnemonic_envelope;
    if (m_settings.m_store_mnemonic &&
        0 != encrypted_seed::encrypt(mnemonic_envelope, (const unsigned char *)sealed.data(),
                                     sealed.size(), password, iterations)) {
        return 1;
    }

    BSX_SCOPED_LOCK lock(m_mtx_db);
    if (0 != openDB()) {
        return 1;
    }
    int64_t birthday_time{0};
    rv = 0;
    if (!m_restore_mnemonic.empty() && (0 != iso_date_to_unix(birthday_time, birthday) ||
                                        0 != setKVInt(RESTORE_BIRTHDAY_KEY, birthday_time))) {
        LOGE("loadOrCreateMainExtkey: recording the birthday for the deposit scans failed.");
        rv = 1;
    }
    for (const auto &[coin_type, address] : m_restore_refund_addresses) {
        if (rv == 0 && 0 != setKVString(restoreRefundKey(coin_type), address)) {
            LOGE("loadOrCreateMainExtkey: recording the %s restore refund address failed.",
                 Coins::to_str(coin_type));
            rv = 1;
        }
    }
    if (rv == 0) {
        rv = saveMainExtkey(envelope, mnemonic_envelope,
                            m_settings.m_store_mnemonic ? birthday : "");
    }
    closeDB();
    if (rv == 0 && !m_restore_mnemonic.empty()) {
        LOGI("Restored the main key from its phrase, made %s.", birthday.c_str());
    }
    memory_cleanse(m_restore_mnemonic.data(), m_restore_mnemonic.size());
    SecureString().swap(m_restore_mnemonic);
    m_restore_birthday.clear();
    m_restore_refund_addresses.clear();
    memory_cleanse(m_new_mnemonic.data(), m_new_mnemonic.size());
    SecureString().swap(m_new_mnemonic);
    memory_cleanse(m_mnemonic_passphrase.data(), m_mnemonic_passphrase.size());
    SecureString().swap(m_mnemonic_passphrase);
    m_store_passphrase = false;
    return rv;
}

int BSXModule::getNewSwapKey(secure_bytes *key, std::vector<unsigned char> &pubkey, int coin_type,
                             int change)
{
    auto w = wallet(coin_type);
    if (!w) {
        LOGE("getNewSwapKey: no wallet for coin %d", coin_type);
        return 1;
    }

    std::vector<unsigned char> key_id;
    if (0 != w->getNewKey(pubkey, key_id, change)) {
        return 1;
    }
    if (!key) {
        return 0;
    }
    return w->getKey(*key, key_id);
}

std::vector<uint32_t> BSXModule::swapKeyPath(int64_t created_at, int day_key_count, int key_no)
{
    return {SWAP_KEY_PATH_MARKER, (uint32_t)(created_at / 86400), (uint32_t)(created_at % 86400),
            (uint32_t)day_key_count, (uint32_t)key_no};
}

int BSXModule::getSwapPathKey(secure_bytes *key, std::vector<unsigned char> &pubkey, int coin_type,
                              const std::vector<uint32_t> &path)
{
    auto w = wallet(coin_type);
    if (!w) {
        LOGE("getSwapPathKey: no wallet for coin %d", coin_type);
        return 1;
    }

    std::vector<unsigned char> key_id;
    if (0 != w->getPathKey(pubkey, key_id, path)) {
        return 1;
    }
    if (!key) {
        return 0;
    }
    return w->getKey(*key, key_id);
}

int BSXModule::getWalletlessSwapKey(secure_bytes &key, std::vector<unsigned char> &pubkey,
                                    int coin_type, const std::vector<uint32_t> &path)
{
    auto c_i = ci(coin_type);
    ExtKey base(*this);
    if (!c_i || !m_have_main_key ||
        0 != m_main_key->derivePath(base, strprintf("44h/%uh/0h", c_i->slip44()))) {
        LOGE("getWalletlessSwapKey: no account for coin %d", coin_type);
        return 1;
    }
    for (const uint32_t child_no : path) {
        if (0 != base.derive(base, child_no)) {
            return 1;
        }
    }
    for (uint32_t nonce = 1; nonce <= 1000; ++nonce) {
        ExtKey child(*this);
        if (0 != base.derive(child, nonce)) {
            return 1;
        }
        key.assign(child.key(), child.key() + 32);
        if (0 == c_i->getPubkey(pubkey, key)) {
            return 0;
        }
    }
    key.clear();
    pubkey.clear();
    LOGE("getWalletlessSwapKey: no key for coin %d", coin_type);
    return 1;
}

int BSXModule::allocateDayKeyCount(int &count, int64_t now)
{
    int64_t last_count{0}, reset_time{0};
    int rv = getKVInt("day_key_count", last_count);
    if (rv == 1) {
        return 1;
    }
    if (rv == 0 && 1 == getKVInt("day_key_count_reset_time", reset_time)) {
        return 1;
    }
    if (rv == 2 || now / 86400 > reset_time / 86400) {
        last_count = 0;
        if (0 != setKVInt("day_key_count_reset_time", now)) {
            return 1;
        }
    }
    count = last_count + 1;
    return setKVInt("day_key_count", count);
}

std::shared_ptr<BaseWallet> BSXModule::wallet(int coin_type)
{
    BSX_SCOPED_LOCK lock(m_mtx_registry);
    for (auto &w : m_wallets) {
        if (w->coinType() == coin_type) {
            return w;
        }
    }
    return std::shared_ptr<BaseWallet>(); // nullptr
}

std::string BSXModule::formatAmount(int coin_type, int64_t amount)
{
    auto coin_interface = ci(coin_type);
    if (!coin_interface) {
        return std::to_string(amount);
    }
    return coin_interface->formatAmount(amount);
}

static void priceAppFees(std::vector<SwapFeeOutput> &fee_outputs, const CoinInterface &ci,
                         const npb::FeeRule &rule, const std::vector<AppFee> &fees, int64_t amount)
{
    if (0 == appFeeOutputs(fee_outputs, ci, rule, fees, amount)) {
        return;
    }
    // Too small for the steps: the dust checks are the gate, so price it plainly
    for (const auto &fee : fees) {
        SwapFeeOutput fee_output;
        fee_output.m_script = fee.script;
        fee_output.m_address = fee.address;
        fee_output.m_desc = fee.desc;
        fee_output.m_bps = fee.bps;
        fee_output.m_value = feeValue(amount, fee.bps);
        fee_outputs.push_back(std::move(fee_output));
    }
}

int BSXModule::getSwapFeeOutputs(std::vector<SwapFeeOutput> &fee_outputs, int coin_type,
                                 int coin_to, int64_t swap_amount)
{
    fee_outputs.clear();
    auto ci_fee = ci(coin_type);
    npb::FeeRule rule;
    std::vector<AppFee> fees;
    int64_t bound_bps{0};
    if (!ci_fee || 0 != appFeesFor(rule, fees, bound_bps, coin_type, coin_to)) {
        LOGE("getSwapFeeOutputs: could not resolve the fees for %d-%d", coin_type, coin_to);
        return 1;
    }
    priceAppFees(fee_outputs, *ci_fee, rule, fees, swap_amount);
    for (const auto &fee_output : fee_outputs) {
        LOGD("Fee %" PRId64 " -> %s, %s", fee_output.m_value, fee_output.m_address.c_str(),
             fee_output.m_desc.c_str());
    }
    return 0;
}

int BSXModule::receiveFees(npb::FeeRule &rule, std::vector<AppFee> &fees, int64_t &bound_bps,
                           int coin_send, int coin_receive)
{
    rule = npb::FeeRule();
    fees.clear();
    bound_bps = 0;
    for (const bool app_leads : {false, true}) {
        npb::FeeRule role_rule;
        std::vector<AppFee> role_fees;
        int64_t role_bound_bps{0};
        if (0 != receiveFeesAs(role_rule, role_fees, role_bound_bps, coin_send, coin_receive,
                               app_leads)) {
            return 1;
        }
        if (role_bound_bps > bound_bps) {
            rule = std::move(role_rule);
            fees = std::move(role_fees);
            bound_bps = role_bound_bps;
        }
    }
    return 0;
}

int BSXModule::receiveFeesAs(npb::FeeRule &rule, std::vector<AppFee> &fees, int64_t &bound_bps,
                             int coin_send, int coin_receive, bool app_leads)
{
    rule = npb::FeeRule();
    fees.clear();
    bound_bps = 0;
    auto ci_send = ci(coin_send);
    auto ci_receive = ci(coin_receive);
    if (!ci_send || !ci_receive) {
        return 1;
    }
    if (app_leads) {
        if (!ci_send->canHoldLockA() || ci_receive->viewKeyChain()) {
            return 0;
        }
        return appFeesFor(rule, fees, bound_bps, coin_receive, coin_send, npb::FEE_LOCK_B_SPEND);
    }
    if (!ci_receive->canHoldLockA()) {
        return 0;
    }
    return appFeesFor(rule, fees, bound_bps, coin_receive, coin_send, npb::FEE_LOCK_A_SPEND);
}

int BSXModule::getReceiveFeeOutputs(std::vector<SwapFeeOutput> &fee_outputs, int coin_send,
                                    int coin_receive, int64_t amount)
{
    fee_outputs.clear();
    npb::FeeRule rule;
    std::vector<AppFee> fees;
    int64_t bound_bps{0};
    if (0 != receiveFees(rule, fees, bound_bps, coin_send, coin_receive)) {
        LOGE("getReceiveFeeOutputs: could not resolve the fees for %d-%d", coin_send, coin_receive);
        return 1;
    }
    if (!fees.empty()) {
        priceAppFees(fee_outputs, *ci(coin_receive), rule, fees, amount);
    }
    return 0;
}

int BSXModule::appFeeBoundBps(int64_t &bound_bps, int coin_send, int coin_receive)
{
    npb::FeeRule rule;
    std::vector<AppFee> fees;
    int64_t leads{0}, follows{0}, received_leading{0}, received_following{0};
    if (0 != appFeesFor(rule, fees, leads, coin_send, coin_receive, npb::FEE_LOCK_A) ||
        0 != appFeesFor(rule, fees, follows, coin_send, coin_receive, npb::FEE_LOCK_B) ||
        0 != receiveFeesAs(rule, fees, received_leading, coin_send, coin_receive, true) ||
        0 != receiveFeesAs(rule, fees, received_following, coin_send, coin_receive, false)) {
        return 1;
    }
    bound_bps = std::max(leads + received_leading, follows + received_following);
    return 0;
}

int BSXModule::receiveFeeMinimum(int64_t &minimum, int coin_send, int coin_receive)
{
    minimum = 0;
    npb::FeeRule rule;
    std::vector<AppFee> fees;
    int64_t bound_bps{0};
    if (0 != receiveFees(rule, fees, bound_bps, coin_send, coin_receive)) {
        return 1;
    }
    if (fees.empty()) {
        return 0;
    }
    auto ci_receive = ci(coin_receive);
    // Stands in for the payout, whose dust is far under its fees'
    std::vector<unsigned char> lock_dest;
    if (0 != ci_receive->getScriptDest(lock_dest, {})) {
        return 1;
    }
    minimum = feeMinimum(*ci_receive, rule, fees, lock_dest);
    return 0;
}

int BSXModule::checkReceiveDust(int coin_send, int coin_receive, int64_t amount,
                                std::string &str_error)
{
    int64_t minimum{0};
    if (0 != receiveFeeMinimum(minimum, coin_send, coin_receive)) {
        str_error = "Could not resolve the swap fees";
        return 1;
    }
    if (amount < minimum) {
        str_error = strprintf("Too small for the swap server's fees: receive at least %s %s",
                              formatAmount(coin_receive, minimum), ci(coin_receive)->coinTicker());
        return 2;
    }
    return 0;
}

int BSXModule::checkFundingDust(int coin_type, int coin_to, int64_t amount, std::string &str_error)
{
    auto c_i = ci(coin_type);
    npb::FeeRule rule;
    std::vector<AppFee> fees;
    int64_t bound_bps{0};
    std::vector<unsigned char> lock_dest;
    // A view-key coin's lock has no script, and its dust doesn't depend on one
    if (!c_i || 0 != appFeesFor(rule, fees, bound_bps, coin_type, coin_to) ||
        (!c_i->viewKeyChain() && 0 != c_i->getScriptDest(lock_dest, {}))) {
        str_error = "Could not resolve the swap fees";
        return 1;
    }
    const int64_t minimum = feeMinimum(*c_i, rule, fees, lock_dest);
    if (amount < minimum) {
        str_error = strprintf("Too small for the swap server's fees: send at least %s %s",
                              formatAmount(coin_type, minimum), c_i->coinTicker());
        return 2;
    }
    return 0;
}

int BSXModule::checkFeeCap(int coin_type, int coin_to, std::string &str_error)
{
    int64_t bound_bps{0};
    if (0 != appFeeBoundBps(bound_bps, coin_type, coin_to)) {
        str_error = "Could not read the server fees";
        return 1;
    }
    if (bound_bps > m_settings.m_max_fee_bps) {
        str_error = strprintf("Server fees of %" PRId64 " bps exceed the limit of %" PRId64,
                              bound_bps, m_settings.m_max_fee_bps);
        return 1;
    }
    return 0;
}

static void encodeFeeOutputs(std::vector<unsigned char> &out,
                             const std::vector<SwapFeeOutput> &fee_outputs)
{
    unsigned char tmp[9];
    out.assign(tmp, tmp + encode_compactsize(tmp, fee_outputs.size()));
    for (const auto &fee_output : fee_outputs) {
        const uint64_t value = htole64_internal(fee_output.m_value);
        out.insert(out.end(), (const unsigned char *)&value, (const unsigned char *)&value + 8);
        out.insert(out.end(), tmp, tmp + encode_compactsize(tmp, fee_output.m_script.size()));
        out.insert(out.end(), fee_output.m_script.begin(), fee_output.m_script.end());
    }
}

static int decodeFeeOutputs(std::vector<SwapFeeOutput> &fee_outputs,
                            const std::vector<unsigned char> &data)
{
    fee_outputs.clear();
    uint32_t count;
    int cl = decode_compactsize(count, data.data(), data.size());
    if (cl < 1) {
        return 1;
    }
    size_t o = cl;
    for (uint32_t i = 0; i < count; i++) {
        if (data.size() - o < 8) {
            return 1;
        }
        uint64_t value;
        memcpy(&value, data.data() + o, 8);
        o += 8;
        uint32_t script_size;
        cl = decode_compactsize(script_size, data.data() + o, data.size() - o);
        if (cl < 1 || script_size > data.size() - o - cl) {
            return 1;
        }
        o += cl;
        SwapFeeOutput fee_output;
        fee_output.m_value = le64toh_internal(value);
        fee_output.m_script.assign(data.begin() + o, data.begin() + o + script_size);
        o += script_size;
        fee_outputs.push_back(std::move(fee_output));
    }
    return o == data.size() ? 0 : 1;
}

static int64_t swapAmountReceived(const SwapInfo &swap_info)
{
    const bool lock_b = swap_info.m_participating;
    int64_t received = lock_b ? swap_info.m_amount_from : swap_info.m_amount_to;
    std::vector<SwapFeeOutput> spend_fees;
    if (0 == decodeFeeOutputs(spend_fees, lock_b ? swap_info.m_lock_spend_a_fee_outputs
                                                 : swap_info.m_lock_spend_b_fee_outputs)) {
        for (const auto &fee : spend_fees) {
            received -= fee.m_value;
        }
    }
    return received;
}

// A server may send new settings at any time; a swap pays what its setup agreed to.
int BSXModule::snapshotSwapFees(SwapInfo &swap_info, const OfferData &offer, std::string &str_error)
{
    const bool lock_b = swap_info.m_participating;
    const int coin_type = lock_b ? swap_info.m_coin_to : swap_info.m_coin_from;
    const int64_t amount = lock_b ? swap_info.m_amount_to : swap_info.m_amount_from;
    auto c_i = ci(coin_type);
    auto ci_from = ci(swap_info.m_coin_from);
    auto ci_to = ci(swap_info.m_coin_to);
    std::vector<npb::FeeOutput> offered;
    std::vector<unsigned char> lock_dest;
    if (!c_i || !ci_from || !ci_to || 0 != npb::unpackFeeOutputs(offered, offer.m_fee_outputs) ||
        (!c_i->viewKeyChain() && 0 != c_i->getScriptDest(lock_dest, {}))) {
        return 1;
    }
    std::vector<FeeTx> txs;
    if (0 != appFeeTxs(txs, !lock_b, offer.m_kind == OfferKinds::BRIDGED, coin_type,
                       lock_b ? swap_info.m_coin_from : swap_info.m_coin_to, amount,
                       lock_b ? swap_info.m_amount_from : swap_info.m_amount_to)) {
        return 1;
    }
    std::vector<SwapRequestInfo> requests;
    const bool referred = 0 == getSwapRequestList(requests, &swap_info.m_request_id) &&
                          !requests.empty() && !requests[0].m_referrer.empty();
    // The offer's check used the request's amount, and a bridged swap may be sized below it
    if (0 != checkFeeOutputs(str_error, offered, txs, m_settings.m_max_fee_bps, referred)) {
        return 3;
    }
    const int own_lock = lock_b ? npb::FEE_LOCK_B : npb::FEE_LOCK_A;
    const CoinInterface *dust_coin =
        amount < c_i->outputDustThreshold(lock_dest) ? c_i.get() : nullptr;
    std::vector<SwapFeeOutput> fee_outputs, spend_fee_outputs, spend_b_fee_outputs;
    for (const auto &output : offered) {
        const bool on_spend = output.lock == npb::FEE_LOCK_A_SPEND;
        const bool on_own_spend_b =
            !lock_b && output.lock == npb::FEE_LOCK_B_SPEND && output.payer == npb::FEE_PARTY_APP;
        if (!on_spend && !on_own_spend_b &&
            (output.payer != npb::FEE_PARTY_APP || output.lock != own_lock)) {
            continue;
        }
        const CoinInterface &ci_out = on_spend ? *ci_from : on_own_spend_b ? *ci_to : *c_i;
        SwapFeeOutput fee_output;
        if (0 != ci_out.getScriptForAddress(fee_output.m_script, output.address)) {
            return 1;
        }
        fee_output.m_address = output.address;
        fee_output.m_value = output.amount;
        fee_output.m_desc = output.desc;
        if (!dust_coin && fee_output.m_value < ci_out.outputDustThreshold(fee_output.m_script)) {
            dust_coin = &ci_out;
        }
        (on_spend         ? spend_fee_outputs
         : on_own_spend_b ? spend_b_fee_outputs
                          : fee_outputs)
            .push_back(std::move(fee_output));
    }
    if (dust_coin) {
        str_error = strprintf("Too small for the swap server's fees: a %s output would be dust",
                              dust_coin->coinTicker());
        return 2;
    }
    encodeFeeOutputs(swap_info.m_fee_outputs, fee_outputs);
    encodeFeeOutputs(swap_info.m_lock_spend_a_fee_outputs, spend_fee_outputs);
    encodeFeeOutputs(swap_info.m_lock_spend_b_fee_outputs, spend_b_fee_outputs);
    return 0;
}

int BSXModule::appFeesFor(npb::FeeRule &rule, std::vector<AppFee> &fees, int64_t &bound_bps,
                          int coin, int coin_other, int tx)
{
    rule = npb::FeeRule();
    fees.clear();
    bound_bps = 0;
    auto c_i = ci(coin);
    std::vector<npb::FeeRule> rules;
    if (!c_i || 0 != loadFeeRules(rules)) {
        return 1;
    }
    std::vector<npb::FeeRule> ladder;
    matchFeeRules(ladder, rules, coin, coin_other);
    const std::vector<int> fee_txs =
        tx != 0 ? std::vector<int>{tx} : std::vector<int>{npb::FEE_LOCK_A, npb::FEE_LOCK_B};
    for (const int fee_tx : fee_txs) {
        npb::FeeRule tx_rule;
        std::vector<AppFee> tx_fees;
        if (0 != appFees(tx_fees, tx_rule, *c_i, ladder, coin, fee_tx)) {
            return 1;
        }
        const int64_t tx_bound = feeBoundBps(tx_rule, tx_fees);
        if (tx != 0 || tx_bound > bound_bps) {
            rule = std::move(tx_rule);
            fees = std::move(tx_fees);
            bound_bps = tx_bound;
        }
    }
    return 0;
}

int BSXModule::appFeeTxs(std::vector<FeeTx> &txs, bool app_leads, bool bridged, int coin_send,
                         int coin_receive, int64_t amount_send, int64_t amount_receive)
{
    txs.clear();
    npb::FeeRule rule;
    FeeTx own;
    own.tx = app_leads ? npb::FEE_LOCK_A : npb::FEE_LOCK_B;
    own.coin = coin_send;
    own.value = amount_send;
    if (0 != appFeesFor(rule, own.fees, own.bound_bps, coin_send, coin_receive, own.tx)) {
        return 1;
    }
    txs.push_back(std::move(own));
    auto ci_receive = ci(coin_receive);
    if (!ci_receive) {
        return 1;
    }
    FeeTx spend;
    spend.tx = app_leads ? npb::FEE_LOCK_B_SPEND : npb::FEE_LOCK_A_SPEND;
    spend.coin = coin_receive;
    spend.value = amount_receive;
    spend.received = true;
    // A network offerer's spend has no room for a fee
    const bool payable = app_leads ? !ci_receive->viewKeyChain() : !bridged;
    if (payable &&
        0 != appFeesFor(rule, spend.fees, spend.bound_bps, coin_receive, coin_send, spend.tx)) {
        return 1;
    }
    txs.push_back(std::move(spend));
    return 0;
}

static void offerAmounts(const OfferData &offer, const SwapRequestInfo &request, int64_t &pays,
                         int64_t &receives);

int BSXModule::checkOfferFees(const OfferData &offer, const SwapRequestInfo &request,
                              std::string &str_error)
{
    std::vector<npb::FeeOutput> outputs;
    if (0 != npb::unpackFeeOutputs(outputs, offer.m_fee_outputs)) {
        str_error = "Malformed fee outputs";
        return 1;
    }
    int64_t pays{0}, receives{0};
    offerAmounts(offer, request, pays, receives);
    std::vector<FeeTx> txs;
    if (0 != appFeeTxs(txs, offer.m_coin_from == request.m_coin_from,
                       offer.m_kind == OfferKinds::BRIDGED, request.m_coin_from, request.m_coin_to,
                       pays, receives)) {
        str_error = "Could not resolve the swap fees";
        return 1;
    }
    return checkFeeOutputs(str_error, outputs, txs, m_settings.m_max_fee_bps,
                           !request.m_referrer.empty());
}

int BSXModule::loadSwapFees(std::vector<SwapFeeOutput> &fee_outputs,
                            const SwapInfo &swap_info) const
{
    if (0 != decodeFeeOutputs(fee_outputs, swap_info.m_fee_outputs)) {
        LOGE("Swap %s has no platform fees fixed at setup", hex_str(swap_info.m_swap_id).c_str());
        return 1;
    }
    return 0;
}

int BSXModule::lockBFeeOutputs(std::vector<SwapFeeOutput> &expected, std::string &str_error,
                               const OfferData &offer, int coin_to)
{
    expected.clear();
    std::vector<npb::FeeOutput> offered;
    if (0 != npb::unpackFeeOutputs(offered, offer.m_fee_outputs)) {
        str_error = "Could not load the offer's fee outputs";
        return 1;
    }
    if (std::none_of(offered.begin(), offered.end(),
                     [](const npb::FeeOutput &o) { return o.lock == npb::FEE_LOCK_B; })) {
        return 0;
    }
    auto ci_to = ci(coin_to);
    std::vector<npb::FeeRule> rules;
    if (!ci_to) {
        str_error = "Unknown coin to";
        return 1;
    }
    int64_t rules_version{npb::SETTINGS_VERSION_FEE_TX};
    if (ci_to->viewKeyChain() && 1 == getKVInt(feeRulesVersionKey(), rules_version)) {
        str_error = "Could not load the fee rules";
        return 1;
    }
    // Layout 4 rules carry no view keys: the glue checks these outputs itself
    if (ci_to->viewKeyChain() && rules_version >= npb::SETTINGS_VERSION_REFERRERS) {
        return 0;
    }
    if (ci_to->viewKeyChain() && 0 != loadFeeRules(rules)) {
        str_error = "Could not load the fee rules";
        return 1;
    }
    for (const auto &output : offered) {
        if (output.lock != npb::FEE_LOCK_B) {
            continue;
        }
        SwapFeeOutput fee_output;
        if (0 != ci_to->getScriptForAddress(fee_output.m_script, output.address)) {
            str_error = "Unusable fee address " + output.address;
            return 1;
        }
        fee_output.m_value = output.amount;
        if (ci_to->viewKeyChain()) {
            for (const auto &rule : rules) {
                for (const auto &fee : rule.fees) {
                    if (fee.coin == coin_to && fee.address == output.address &&
                        fee_output.m_view_key.empty() && !fee.view_key.empty() &&
                        0 == decode_hex(fee_output.m_view_key, fee.view_key)) {
                        std::reverse(fee_output.m_view_key.begin(), fee_output.m_view_key.end());
                    }
                }
            }
            if (fee_output.m_view_key.empty()) {
                str_error = "No view key for fee address " + output.address;
                return 1;
            }
        }
        expected.push_back(std::move(fee_output));
    }
    return 0;
}

// 0: lock B carries the offer's lock B fee outputs, 1: it does not, 2: lock B is not fetched yet
int BSXModule::lockBFeeError(std::string &str_error, const SwapInfo &swap_info)
{
    OfferData offer;
    if (0 != loadOffer(offer, swap_info.m_offer_id)) {
        str_error = "Could not load the offer's fee outputs";
        return 1;
    }
    std::vector<SwapFeeOutput> expected;
    if (0 != lockBFeeOutputs(expected, str_error, offer, swap_info.m_coin_to)) {
        return 1;
    }
    if (expected.empty()) {
        return 0;
    }
    auto ci_to = ci(swap_info.m_coin_to);
    std::vector<FilterData> filters = {FilterData("swap_id", swap_info.m_swap_id),
                                       FilterData("tx_type", int(TxTypes::B_LOCK))};
    std::vector<std::string> fields = {"tx_data"};
    SwapTx stx;
    if (0 != loadSwapTx(stx, filters, &fields) || stx.m_tx_data.empty()) {
        str_error = "Lock tx b not fetched";
        return 2;
    }
    if (0 != ci_to->verifyTxFeeOutputs(stx.m_tx_data, expected, str_error)) {
        str_error = "Lock tx b: " + str_error;
        return 1;
    }
    return 0;
}

std::string BSXModule::maxMarginKey() const
{
    return "max_margin_bps_" + hex_str(m_settings.m_bridge_pubkey);
}

std::string BSXModule::feeRulesKey() const
{
    return "fee_rules_" + hex_str(m_settings.m_bridge_pubkey);
}

std::string BSXModule::feeRulesVersionKey() const
{
    return "fee_rules_version_" + hex_str(m_settings.m_bridge_pubkey);
}

int BSXModule::loadFeeRules(std::vector<npb::FeeRule> &rules)
{
    rules.clear();
    std::string rules_hex;
    if (0 != getKVString(feeRulesKey(), rules_hex)) {
        return 0;
    }
    npb::ServerSettings settings;
    int64_t version{npb::SETTINGS_VERSION_FEE_TX};
    if (0 != decode_hex(settings.fee_rules, rules_hex) ||
        1 == getKVInt(feeRulesVersionKey(), version)) {
        return 1;
    }
    settings.version = static_cast<int>(version);
    return settings.unpackFeeRules(rules);
}

int BSXModule::checkFeeRules(const std::vector<npb::FeeRule> &rules)
{
    for (const auto &rule : rules) {
        for (int coin : {rule.coin_a, rule.coin_b}) {
            if (coin != 0 && !ci(coin)) {
                LOGE("storeServerSettings: fee rule for a coin not requested %d.", coin);
                return 1;
            }
        }
        for (const auto &fee : rule.fees) {
            auto ci_fee = ci(fee.coin);
            std::vector<unsigned char> script;
            if (!ci_fee || 0 != ci_fee->getScriptForAddress(script, fee.address)) {
                LOGE("storeServerSettings: bad fee address %s.", fee.address.c_str());
                return 1;
            }
        }
    }
    return 0;
}

int BSXModule::serverSettingsHash(std::vector<unsigned char> &hash)
{
    npb::ServerSettings settings;
    int64_t max_margin_bps{0};
    if (1 == getKVInt(maxMarginKey(), max_margin_bps)) {
        return 1;
    }
    settings.max_margin_bps = static_cast<int>(max_margin_bps);
    int64_t version{npb::SETTINGS_VERSION_FEE_TX};
    if (1 == getKVInt(feeRulesVersionKey(), version)) {
        return 1;
    }
    settings.version = static_cast<int>(version);
    std::string rules_hex;
    if (0 == getKVString(feeRulesKey(), rules_hex) &&
        0 != decode_hex(settings.fee_rules, rules_hex)) {
        return 1;
    }
    return settings.hash(hash);
}

int BSXModule::storeServerSettings(const std::vector<unsigned char> &data)
{
    npb::ServerSettings settings;
    if (0 != settings.from_bytes(data.data(), data.size())) {
        LOGE("storeServerSettings failed to decode ServerSettings.");
        return 1;
    }
    if (settings.max_margin_bps < 0 || settings.max_margin_bps > 10000) {
        LOGE("storeServerSettings: bad max margin %d.", settings.max_margin_bps);
        return 1;
    }
    std::vector<npb::FeeRule> rules;
    if (0 != settings.unpackFeeRules(rules) || 0 != checkFeeRules(rules)) {
        return 1;
    }
    Savepoint step(*this, "server_settings");
    if (!step.isOpen() || 0 != setKVInt(maxMarginKey(), settings.max_margin_bps) ||
        0 != setKVString(feeRulesKey(), hex_str(settings.fee_rules)) ||
        0 != setKVInt(feeRulesVersionKey(), settings.version) || 0 != step.release()) {
        step.rollback();
        return 1;
    }
    LOGI("Stored %d server fee rules.", (int)rules.size());
    return 0;
}

int BSXModule::getSwapFundingOutputs(nlohmann::json &j, int coin_type, int coin_to, int64_t amount)
{
    BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
    auto ci_from = ci(coin_type);
    if (!ci_from) {
        j["error"] = "Unknown coin";
        return 1;
    }
    npb::FeeRule rule, receive_rule;
    std::vector<AppFee> fees, receive_fees;
    int64_t bound_bps{0}, total_bps{0}, receive_bound_bps{0}, receive_minimum{0};
    if (0 != openDB()) {
        j["error"] = "Could not open the database";
        return 1;
    }
    const bool resolved =
        0 == appFeesFor(rule, fees, bound_bps, coin_type, coin_to) &&
        0 == appFeeBoundBps(total_bps, coin_type, coin_to) &&
        0 == receiveFees(receive_rule, receive_fees, receive_bound_bps, coin_type, coin_to) &&
        0 == receiveFeeMinimum(receive_minimum, coin_type, coin_to);
    closeDB();
    if (!resolved) {
        j["error"] = "Could not resolve the swap fees";
        return 1;
    }
    int64_t receive_fee_bps{0};
    for (const auto &fee : receive_fees) {
        receive_fee_bps += fee.bps;
    }
    j["receive_fee_bps"] = receive_fee_bps;
    if (!receive_fees.empty()) {
        j["min_amount_receive"] = formatAmount(coin_to, receive_minimum);
    }
    // A placeholder: the lock script needs the counterparty's key
    std::string lock_address;
    std::vector<unsigned char> lock_dest;
    // A view-key coin is paid in to a deposit address, so it gets the quote and no outputs
    const bool view_key = ci_from->viewKeyChain();
    if (!view_key && (0 != ci_from->getScriptDest(lock_dest, {}) ||
                      0 != ci_from->getAddressForScript(lock_address, lock_dest))) {
        j["error"] = "Could not encode a lock address";
        return 1;
    }
    const int64_t minimum = feeMinimum(*ci_from, rule, fees, lock_dest);
    std::vector<SwapFeeOutput> fee_outputs;
    if (amount < minimum || 0 != appFeeOutputs(fee_outputs, *ci_from, rule, fees, amount)) {
        j["error"] = strprintf("Too small for the swap server's fees: send at least %s %s",
                               formatAmount(coin_type, minimum), ci_from->coinTicker());
        j["min_amount"] = formatAmount(coin_type, minimum);
        return 1;
    }
    if (!view_key) {
        nlohmann::json outputs = nlohmann::json::array();
        outputs.push_back({{"address", lock_address}, {"value", amount}});
        for (const auto &fee_output : fee_outputs) {
            outputs.push_back({{"address", fee_output.m_address}, {"value", fee_output.m_value}});
        }
        j["outputs"] = std::move(outputs);
    }
    // Reported so a host can refuse before leasing coins; checkFeeCap is the gate
    j["total_fee_bps"] = total_bps;
    j["max_fee_bps"] = m_settings.m_max_fee_bps;
    int64_t fee_bps{0}, nominal_bps{0};
    for (const auto &fee_output : fee_outputs) {
        fee_bps += fee_output.m_bps;
    }
    for (const auto &fee : fees) {
        nominal_bps += fee.bps;
    }
    j["fee_bps"] = fee_bps;
    j["nominal_fee_bps"] = nominal_bps;
    j["fees_raised"] = fee_bps > nominal_bps;
    return 0;
}

void BSXModule::addSwapFeesJson(nlohmann::json &j, int coin_type, int coin_to, int64_t amount,
                                int64_t amount_receive)
{
    std::vector<SwapFeeOutput> fee_outputs, receive_outputs;
    if (0 != getSwapFeeOutputs(fee_outputs, coin_type, coin_to, amount) ||
        0 != getReceiveFeeOutputs(receive_outputs, coin_type, coin_to, amount_receive)) {
        return;
    }
    nlohmann::json fees_j = nlohmann::json::array();
    auto add = [&](const std::vector<SwapFeeOutput> &outputs, int coin) {
        int64_t total{0};
        for (const auto &fee_output : outputs) {
            nlohmann::json fee_j;
            fee_j["desc"] = fee_output.m_desc;
            fee_j["bps"] = fee_output.m_bps;
            fee_j["amount"] = formatAmount(coin, fee_output.m_value);
            fee_j["coin"] = Coins::to_str(coin);
            fees_j.push_back(std::move(fee_j));
            total += fee_output.m_value;
        }
        return total;
    };
    const int64_t fees_total = add(fee_outputs, coin_type);
    const int64_t receive_total = add(receive_outputs, coin_to);
    j["fees"] = fees_j;
    j["fees_coin"] = Coins::to_str(coin_type);
    j["fees_total"] = formatAmount(coin_type, fees_total);
    j["fees_receive_coin"] = Coins::to_str(coin_to);
    j["fees_receive_total"] = formatAmount(coin_to, receive_total);
}

int64_t BSXModule::addFeeOutputsJson(nlohmann::json &j, const std::vector<npb::FeeOutput> &outputs,
                                     int coin_send, int coin_receive, int64_t amount_send,
                                     int64_t amount_receive, const std::vector<FeeTx> *txs)
{
    auto bps = [](int64_t amount, int64_t value) -> int64_t {
        if (value < 1) {
            return 0;
        }
        const arith_uint256 scaled =
            (arith_uint256((uint64_t)amount) * 10000 + (uint64_t)(value / 2)) /
            arith_uint256((uint64_t)value);
        return (int64_t)scaled.GetLow64();
    };
    nlohmann::json fees_j = nlohmann::json::array();
    int64_t sent_total{0}, received_total{0};
    for (const auto &output : outputs) {
        const bool by_app = output.payer == npb::FEE_PARTY_APP;
        const bool sent = output.coin == coin_send;
        nlohmann::json fee_j;
        fee_j["desc"] = output.desc;
        fee_j["bps"] = bps(output.amount, sent ? amount_send : amount_receive);
        fee_j["amount"] = formatAmount(output.coin, output.amount);
        fee_j["coin"] = Coins::to_str(output.coin);
        fee_j["paid_by"] = by_app ? "APP" : "PROVIDER";
        fees_j.push_back(std::move(fee_j));
        if (by_app) {
            (sent ? sent_total : received_total) += output.amount;
        }
    }
    j["fees"] = fees_j;
    j["fees_coin"] = Coins::to_str(coin_send);
    j["fees_total"] = formatAmount(coin_send, sent_total);
    j["fees_receive_coin"] = Coins::to_str(coin_receive);
    j["fees_receive_total"] = formatAmount(coin_receive, received_total);
    j["fees_bps"] = bps(sent_total, amount_send) + bps(received_total, amount_receive);
    if (txs) {
        int64_t nominal_send{0}, nominal_receive{0};
        for (const auto &tx : *txs) {
            for (const auto &fee : tx.fees) {
                (tx.coin == coin_send ? nominal_send : nominal_receive) += fee.bps;
            }
        }
        j["nominal_fee_bps"] = nominal_send + nominal_receive;
        j["fees_raised"] = sent_total > feeValue(amount_send, nominal_send) ||
                           received_total > feeValue(amount_receive, nominal_receive);
    }
    return received_total;
}

int BSXModule::coinTypeFromTicker(const char *ticker) { return Coins::from_str(ticker); }

int BSXModule::processHandshake(const std::vector<unsigned char> &msg_id,
                                const std::vector<unsigned char> &data)
{
    npb::Handshake handshake;
    int rv = handshake.from_bytes(data.data() + 1, data.size() - 1);
    if (rv != 0) {
        LOGE("processHandshake failed to decode Handshake");
        return 4;
    }
    LOGI("Received glueserver handshake, version %d", handshake.version);
    if (handshake.version < MBSX_MIN_PROTOCOL_VERSION ||
        handshake.version > MBSX_PROTOCOL_VERSION) {
        LOGE("processHandshake: server answered version %d, outside %d to %d", handshake.version,
             MBSX_MIN_PROTOCOL_VERSION, MBSX_PROTOCOL_VERSION);
        setBridgeProblem("version");
        notifyMessage("error", "The glue server speaks no protocol version this app does");
        m_bridge_enabled = false;
        return 5;
    }
    m_glue_protocol_version = handshake.version;

    if (handshake.chain != m_settings.m_chain_type) {
        LOGE("processHandshake: server chain %d, this node is on %d", handshake.chain,
             m_settings.m_chain_type);
        setBridgeProblem("network");
        notifyMessage("error", "The glue server is on a different network");
        m_bridge_enabled = false;
        return 5;
    }

    size_t o{0};
    std::vector<int> bridge_coins;
    try {
        while (o < handshake.coins.size()) {
            int coin_id;
            int nb = decode_varint((uint32_t &)coin_id, handshake.coins.data() + o,
                                   handshake.coins.size() - o);
            if (nb < 1) {
                throw std::runtime_error("Bad coin id");
            }
            auto c_i = ci(coin_id);
            if (!c_i) {
                throw std::runtime_error(strprintf("Invalid coin id: %d", coin_id));
            }
            o += nb;
            int chain_height;
            nb = decode_varint((uint32_t &)chain_height, handshake.coins.data() + o,
                               handshake.coins.size() - o);
            if (nb < 1) {
                throw std::runtime_error("Bad chain height");
            }
            o += nb;

            if (handshake.coins.size() - o < 32) {
                throw std::runtime_error("Malformed coininfo ");
            }
            if (c_i->viewKeyChain()) {
                std::array<unsigned char, 32> anchor_hash;
                memcpy(anchor_hash.data(), handshake.coins.data() + o, 32);
                o += 32;
                LOGD("Coin %s, anchor height %d", c_i->coinTicker(), chain_height);
                if (chain_height > 0) {
                    withViewKeyChain(coin_id, [&](ViewKeyChain &chain) {
                        chain.setAnchor((uint64_t)chain_height, anchor_hash, getTime());
                        return 0;
                    });
                }
                bridge_coins.push_back(coin_id);
                continue;
            }
            uint256 chain_work(handshake.coins.data() + o, 32);
            o += 32;
            auto bh = c_i->getBlockHeader();

            nb = bh->from_bytes(handshake.coins.data() + o, handshake.coins.size() - o);
            if (0 >= nb) {
                throw std::runtime_error("Malformed coininfo");
            }
            o += nb;
            std::shared_ptr<BlockHeader> parent;
            if (chain_height > 0) {
                parent = c_i->getBlockHeader();
                nb = parent->from_bytes(handshake.coins.data() + o, handshake.coins.size() - o);
                if (0 >= nb) {
                    throw std::runtime_error("Malformed coininfo");
                }
                o += nb;
            }
            LOGD("Coin %s, chain height %d, chain work %s", c_i->coinTicker(), chain_height,
                 chain_work.ToString().c_str());
            c_i->assertDbLockHeld();
            if (!c_i->nodeClient()) {
                proposeChainAnchor(*c_i, chain_height, chain_work, bh, parent, getTime());
            }
            bridge_coins.push_back(coin_id);
            m_header_roots_requested.erase(coin_id);
        }
    } catch (const std::exception &e) {
        LOGE("processHandshake exception %s", e.what());
        return 1;
    }

    for (auto &c_i : coinInterfaces()) {
        bool supported = std::find(bridge_coins.begin(), bridge_coins.end(), c_i->coinType()) !=
                         bridge_coins.end();
        if (c_i->m_bridge_supported && !supported) {
            LOGW("Coin %s is not supported by the bridge", c_i->coinTicker());
        }
        c_i->m_bridge_supported = supported;
    }

    if (handshake.coin_prices.size() > 0 &&
        0 != storeCoinPrices(handshake.coin_prices.data(), handshake.coin_prices.size())) {
        LOGE("processHandshake: bad coin prices.");
    }

    if (!handshake.server_settings.empty()) {
        if (0 != openDB()) {
            return 1;
        }
        const int rv_store = storeServerSettings(handshake.server_settings);
        closeDB();
        if (rv_store != 0) {
            LOGE("processHandshake: bad server settings.");
            return 4;
        }
    }
    storeCoreTokens(handshake.core_tokens, msg_id);
    m_bridge->m_state = 1;
    setBridgeProblem("");

    return 0;
}

int BSXModule::processKeepAlive(const std::vector<unsigned char> &msg_id,
                                const std::vector<unsigned char> &data)
{
    npb::KeepAlive message;
    if (0 != message.from_bytes(data.data() + 1, data.size() - 1)) {
        LOGE("processKeepAlive failed to decode KeepAlive");
        return 4;
    }
    if (message.handshake_required) {
        LOGI("The glue asked for a fresh handshake");
        m_bridge->m_state = 0;
        m_bridge->m_last_handshake = 0;
    }
    return 0;
}

int BSXModule::processCoreTokens(const std::vector<unsigned char> &msg_id,
                                 const std::vector<unsigned char> &data)
{
    npb::CoreTokens message;
    if (0 != message.from_bytes(data.data() + 1, data.size() - 1)) {
        LOGE("processCoreTokens failed to decode CoreTokens");
        return 4;
    }
    return storeCoreTokens(message.balance, msg_id);
}

static std::string coreTokensKey(const std::vector<unsigned char> &bridge_pubkey)
{
    return "core_tokens:" + hex_str(bridge_pubkey);
}

static nlohmann::json coreTokensJson(int64_t balance, int64_t updated_at)
{
    return {{"balance", format_amount(balance, 8, 8)}, {"updated_at", updated_at}};
}

int BSXModule::storeCoreTokens(int64_t balance, const std::vector<unsigned char> &msg_id)
{
    if (msg_id.size() < 8 || balance < 0) {
        LOGE("storeCoreTokens: refused balance %" PRId64, balance);
        return 1;
    }
    int64_t sent_at{0};
    for (size_t i = 0; i < 8; ++i) {
        sent_at = (sent_at << 8) | msg_id[i];
    }
    const std::string key = coreTokensKey(m_settings.m_bridge_pubkey);
    if (0 != openDB()) {
        return 1;
    }
    int64_t stored{0}, stored_at{0};
    const bool known = 0 == getKVInt(key, stored) && 0 == getKVInt(key + ":at", stored_at);
    int rv = 0;
    const bool newer = !known || sent_at >= stored_at;
    if (newer && (0 != setKVInt(key, balance) || 0 != setKVInt(key + ":at", sent_at))) {
        rv = 1;
    }
    closeDB();
    if (rv == 0 && newer && (!known || balance != stored)) {
        notifyMessage("core_tokens", coreTokensJson(balance, sent_at).dump());
    }
    return rv;
}

void BSXModule::addCoreTokenFeesJson(nlohmann::json &j, const std::vector<unsigned char> &packed)
{
    std::vector<npb::CoreTokenFee> fees;
    if (packed.empty() || 0 != npb::unpackCoreTokenFees(fees, packed) || fees.empty()) {
        return;
    }
    nlohmann::json list = nlohmann::json::array();
    for (const auto &fee : fees) {
        list.push_back({{"desc", fee.fee.desc},
                        {"coin", Coins::to_str(fee.fee.coin)},
                        {"amount", formatAmount(fee.fee.coin, fee.fee.amount)},
                        {"tokens", format_amount(fee.tokens, 8, 8)}});
    }
    j["fees_paid_in_tokens"] = list;
}

int BSXModule::getCoreTokens(nlohmann::json &jr)
{
    BSX_SCOPED_LOCK lock(m_mtx_db);
    if (0 != openDB()) {
        jr = {{"error", "Unable to open the database"}};
        return 1;
    }
    const std::string key = coreTokensKey(m_settings.m_bridge_pubkey);
    int64_t balance{0}, updated_at{0};
    const bool known = 0 == getKVInt(key, balance) && 0 == getKVInt(key + ":at", updated_at);
    closeDB();
    jr = known ? coreTokensJson(balance, updated_at) : nlohmann::json::object();
    return 0;
}

int BSXModule::storeCoinPrices(const unsigned char *data, size_t len)
{
    npb::CoinPrices msg;
    if (0 != msg.from_bytes(data, len)) {
        LOGE("storeCoinPrices failed to decode CoinPrices.");
        return 4;
    }

    std::map<int, int64_t> prices;
    if (0 != msg.unpack(prices)) {
        return 1;
    }

    for (auto it = prices.begin(); it != prices.end();) {
        if (!ci(it->first)) {
            it = prices.erase(it);
        } else {
            ++it;
        }
    }

    m_coin_prices = std::move(prices);
    m_prices_currency = msg.currency;
    m_prices_updated_at = msg.updated_at;
    LOGD("Stored %d coin prices, %s.", (int)m_coin_prices.size(), m_prices_currency.c_str());
    return 0;
}

int BSXModule::processCoinPrices(const std::vector<unsigned char> &msg_id,
                                 const std::vector<unsigned char> &data)
{
    return storeCoinPrices(data.data() + 1, data.size() - 1);
}

int BSXModule::processHeaderRoot(const std::vector<unsigned char> &msg_id,
                                 const std::vector<unsigned char> &data)
{
    npb::HeaderRoot root;
    if (0 != root.from_bytes(data.data() + 1, data.size() - 1)) {
        LOGE("processHeaderRoot failed to decode HeaderRoot");
        return 4;
    }
    auto c_i = ci(root.coin_id);
    if (!c_i || !c_i->verifiesStake()) {
        LOGE("processHeaderRoot: unexpected coin %d", root.coin_id);
        return 4;
    }
    c_i->assertDbLockHeld();
    if (0 != c_i->holdChainCommitment(root.height, root.stake_modifier, root.frontier,
                                      root.parent_time)) {
        LOGE("processHeaderRoot: %s commitment at %d rejected", c_i->coinTicker(), root.height);
        return 4;
    }
    const int pending = c_i->pendingChainCommitment();
    if (pending >= 0) {
        startCommitmentCheck(*c_i, pending, getTime());
    }
    return 0;
}

int BSXModule::processOffersEstimate(const std::vector<unsigned char> &msg_id,
                                     const std::vector<unsigned char> &data)
{
    npb::OffersEstimate estimate;
    if (0 != estimate.from_bytes(data.data() + 1, data.size() - 1)) {
        LOGE("processOffersEstimate failed to decode OffersEstimate");
        return 4;
    }
    auto it = m_offers_estimates.find(estimate.message_id);
    if (it == m_offers_estimates.end() || it->second.m_answered) {
        LOGW("processOffersEstimate: no estimate %s is waiting",
             hex_str(estimate.message_id.data(), estimate.message_id.size()).c_str());
        return 0;
    }
    LOGI("Offers estimate %s: %d private, %d providers, %d bridged (%d below the minimum)",
         hex_str(estimate.message_id.data(), estimate.message_id.size()).c_str(),
         estimate.num_private, estimate.num_providers, estimate.num_bridged,
         estimate.num_below_minimum);
    it->second.m_answered = true;
    it->second.m_answer = std::move(estimate);
    return 0;
}

int BSXModule::processBridgedOfferRevoke(const std::vector<unsigned char> &msg_id,
                                         const std::vector<unsigned char> &data)
{
    npb::BridgedOfferRevoke revoke;
    if (0 != revoke.from_bytes(data.data() + 1, data.size() - 1)) {
        LOGE("processBridgedOfferRevoke failed to decode BridgedOfferRevoke");
        return 4;
    }
    if (revoke.bridged_offer_id.size() != 28) {
        LOGE("processBridgedOfferRevoke invalid bridged offer id");
        return 4;
    }

    LOGI("Bridged offer revoked: %s in message %s", hex_str(revoke.bridged_offer_id).c_str(),
         hex_str(msg_id).c_str());

    if (0 != openDB()) {
        return 1;
    }
    // Only a still-offered one moves: a chosen offer belongs to the swap it started.
    int rv = setOfferRevoked(revoke.bridged_offer_id);
    if (0 != rv) {
        LOGE("processBridgedOfferRevoke: no offer to revoke for %s",
             hex_str(revoke.bridged_offer_id).c_str());
    }
    closeDB();
    if (rv == 0 || rv == ReturnTypes::DUPLICATE) {
        npb::Ack ack;
        ack.message_id = msg_id;
        ack.code = rv == 0 ? AckCodes::RECEIVED : AckCodes::DUPLICATE;
        if (0 != sendMessage(ack)) {
            LOGE("Failed to send Ack for message: %s", hex_str(msg_id).c_str());
        }
    }
    return rv;
}

static int acceptType(const OfferData &offer)
{
    return offer.m_kind == OfferKinds::PRIVATE ? npb::GLUE_PRIVATE_ACCEPT : npb::GLUE_BRIDGE_ACCEPT;
}

void BSXModule::logSentMessage(const std::vector<unsigned char> &subject_id, int msg_type,
                               const std::vector<unsigned char> &smsg_id, int data)
{
    Event new_event = {.m_linked_type = smsg_id.empty() ? 0 : int(Concepts::MESSAGE),
                       .m_linked_id = smsg_id,
                       .m_event_type = EventLogTypes::SENT_MESSAGE,
                       .m_event_sub_type = msg_type,
                       .m_event_data_int = data};
    logEvent(subject_id, new_event);
}

int BSXModule::requestHasSwap(const std::vector<unsigned char> &request_id)
{
    std::vector<std::vector<unsigned char>> swap_ids;
    if (0 != loadSwapRequestSwaps(swap_ids, request_id)) {
        return -1;
    }
    for (const auto &swap_id : swap_ids) {
        SwapInfo swap;
        std::vector<std::string> swap_fields = {"state"};
        if (0 != loadSwapInfo(swap, swap_id, &swap_fields) ||
            swap.m_state != SwapStates::REJECTED) {
            return 1;
        }
    }
    return 0;
}

int BSXModule::processAck(const std::vector<unsigned char> &msg_id,
                          const std::vector<unsigned char> &data)
{
    npb::Ack ack;
    if (0 != ack.from_bytes(data.data() + 1, data.size() - 1)) {
        LOGE("processAck failed to decode Ack.");
        return 4;
    }
    if (0 != openDB()) {
        return 1;
    }

    std::vector<unsigned char> subject_id;
    int msg_type{0}, reported_state{0};
    const int found = getSentMessage(subject_id, msg_type, reported_state, ack.message_id);
    if (found != 0) {
        if (found == 2 && m_offers_estimates.count(ack.message_id)) {
            LOGW("processAck: %s for %s not received, code %d, %s (%d)",
                 npb::to_str(npb::GLUE_OFFERS_ESTIMATE_REQUEST), hex_str(ack.message_id).c_str(),
                 ack.code, RejectCodes::to_str(ack.error_code), ack.error_code);
        } else if (found == 2) {
            LOGW("processAck: no message %s was sent", hex_str(ack.message_id).c_str());
        }
        closeDB();
        return 0;
    }
    Event acked = {.m_linked_type = Concepts::MESSAGE,
                   .m_linked_id = ack.message_id,
                   .m_event_type = EventLogTypes::ACK_RECEIVED,
                   .m_event_sub_type = msg_type,
                   .m_event_data_int = reported_state};
    if (ack.code != AckCodes::RECEIVED) {
        LOGW("processAck: %s for %s not received, code %d", npb::to_str(msg_type),
             hex_str(subject_id).c_str(), ack.code);
    }

    if (msg_type == npb::GLUE_PRIVATE_ACCEPT || msg_type == npb::GLUE_BRIDGE_ACCEPT) {
        // The glue either acted on the accept or it did not
        const std::vector<unsigned char> &offer_id = subject_id;
        OfferData offer;
        if (0 != loadOffer(offer, offer_id) || !offer.m_chosen) {
            closeDB();
            return 0;
        }
        if (ack.code == AckCodes::RECEIVED) {
            LOGI("Accept acked for offer %s", hex_str(offer_id).c_str());
            logEvent(offer_id, acked);
        } else if (0 != requestHasSwap(offer.m_request_id)) {
            // Its swap keeps the accept: released, the same utxos could be accepted again
            LOGW("processAck: accept refused for offer %s, code %d, %s (%d), after its swap "
                 "began",
                 hex_str(offer_id).c_str(), ack.code, RejectCodes::to_str(ack.error_code),
                 ack.error_code);
        } else {
            // Released rather than left standing, so the user can accept
            // again instead of waiting the request out.
            LOGW("processAck: accept refused for offer %s, code %d, %s (%d)",
                 hex_str(offer_id).c_str(), ack.code, RejectCodes::to_str(ack.error_code),
                 ack.error_code);
            if (0 != setOfferChosen(offer_id, false)) {
                LOGE("processAck: setOfferChosen failed.");
            }
            db::SwapRequestData request;
            std::vector<std::string> fields = {"state"};
            if (0 == loadSwapRequest(request, offer.m_request_id, &fields) &&
                request.m_state == SwapRequestStates::ACCEPT_SENT &&
                0 != setSwapRequestState(offer.m_request_id, SwapRequestStates::OFFER_RECEIVED)) {
                LOGE("processAck: setSwapRequestState failed.");
            }
            std::string log_message =
                strprintf("Accept refused, code %d, %s (%d)", ack.code,
                          RejectCodes::to_str(ack.error_code), ack.error_code);
            logEvent(offer_id, EventLogTypes::WARNING, log_message, acceptType(offer));
        }
        closeDB();
        return 0;
    }

    if (msg_type == npb::GLUE_SWAP_REQUEST) {
        const std::vector<unsigned char> &request_id = subject_id;
        db::SwapRequestData request;
        std::vector<std::string> fields = {"state"};
        if (ack.code != AckCodes::RECEIVED && 0 == loadSwapRequest(request, request_id, &fields) &&
            request.m_state == SwapRequestStates::SENT &&
            0 != setSwapRequestState(request_id, SwapRequestStates::ERROR)) {
            LOGE("processAck: setSwapRequestState failed.");
        }
        closeDB();
        return 0;
    }

    if (msg_type == npb::GLUE_SWAP_ENDED) {
        const std::vector<unsigned char> &swap_id = subject_id;
        if (ack.code == AckCodes::RECEIVED) {
            LOGI("SwapEnded acked for swap %s, state %s", hex_str(swap_id).c_str(),
                 SwapStates::to_str(reported_state));
            logEvent(swap_id, acked);
        }
        closeDB();
        return 0;
    }

    if (msg_type == npb::GLUE_REFUND_HANDOVER) {
        // A refused one would be refused again
        logEvent(subject_id, acked);
        closeDB();
        return 0;
    }

    if (msg_type != npb::GLUE_SWAP_SIGN) {
        LOGW("processAck: unexpected ack of %s for %s", npb::to_str(msg_type),
             hex_str(subject_id).c_str());
        closeDB();
        return 0;
    }

    const std::vector<unsigned char> &swap_id = subject_id;
    // A follower has no lock tx a row until it sees the tx in the mempool
    const auto lock_a_unsent = [&](bool initiating) {
        SwapTx lock_a;
        std::vector<FilterData> filters = {FilterData("swap_id", swap_id),
                                           FilterData("tx_type", int(TxTypes::A_LOCK))};
        std::vector<std::string> fields = {"state", "tx_data"};
        const int rv = loadSwapTx(lock_a, filters, &fields);
        if (2 == rv) {
            return !initiating;
        }
        // A replayed swap's row holds no signed lock tx a, so nothing of the app's is unsent
        return 0 == rv && (!initiating || !lock_a.m_tx_data.empty()) &&
               lock_a.m_state < (initiating ? TxStates::PUBLISHING : TxStates::IN_MEMPOOL);
    };

    SwapInfo swap_info;
    std::vector<std::string> fields = {"state", "initiating"};
    if (0 != loadSwapInfo(swap_info, swap_id, &fields)) {
        LOGW("processAck: unknown swap %s", hex_str(swap_id).c_str());
        closeDB();
        return 0;
    }
    if (ack.code != AckCodes::RECEIVED) {
        if (swap_info.m_state == SwapStates::ACCEPTED && lock_a_unsent(swap_info.m_initiating)) {
            LOGW("processAck: the server refused the SwapSign of swap %s, %s (%d)",
                 hex_str(swap_id).c_str(), RejectCodes::to_str(ack.error_code), ack.error_code);
            std::string log_message =
                strprintf("SwapSign refused: %s", RejectCodes::to_str(ack.error_code));
            logEvent(swap_id, EventLogTypes::ERROR, log_message, npb::MessageTypes::GLUE_SWAP_SIGN);
            Action deactivate = initSwapAction(swap_id, ActionTypes::DEACTIVATE_SWAP);
            int64_t rowid;
            if (0 != setSwapState(swap_info, SwapStates::REJECTED) ||
                0 != saveAction(rowid, deactivate)) {
                LOGE("processAck: ending swap %s failed.", hex_str(swap_id).c_str());
            }
        }
        closeDB();
        return 0;
    }
    if (swap_info.m_state != SwapStates::ACCEPTED &&
        swap_info.m_state != SwapStates::AWAITING_LOCK_SIGS) {
        closeDB();
        return 0;
    }
    LOGI("SwapSign acked for swap %s", hex_str(swap_id).c_str());
    logEvent(swap_id, acked);
    if (swap_info.m_state == SwapStates::ACCEPTED && swap_info.m_initiating &&
        lock_a_unsent(true)) {
        std::vector<Action> actions;
        std::vector<FilterData> filters = {FilterData("linked_id", swap_id)};
        if (0 != getActions(actions, filters)) {
            LOGE("processAck: Failed to load actions");
        } else if (std::none_of(actions.begin(), actions.end(), [](const Action &a) {
                       return ActionTypes::SEND_LOCK_TXA == a.m_action_type;
                   })) {
            Action send_action = initSwapAction(swap_id, ActionTypes::SEND_LOCK_TXA);
            int64_t rowid;
            if (0 != saveAction(rowid, send_action)) {
                LOGE("saveAction failed.");
            }
        }
    }
    closeDB();
    return 0;
}

int BSXModule::getCoinPrices(nlohmann::json &jp)
{
    BSX_SCOPED_LOCK lock(m_mtx_swap_state);

    jp["currency"] = m_prices_currency;
    jp["updated_at"] = m_prices_updated_at > 0 ? unix_to_iso(m_prices_updated_at) : "";

    nlohmann::json prices_j = nlohmann::json::object();
    for (const auto &[coin_type, price] : m_coin_prices) {
        prices_j[Coins::to_str(coin_type)] = format_amount(price, 8, 8);
    }
    jp["prices"] = prices_j;
    return 0;
}

bool BSXModule::checkOfferFloor(int64_t pays, int64_t receives, int64_t request_amount_from,
                                bool spend_all, int64_t min_amount_to, int64_t dust,
                                int64_t max_money, std::string &str_error)
{
    if (pays <= 0 || pays > request_amount_from) {
        str_error = strprintf("pays %" PRId64 " outside 1..%" PRId64, pays, request_amount_from);
        return false;
    }
    if (spend_all && pays != request_amount_from) {
        str_error =
            strprintf("pays %" PRId64 " of a spend-all %" PRId64, pays, request_amount_from);
        return false;
    }
    const int64_t floor = std::max(min_amount_to, dust);
    if (receives < floor || receives > max_money) {
        str_error = strprintf("receives %" PRId64 " outside %" PRId64 "..%" PRId64, receives, floor,
                              max_money);
        return false;
    }
    return true;
}

int64_t BSXModule::offerLimitFloor(int64_t pays, int64_t request_amount_from, int64_t min_amount_to,
                                   int64_t worse_bps)
{
    if (pays <= 0 || request_amount_from <= 0) {
        return min_amount_to;
    }
    const arith_uint256 scaled = arith_uint256((uint64_t)min_amount_to) *
                                 arith_uint256((uint64_t)pays) *
                                 arith_uint256((uint64_t)(10000 - worse_bps));
    const arith_uint256 per = arith_uint256((uint64_t)request_amount_from) * arith_uint256(10000);
    const arith_uint256 floor = (scaled + per - arith_uint256(1)) / per;
    if (floor > arith_uint256((uint64_t)min_amount_to)) {
        return min_amount_to;
    }
    return (int64_t)floor.GetLow64();
}

bool BSXModule::bridgedLockTimesFit(int lock_time_1, int lock_time_2) const
{
    return lock_time_1 >= m_settings.m_min_lock_time_bridged &&
           lock_time_2 <= m_settings.m_max_lock_time_bridged && lock_time_2 >= lock_time_1;
}

bool BSXModule::validOfferLimits(int min_reputation, int min_lock_time) const
{
    return min_reputation >= 0 && min_reputation <= 100 && min_lock_time >= 0 &&
           min_lock_time <= m_settings.m_max_lock_time_bridged;
}

int64_t BSXModule::lockTxAFeeRate(const SwapRequestInfo &request, int64_t swap_fee_rate)
{
    return request.m_spend_all ? request.m_fee_rate_from : swap_fee_rate;
}

int BSXModule::tryProcessSwapSetup(const std::vector<unsigned char> &msg_id,
                                   const std::vector<unsigned char> &data,
                                   const SetupReplay *replay)
{
    std::string str_error;
    npb::SwapSetup swap_offer;
    int rv = swap_offer.from_bytes(data.data() + 1, data.size() - 1);
    if (rv != 0) {
        LOGE("processSwapSetup failed to decode SwapSetup");
        return RefusalCodes::MALFORMED;
    }

    LOGI("Incoming swap setup: %s for request: %s", hex_str(msg_id).c_str(),
         hex_str(swap_offer.swap_request_id).c_str());

    const int64_t now = replay ? replay->m_at : getTime();
    if (swap_offer.expire_at <= 0) {
        LOGE("processSwapSetup offer has no expiry");
        return RefusalCodes::BAD_EXPIRY;
    }
    if (swap_offer.expire_at <= now) {
        LOGE("processSwapSetup offer expired at %" PRId64, swap_offer.expire_at);
        return RefusalCodes::EXPIRED;
    }
    if (swap_offer.expire_at > now + m_settings.m_max_offer_valid_seconds) {
        LOGE("processSwapSetup offer expiry too far out: %" PRId64, swap_offer.expire_at);
        return RefusalCodes::BAD_EXPIRY;
    }

    if (swap_offer.lock_type != TxLockTypes::SEQUENCE_LOCK_TIME) {
        str_error =
            strprintf("BSXModule::processSwapSetup invalid lock type: %d", swap_offer.lock_type);
        if (!m_settings.m_debug || m_settings.m_chain_type != ChainParams::REGTEST) {
            LOGE("processSwapSetup %s", str_error.c_str());
            return RefusalCodes::LOCK_TERMS;
        } else {
            LOGW("processSwapSetup %s", str_error.c_str());
        }
    }
    if (!replay) {
        auto check_ci_from = ci(swap_offer.coin_type_from);
        auto check_ci_to = ci(swap_offer.coin_type_to);
        if ((check_ci_from &&
             !check_ci_from->checkFeeRate(swap_offer.fee_rate_from, now, str_error)) ||
            (check_ci_to && !check_ci_to->checkFeeRate(swap_offer.fee_rate_to, now, str_error))) {
            if (!m_settings.m_debug || m_settings.m_chain_type != ChainParams::REGTEST) {
                LOGE("processSwapSetup %s", str_error.c_str());
                return RefusalCodes::FEE_RATE;
            } else {
                LOGW("processSwapSetup %s", str_error.c_str());
            }
        }
    }

    openDB();
    {
        SwapInfo swap_info_existing;
        std::vector<std::string> fields = {"state"};
        if (0 == loadSwapInfo(swap_info_existing, msg_id, &fields)) {
            closeDB();
            // A lost refusal ack would otherwise leave the server holding the accept
            if (swap_info_existing.m_state == SwapStates::REJECTED) {
                LOGI("Refusing resent swap setup: %s", hex_str(msg_id).c_str());
                return RefusalCodes::REFUSED_BEFORE;
            }
            LOGI("Ignoring duplicate swap setup: %s", hex_str(msg_id).c_str());
            return ReturnTypes::DUPLICATE;
        }
    }
    OfferData offer;
    SwapRequestInfo request;
    if (0 != loadAcceptedOffer(offer, request, swap_offer.offer_id, swap_offer.swap_request_id)) {
        LOGE("processSwapSetup names no accepted offer of request %s",
             hex_str(swap_offer.swap_request_id).c_str());
        closeDB();
        return RefusalCodes::NO_ACCEPTED_OFFER;
    }
    if (!offer.m_provider_key.empty()) {
        std::vector<unsigned char> context;
        if (0 != npb::providerSetupContext(context, swap_offer) ||
            0 != checkProviderSig(npb::PROVIDER_SETUP_PROOF, offer.m_provider_key, context,
                                  swap_offer.provider_sig)) {
            LOGE("processSwapSetup: not signed by the offer's provider %s",
                 providerFingerprint(offer.m_provider_key).c_str());
            closeDB();
            return RefusalCodes::PROVIDER_SIGNATURE;
        }
    }
    if (offer.m_kind == OfferKinds::BRIDGED && swap_offer.bsx_bid_id.size() != 28) {
        LOGE("processSwapSetup names no bsx bid");
        closeDB();
        return RefusalCodes::NO_NETWORK_BID;
    }
    const bool reverse_private =
        offer.m_kind == OfferKinds::PRIVATE && offer.m_coin_from != request.m_coin_from;
    const int min_lock_time_1 =
        reverse_private ? m_settings.m_min_lock_time_1_reverse : m_settings.m_min_lock_time_1;
    const int max_lock_time_1 =
        reverse_private ? m_settings.m_max_lock_time_1_reverse : m_settings.m_max_lock_time_1;
    const bool lock_times_fit =
        offer.m_kind == OfferKinds::BRIDGED
            ? bridgedLockTimesFit(swap_offer.lock_time_1, swap_offer.lock_time_2)
            : swap_offer.lock_time_1 >= min_lock_time_1 &&
                  swap_offer.lock_time_1 <= max_lock_time_1 &&
                  swap_offer.lock_time_2 >= m_settings.m_min_lock_time_2 &&
                  swap_offer.lock_time_2 <= m_settings.m_max_lock_time_2 &&
                  swap_offer.lock_time_2 >= swap_offer.lock_time_1;
    if (!lock_times_fit) {
        str_error = strprintf("processSwapSetup invalid lock times: %d, %d", swap_offer.lock_time_1,
                              swap_offer.lock_time_2);
        if (!m_settings.m_debug || m_settings.m_chain_type != ChainParams::REGTEST) {
            LOGE("processSwapSetup %s", str_error.c_str());
            closeDB();
            return RefusalCodes::LOCK_TERMS;
        } else {
            LOGW("processSwapSetup %s", str_error.c_str());
        }
    }
    // Accepting this would need the coins reconcileLeases released when the
    // request expired.  The state lags the clock until expireSwaps runs.
    if (request.m_expire_at <= now) {
        LOGE("processSwapSetup request ended: %s", hex_str(swap_offer.swap_request_id).c_str());
        closeDB();
        return RefusalCodes::REQUEST_ENDED;
    }
    if (!replay && swap_offer.protocol_version != request.m_protocol_version) {
        LOGE("processSwapSetup version %d differs from request %s's %d",
             swap_offer.protocol_version, hex_str(swap_offer.swap_request_id).c_str(),
             request.m_protocol_version);
        closeDB();
        return RefusalCodes::PROTOCOL_VERSION;
    }
    {
        // One swap per accept: a second would spend the same utxos again.
        const int has_swap = requestHasSwap(request.m_request_id);
        if (has_swap < 0) {
            LOGE("processSwapSetup: loadSwapRequestSwaps failed.");
            closeDB();
            return RefusalCodes::INTERNAL;
        }
        if (has_swap > 0) {
            LOGE("processSwapSetup request %s already has a swap",
                 hex_str(swap_offer.swap_request_id).c_str());
            closeDB();
            return RefusalCodes::REQUEST_HAS_SWAP;
        }
    }
    if (swap_offer.coin_type_from != offer.m_coin_from ||
        swap_offer.coin_type_to != offer.m_coin_to) {
        LOGE("processSwapSetup coins differ from the accepted offer %s",
             hex_str(offer.m_offer_id).c_str());
        rejectAcceptedOffer(offer);
        closeDB();
        return RefusalCodes::COINS;
    }

    db::SwapRequestData swap_request_data;
    std::vector<std::string> request_fields = {"script_to"};
    rv = loadSwapRequest(swap_request_data, swap_offer.swap_request_id, &request_fields);
    if (0 != rv) {
        LOGE("loadSwapRequest failed.");
        closeDB();
        return RefusalCodes::INTERNAL;
    }

    auto ci_from = ci(offer.m_coin_from);
    auto ci_to = ci(offer.m_coin_to);
    auto ci_request_to = ci(request.m_coin_to);
    if (!ci_from) {
        LOGE("processSwapSetup unknown coin from.");
        closeDB();
        return RefusalCodes::COIN_INACTIVE;
    }
    if (!ci_to || !ci_request_to) {
        LOGE("processSwapSetup unknown coin to.");
        closeDB();
        return RefusalCodes::COIN_INACTIVE;
    }
    int64_t dust_to{0};
    if (replay) {
        dust_to = ci_request_to->dustThreshold();
    } else if (0 != swapAmountFloor(dust_to, request.m_coin_to)) {
        LOGW("processSwapSetup no %s fee estimate yet", ci_request_to->coinTicker());
        closeDB();
        return ReturnTypes::RETRY;
    }
    if (!replay && !ci_from->chainSynced(now)) {
        LOGW("processSwapSetup %s chain not synced yet", ci_from->coinTicker());
        closeDB();
        return ReturnTypes::RETRY;
    }

    SwapInfo swap_info;
    swap_info.m_protocol_version = request.m_protocol_version;
    swap_info.m_swap_id = msg_id;
    swap_info.m_request_id = swap_offer.swap_request_id;
    swap_info.m_offer_id = offer.m_offer_id;
    if (offer.m_kind == OfferKinds::BRIDGED) {
        swap_info.m_bsx_bid_id = swap_offer.bsx_bid_id;
    }
    // From the accept: its time and count are path elements of the app's keys.
    swap_info.m_created_at = offer.m_accepted_at;
    swap_info.m_day_key_count = offer.m_day_key_count;
    swap_info.m_coin_from = offer.m_coin_from;
    swap_info.m_coin_to = offer.m_coin_to;
    swap_info.m_amount_from = swap_offer.amount_from;
    swap_info.m_amount_to = swap_offer.amount_to;
    swap_info.m_script_to = swap_request_data.m_script_to;
    swap_info.m_fee_rate_from = swap_offer.fee_rate_from;
    swap_info.m_fee_rate_to = swap_offer.fee_rate_to;
    swap_info.m_expire_at = swap_offer.expire_at;
    swap_info.m_lock_type = swap_offer.lock_type;
    swap_info.m_lock_time_1 = swap_offer.lock_time_1;
    swap_info.m_lock_time_2 = swap_offer.lock_time_2;

    swap_info.m_lock_tx_a = swap_offer.lock_tx_a;
    swap_info.m_lock_tx_spend_a_vout = swap_offer.lock_tx_a_spend_vout;
    swap_info.m_lock_refund_tx_a = swap_offer.lock_tx_a_refund;
    swap_info.m_lock_refund_spend_tx_a = swap_offer.lock_tx_a_refund_spend;
    swap_info.m_chain_from_height = replay ? replay->m_height_from : ci_from->getChainHeight();
    swap_info.m_chain_to_height = replay                  ? replay->m_height_to
                                  : ci_to->viewKeyChain() ? viewKeyChainHeight(offer.m_coin_to)
                                                          : ci_to->getChainHeight();
    if (swap_info.m_chain_from_height < 0 || swap_info.m_chain_to_height < 0) {
        LOGE("tryProcessSwapSetup: no %s chain height.",
             (swap_info.m_chain_from_height < 0 ? ci_from : ci_to)->coinTicker());
        closeDB();
        return ReturnTypes::RETRY;
    }
    const bool deposit_change = ci_to->viewKeyChain() && offer.m_coin_to == request.m_coin_from &&
                                offer.m_change_script.empty();
    if (!deposit_change) {
        if (offer.m_change_script.size() == 20) {
            if (0 !=
                ci_from->getScriptForPubkeyHash(swap_info.m_change_script, offer.m_change_script)) {
                closeDB();
                return RefusalCodes::CHANGE_ADDRESS;
            }
        } else if (offer.m_change_script.empty()) {
            closeDB();
            return RefusalCodes::CHANGE_ADDRESS;
        } else {
            swap_info.m_change_script = offer.m_change_script;
            swap_info.m_change_as_given = true;
        }
    }

    std::vector<unsigned char> *premote_pkb{nullptr}, *premote_pkb_a{nullptr};
    if (offer.m_coin_from == request.m_coin_from) {
        swap_info.m_initiating = true;
        swap_info.m_participating = false;
        swap_info.m_Kal = offer.m_pubkey_a;
        swap_info.m_Kaf = swap_offer.pubkey_a;
        swap_info.m_Kbl = offer.m_pubkey_b;
        swap_info.m_Kbf = swap_offer.pubkey_b;
        premote_pkb = &swap_info.m_Kbf;
        premote_pkb_a = &swap_info.m_Kbf_a;
        swap_info.m_Kbl_a = swap_info.m_Kbl;
        swap_info.m_lock_tx_refund_a_sig_f = swap_offer.lock_tx_a_refund_sig_f;
        swap_info.m_lock_tx_refund_spend_a_otves_f = swap_offer.lock_tx_a_refund_spend_otves_f;
        if (swap_offer.lock_tx_a_refund_sig_l.size() != 0) {
            LOGE("offer tx_a_refund_sig_l is set");
            closeDB();
            return RefusalCodes::REFUND_SIGS;
        }
        const bool no_sig_f = swap_offer.lock_tx_a_refund_sig_f.empty();
        if (no_sig_f != swap_offer.lock_tx_a_refund_spend_otves_f.empty() ||
            (no_sig_f && offer.m_kind != OfferKinds::BRIDGED)) {
            LOGE("offer tx_a_refund_sig_f is missing");
            closeDB();
            return RefusalCodes::REFUND_SIGS;
        }
    } else if (offer.m_coin_from == request.m_coin_to && offer.m_coin_to == request.m_coin_from) {
        swap_info.m_initiating = false;
        swap_info.m_participating = true;
        swap_info.m_Kal = swap_offer.pubkey_a;
        swap_info.m_Kaf = offer.m_pubkey_a;
        swap_info.m_Kbl = swap_offer.pubkey_b;
        swap_info.m_Kbf = offer.m_pubkey_b;
        premote_pkb = &swap_info.m_Kbl;
        premote_pkb_a = &swap_info.m_Kbl_a;
        swap_info.m_Kbf_a = swap_info.m_Kbf;
        swap_info.m_lock_tx_refund_a_sig_l = swap_offer.lock_tx_a_refund_sig_l;
        if (swap_offer.lock_tx_a_refund_sig_f.size() != 0 ||
            swap_offer.lock_tx_a_refund_spend_otves_f.size() != 0) {
            LOGE("offer tx_a_refund_sig_f is set");
            closeDB();
            return RefusalCodes::REFUND_SIGS;
        }
    } else {
        LOGE("Coin types don't match");
        closeDB();
        return RefusalCodes::COINS;
    }

    if (ci_to->curveType() == Curves::ed25519) {
        const int rv_keys = verifyViewKeySetup(swap_info, swap_offer, offer, str_error);
        if (rv_keys == 2) {
            setSwapError(swap_info, "Lock tx b fees refused", str_error);
        }
        if (rv_keys != 0) {
            closeDB();
            return rv_keys == 2 ? RefusalCodes::FEES : RefusalCodes::KEYS;
        }
    } else if (ci_to->curveType() == Curves::secp256k1) {
        const char *msg =
            swap_info.m_initiating ? "proof kbsf owned for swap" : "proof kbsl owned for swap";
        if (!premote_pkb_a || !premote_pkb || premote_pkb->size() != 33) {
            LOGE("Participant chain b pubkey invalid.");
            // setSwapError(swap_info, "verifySCLockTx failed", str_error);
            closeDB();
            return RefusalCodes::KEYS;
        }
        const std::vector<unsigned char> &context =
            offer.m_kind != OfferKinds::BRIDGED ? offer.m_offer_id
            : swap_info.m_initiating            ? offer.m_bsx_offer_id
                                                : swap_info.m_bsx_bid_id;
        rv = ci_to->verifyKeyProof(*premote_pkb_a, swap_offer.kbs_dleag, msg, context);

        if (rv != 0 || *premote_pkb_a != *premote_pkb) {
            LOGE("verify participant chain b sig failed %d.", rv);
            closeDB();
            return RefusalCodes::KEYS;
        }
    } else {
        LOGE("unknown coin to curve %d.", ci_to->curveType());
        closeDB();
        return RefusalCodes::INTERNAL;
    }

    // Proofs of ownership for kal and kaf are not necessary as signatures from kal and kaf are
    // required for the a lock refund tx before the a lock tx is sent
    if (0 != ci_from->verifySCLockTx(swap_info, str_error)) {
        setSwapError(swap_info, "verifySCLockTx failed", str_error);
        closeDB();
        return RefusalCodes::LOCK_TX_A;
    }
    if (0 != checkFeeCap(swap_info.m_participating ? swap_info.m_coin_to : swap_info.m_coin_from,
                         swap_info.m_participating ? swap_info.m_coin_from : swap_info.m_coin_to,
                         str_error)) {
        setSwapError(swap_info, "Platform fee refused", str_error);
        closeDB();
        return RefusalCodes::FEES;
    }
    const int rv_fees = snapshotSwapFees(swap_info, offer, str_error);
    if (rv_fees != 0) {
        const char *reason = rv_fees == 2   ? "Swap amount refused"
                             : rv_fees == 3 ? "Platform fee refused"
                                            : "Platform fees unavailable";
        setSwapError(swap_info, reason, str_error);
        closeDB();
        return rv_fees == 2 ? RefusalCodes::AMOUNTS : RefusalCodes::FEES;
    }
    // When initiating this client funds lock tx a
    // Check that the lock tx a inputs are the accept's
    // Check that the change goes to the expected address
    // Check that the fees are constructed as expected
    if (swap_info.m_initiating) {
        std::vector<SwapFeeOutput> fee_outputs;
        // The accept carries outpoints only, the values are in the outputs table
        std::vector<SwapInput> request_outputs;
        if (0 != ci_from->verifySCLockTxInputs(swap_info, offer.m_accept_utxos, str_error)) {
            setSwapError(swap_info, "verifySCLockTxInputs failed", str_error);
            closeDB();
            return RefusalCodes::LOCK_TX_A_INPUTS;
        }
        if (0 != loadSwapFees(fee_outputs, swap_info)) {
            setSwapError(swap_info, "loadSwapFees failed", str_error);
            closeDB();
            return RefusalCodes::INTERNAL;
        }
        if (0 != loadSwapRequestOutputs(request_outputs, swap_info.m_request_id)) {
            setSwapError(swap_info, "loadSwapRequestOutputs failed", str_error);
            closeDB();
            return RefusalCodes::INTERNAL;
        }
        if (0 != ci_from->verifySCLockTxOutputs(swap_info, fee_outputs, request_outputs,
                                                lockTxAFeeRate(request, swap_info.m_fee_rate_from),
                                                str_error)) {
            setSwapError(swap_info, "verifySCLockTxOutputs failed", str_error);
            closeDB();
            return RefusalCodes::LOCK_TX_A_OUTPUTS;
        }
    }
    std::vector<SwapFeeOutput> spend_fee_outputs;
    if (0 != decodeFeeOutputs(spend_fee_outputs, swap_info.m_lock_spend_a_fee_outputs) ||
        0 != ci_from->verifySCLockSpendTx(swap_info, spend_fee_outputs, str_error)) {
        setSwapError(swap_info, "verifySCLockSpendTx failed", str_error);
        closeDB();
        return RefusalCodes::LOCK_SPEND_TX;
    }
    if (0 != ci_from->verifySCLockRefundTx(swap_info, str_error)) {
        setSwapError(swap_info, "verifySCLockRefundTx failed", str_error);
        closeDB();
        return RefusalCodes::REFUND_TX;
    }
    if (0 != ci_from->verifySCLockRefundSpendTx(swap_info, str_error)) {
        setSwapError(swap_info, "verifySCLockRefundSpendTx failed", str_error);
        closeDB();
        return RefusalCodes::REFUND_SPEND_TX;
    }

    swap_info.m_state = SwapStates::RECEIVED;

    std::string terms_error;
    if (!matchesAcceptedOffer(swap_info, offer, request, dust_to, ci_request_to->MaxMoney(),
                              terms_error)) {
        swap_info.m_state = SwapStates::REJECTED;
    }

    Savepoint step(*this, "swap_step");
    if (!step.isOpen()) {
        LOGE("tryProcessSwapSetup: savepoint failed.");
        closeDB();
        return RefusalCodes::INTERNAL;
    }
    int64_t si_rowid{0};
    rv = saveSwapInfo(si_rowid, swap_info);
    if (rv) {
        LOGE("saveSwapInfo failed");
        closeDB();
        return RefusalCodes::INTERNAL;
    }
    if (ci_to->viewKeyChain()) {
        const int kbv_type = swap_info.m_initiating ? KeyTypes::KBVF : KeyTypes::KBVL;
        std::vector<unsigned char> kbv_sealed;
        if (0 != sealSwapKey(kbv_sealed, swap_offer.kbv, swap_info.m_swap_id, kbv_type) ||
            0 != saveSwapKey(kbv_sealed, swap_info.m_swap_id, kbv_type)) {
            LOGE("tryProcessSwapSetup: saving the counterparty's kbv failed.");
            closeDB();
            return RefusalCodes::INTERNAL;
        }
    }
    logEvent(swap_info.m_swap_id, EventLogTypes::STATE_CHANGED, swap_info.m_state);

    if (swap_info.m_state == SwapStates::REJECTED) {
        // Not the swap the user accepted, so it is not theirs to sign: kept only
        // so the request page can say what the server sent instead.
        LOGE("Swap %s does not match the accepted offer: %s", hex_str(swap_info.m_swap_id).c_str(),
             terms_error.c_str());
        std::string log_message =
            strprintf("Does not match the accepted offer: %s", terms_error.c_str());
        logEvent(swap_info.m_swap_id, EventLogTypes::ERROR, log_message,
                 npb::MessageTypes::GLUE_SWAP_SETUP);
        rejectAcceptedOffer(offer);
        if (0 != step.release()) {
            LOGE("tryProcessSwapSetup: release failed.");
        }
        closeDB();
        return RefusalCodes::OFFER_MISMATCH;
    }

    if (replay && replay->m_signed) {
        logEvent(swap_info.m_swap_id, EventLogTypes::SWAP_RECOVERED);
    }
    // The user accepted at the offer; this is it arriving.  Queued, not signed
    // here: signSwapSetup takes m_mtx_accept and both state mutexes, and this
    // runs with them held.
    if (!replay || !replay->m_signed) {
        Action new_action = initSwapAction(swap_info.m_swap_id, ActionTypes::SEND_SWAP_SIGN);
        int64_t rowid;
        if (0 != saveAction(rowid, new_action)) {
            LOGE("tryProcessSwapSetup: saveAction failed.");
            closeDB();
            return RefusalCodes::INTERNAL;
        }
    }
    if (0 != step.release()) {
        LOGE("tryProcessSwapSetup: release failed.");
        closeDB();
        return RefusalCodes::INTERNAL;
    }
    closeDB();

    return 0;
}

int BSXModule::loadAcceptedOffer(OfferData &offer, SwapRequestInfo &request,
                                 const std::vector<unsigned char> &offer_id,
                                 const RequestId &request_id)
{
    std::vector<SwapRequestInfo> requests;
    if (offer_id.empty() || 0 != loadOffer(offer, offer_id) || !offer.m_chosen ||
        offer.m_request_id != request_id || 0 != getSwapRequestList(requests, &request_id) ||
        requests.empty() || requests[0].m_state != SwapRequestStates::ACCEPT_SENT) {
        return 1;
    }
    request = requests[0];
    return 0;
}

void BSXModule::rejectAcceptedOffer(const OfferData &offer)
{
    LOGW("Rejected accepted offer %s", hex_str(offer.m_offer_id).c_str());
    if (0 != setOfferRejected(offer.m_offer_id)) {
        LOGE("rejectAcceptedOffer: setOfferRejected failed.");
    }
    if (0 != setSwapRequestState(offer.m_request_id, SwapRequestStates::OFFER_RECEIVED)) {
        LOGE("rejectAcceptedOffer: setSwapRequestState failed.");
    }
}

// What the user accepted is exact: the rate bounds only decide which offers
// are worth showing.
static void offerAmounts(const OfferData &offer, const SwapRequestInfo &request, int64_t &pays,
                         int64_t &receives);

bool BSXModule::matchesAcceptedOffer(const SwapInfo &swap_info, const OfferData &offer,
                                     const SwapRequestInfo &request, int64_t dust,
                                     int64_t max_money, std::string &str_error)
{
    str_error.clear();
    if (swap_info.m_coin_from != offer.m_coin_from || swap_info.m_coin_to != offer.m_coin_to) {
        str_error = "coins";
    } else if (swap_info.m_lock_type != offer.m_lock_type ||
               swap_info.m_lock_time_1 != offer.m_lock_time_1 ||
               swap_info.m_lock_time_2 != offer.m_lock_time_2) {
        str_error = "lock terms";
    } else if (swap_info.m_fee_rate_from > offer.m_fee_rate_from ||
               swap_info.m_fee_rate_to > offer.m_fee_rate_to) {
        str_error = "fee rates above the offer's";
    } else if (offer.m_fee_rate_from - swap_info.m_fee_rate_from >= FEE_RATE_TOLERANCE ||
               offer.m_fee_rate_to - swap_info.m_fee_rate_to >= FEE_RATE_TOLERANCE) {
        // The rates go into the exit txs, so a lower one slows the follower's claims
        str_error = "fee rates below the offer's";
    } else if (offer.m_kind == OfferKinds::PRIVATE) {
        if (swap_info.m_amount_from != offer.m_amount_from ||
            swap_info.m_amount_to != offer.m_amount_to) {
            str_error = "amounts";
        }
    } else if (offer.m_amount_from <= 0 || swap_info.m_amount_from <= 0) {
        str_error = "amounts";
    } else {
        // The bid is sized from the request, not from the offer's own amounts,
        // so it is the rate that has to be the one accepted.  Rounding drift only.
        arith_uint256 paid = arith_uint256((uint64_t)swap_info.m_amount_to) *
                             arith_uint256((uint64_t)offer.m_amount_from);
        arith_uint256 quoted = arith_uint256((uint64_t)swap_info.m_amount_from) *
                               arith_uint256((uint64_t)offer.m_amount_to);
        arith_uint256 delta = paid > quoted ? paid - quoted : quoted - paid;
        int64_t allowed = std::max<int64_t>(20, swap_info.m_amount_to / 1000000);
        if (delta >
            arith_uint256((uint64_t)allowed) * arith_uint256((uint64_t)offer.m_amount_from) +
                arith_uint256((uint64_t)offer.m_amount_to)) {
            str_error = "rate";
        }
    }
    if (!str_error.empty()) {
        return false;
    }

    const bool leads = offer.m_coin_from == request.m_coin_from;
    const int64_t pays = leads ? swap_info.m_amount_from : swap_info.m_amount_to;
    const int64_t receives = leads ? swap_info.m_amount_to : swap_info.m_amount_from;
    int64_t offer_pays{0}, offer_receives{0};
    offerAmounts(offer, request, offer_pays, offer_receives);
    int64_t floor_to = request.m_min_amount_to;
    if (offer_receives < floor_to) {
        floor_to = offer_receives - std::max<int64_t>(20, offer_receives / 1000000);
    }
    std::string floor_error;
    if (!checkOfferFloor(pays, receives, request.m_amount_from, request.m_spend_all, floor_to, dust,
                         max_money, floor_error)) {
        str_error = "floor: " + floor_error;
        return false;
    }
    return true;
}

int BSXModule::checkAcceptedSwap(const SwapInfo &swap_info, std::string &str_error, bool recovering)
{
    OfferData offer;
    SwapRequestInfo request;
    if (0 != loadAcceptedOffer(offer, request, swap_info.m_offer_id, swap_info.m_request_id)) {
        str_error = "no accepted offer";
        return 1;
    }
    auto ci_request_to = ci(request.m_coin_to);
    if (!ci_request_to) {
        str_error = "unknown coin to";
        return 1;
    }
    int64_t dust_to{0};
    if (recovering) {
        dust_to = ci_request_to->dustThreshold();
    } else if (0 != swapAmountFloor(dust_to, request.m_coin_to)) {
        str_error = strprintf("No %s fee estimate yet", ci_request_to->coinTicker());
        return 2;
    }
    if (!matchesAcceptedOffer(swap_info, offer, request, dust_to, ci_request_to->MaxMoney(),
                              str_error)) {
        return 1;
    }
    return 0;
}

// A private offer's DLEAG binds the prover's role and the offer, as its secp256k1 key proof does;
// bsx's DLEAG binds nothing
static const unsigned char *dleagMsg32(unsigned char *msg32, const OfferData &offer,
                                       std::string_view role)
{
    if (offer.m_kind == OfferKinds::BRIDGED) {
        return nullptr;
    }
    std::vector<unsigned char> preimage(role.begin(), role.end());
    preimage.insert(preimage.end(), offer.m_offer_id.begin(), offer.m_offer_id.end());
    sha256(msg32, preimage.data(), preimage.size());
    return msg32;
}

int BSXModule::verifyViewKeySetup(SwapInfo &swap_info, const npb::SwapSetup &swap_offer,
                                  const OfferData &offer, std::string &str_error)
{
    auto ci_from = ci(swap_info.m_coin_from);
    auto ci_to = ci(swap_info.m_coin_to);
    const bool leads = swap_info.m_initiating;
    // A fund gate: the adaptor sigs encrypt to the secp256k1 keys, which must be the chain B keys'
    std::vector<unsigned char> &remote_a = leads ? swap_info.m_Kbf_a : swap_info.m_Kbl_a;
    std::vector<unsigned char> pk_ed25519, pk_kbv;
    unsigned char msg32[32];
    const char *role = leads ? "proof kbsf owned for swap" : "proof kbsl owned for swap";
    if (!ci_from || !ci_to || !ci_to->viewKeyChain() ||
        0 != ci_to->dleagPubkeys(remote_a, pk_ed25519, swap_offer.kbs_dleag,
                                 dleagMsg32(msg32, offer, role)) ||
        pk_ed25519 != (leads ? swap_info.m_Kbf : swap_info.m_Kbl)) {
        LOGE("verify participant chain b DLEAG failed.");
        return 1;
    }
    if (0 != ci_to->getPubkey(pk_kbv, swap_offer.kbv)) {
        LOGE("Participant chain b view key invalid.");
        return 1;
    }
    secure_bytes own;
    std::vector<unsigned char> pk_own;
    if (0 != getWalletlessSwapKey(own, pk_own, swap_info.m_coin_to,
                                  swapKeyPath(swap_info.m_created_at, swap_info.m_day_key_count,
                                              leads ? KeyTypes::KBSL : KeyTypes::KBSF)) ||
        pk_own != (leads ? swap_info.m_Kbl : swap_info.m_Kbf) ||
        0 != ci_from->getPubkey(leads ? swap_info.m_Kbl_a : swap_info.m_Kbf_a, own)) {
        LOGE("Own chain b key unavailable.");
        return 1;
    }
    std::vector<SwapFeeOutput> lock_b_fees;
    if (leads && 0 != lockBFeeOutputs(lock_b_fees, str_error, offer, swap_info.m_coin_to)) {
        LOGE("Lock tx b fees can't be checked: %s.", str_error.c_str());
        return 2;
    }
    return 0;
}

int BSXModule::processSwapSetup(const std::vector<unsigned char> &msg_id,
                                const std::vector<unsigned char> &data)
{
    std::vector<unsigned char> swap_id;
    int rv{RefusalCodes::MALFORMED};
    if (0 ==
        npb::payloadId(swap_id, npb::GLUE_SWAP_SETUP, msg_id, data.data() + 1, data.size() - 1)) {
        rv = tryProcessSwapSetup(swap_id, data);
    }
    // Left unacked, the glue sends it again; any ack ends its resends
    if (rv == ReturnTypes::RETRY) {
        const int64_t now = getTime();
        auto held = m_held_swap_setups.find(msg_id);
        if (held != m_held_swap_setups.end()) {
            held->second.m_retry_at = now + HELD_SWAP_SETUP_RETRY_SECONDS;
        } else if (m_held_swap_setups.size() < MAX_HELD_SWAP_SETUPS) {
            m_held_swap_setups.emplace(
                msg_id, HeldSwapSetup{data, now, now + HELD_SWAP_SETUP_RETRY_SECONDS});
        }
        return rv;
    }
    m_held_swap_setups.erase(msg_id);

    npb::Ack ack;
    ack.message_id = msg_id;
    if (rv == 0) {
        ack.code = AckCodes::RECEIVED;
    } else if (rv == ReturnTypes::DUPLICATE) {
        ack.code = AckCodes::DUPLICATE;
    } else {
        ack.code = AckCodes::ERROR;
        ack.error_code = rv;
    }
    if (0 != sendMessage(ack)) {
        LOGE("Failed to send Ack for message: %s", hex_str(msg_id).c_str());
    }
    return rv;
}

void BSXModule::retryHeldSwapSetups(int64_t now)
{
    std::vector<std::pair<std::vector<unsigned char>, std::vector<unsigned char>>> due;
    for (auto it = m_held_swap_setups.begin(); it != m_held_swap_setups.end();) {
        if (now - it->second.m_held_at > HELD_SWAP_SETUP_SECONDS) {
            it = m_held_swap_setups.erase(it);
            continue;
        }
        if (it->second.m_retry_at <= now) {
            due.emplace_back(it->first, it->second.m_data);
        }
        ++it;
    }
    for (const auto &[msg_id, data] : due) {
        try {
            processSwapSetup(msg_id, data);
        } catch (const std::exception &e) {
            LOGE("retryHeldSwapSetups: dropped swap setup %s: %s", hex_str(msg_id).c_str(),
                 e.what());
            m_held_swap_setups.erase(msg_id);
        }
    }
}

int BSXModule::tryProcessSwapLockSigs(const std::vector<unsigned char> &msg_id,
                                      const std::vector<unsigned char> &data)
{
    npb::SwapLockSigs lock_sigs;
    if (0 != lock_sigs.from_bytes(data.data() + 1, data.size() - 1)) {
        LOGE("processSwapLockSigs failed to decode SwapLockSigs");
        return RefusalCodes::MALFORMED;
    }
    if (lock_sigs.swap_id.size() != 28 || lock_sigs.lock_tx_a_refund_sig_f.empty() ||
        lock_sigs.lock_tx_a_refund_spend_otves_f.empty()) {
        LOGE("processSwapLockSigs: invalid SwapLockSigs");
        return RefusalCodes::MALFORMED;
    }
    if (0 != openDB()) {
        return RefusalCodes::INTERNAL;
    }
    SwapInfo swap_info;
    if (0 != loadSwapInfo(swap_info, lock_sigs.swap_id)) {
        LOGE("processSwapLockSigs: unknown swap %s", hex_str(lock_sigs.swap_id).c_str());
        closeDB();
        return RefusalCodes::UNKNOWN_SWAP;
    }
    if (!swap_info.m_lock_tx_refund_a_sig_f.empty()) {
        if (swap_info.m_lock_tx_refund_a_sig_f == lock_sigs.lock_tx_a_refund_sig_f) {
            if (swap_info.m_state == SwapStates::AWAITING_LOCK_SIGS &&
                0 != queueApplyLockSigs(swap_info.m_swap_id)) {
                closeDB();
                return ReturnTypes::RETRY;
            }
            closeDB();
            return ReturnTypes::DUPLICATE;
        }
        closeDB();
        LOGE("Swap %s already has lock sigs", hex_str(lock_sigs.swap_id).c_str());
        return RefusalCodes::SWAP_STATE;
    }
    if (swap_info.m_state != SwapStates::AWAITING_LOCK_SIGS) {
        LOGE("Swap %s received lock sigs in state %s", hex_str(lock_sigs.swap_id).c_str(),
             SwapStates::to_str(swap_info.m_state));
        closeDB();
        return RefusalCodes::SWAP_STATE;
    }
    auto ci_from = ci(swap_info.m_coin_from);
    if (!ci_from) {
        LOGE("processSwapLockSigs unknown coin from.");
        closeDB();
        return RefusalCodes::COIN_INACTIVE;
    }

    swap_info.m_lock_tx_refund_a_sig_f = lock_sigs.lock_tx_a_refund_sig_f;
    swap_info.m_lock_tx_refund_spend_a_otves_f = lock_sigs.lock_tx_a_refund_spend_otves_f;
    if (const int64_t at = lockSigsTime(msg_id, getTime()); at > 0) {
        swap_info.m_lock_sigs_at = at;
    }
    std::string str_error;
    if (0 != ci_from->verifySCLockRefundTx(swap_info, str_error) ||
        0 != ci_from->verifySCLockRefundSpendTx(swap_info, str_error)) {
        LOGE("Swap %s received invalid lock sigs: %s", hex_str(lock_sigs.swap_id).c_str(),
             str_error.c_str());
        std::string log_message = "Invalid lock sigs: " + str_error;
        logEvent(swap_info.m_swap_id, EventLogTypes::ERROR, log_message,
                 npb::MessageTypes::GLUE_SWAP_LOCK_SIGS);
        closeDB();
        return RefusalCodes::REFUND_SIGS;
    }

    std::vector<std::string> fields = {"lock_tx_refund_a_sig_f", "lock_tx_refund_spend_a_otves_f",
                                       "lock_sigs_at"};
    Savepoint step(*this, "lock_sigs");
    if (!step.isOpen() || 0 != updateSwapInfo(swap_info, &fields) ||
        0 != queueApplyLockSigs(swap_info.m_swap_id) || 0 != step.release()) {
        LOGE("processSwapLockSigs: storing the lock sigs failed");
        closeDB();
        return ReturnTypes::RETRY;
    }
    closeDB();
    return 0;
}

int BSXModule::queueApplyLockSigs(const std::vector<unsigned char> &swap_id)
{
    // Queued: the refund spend needs the wallet, which is called with no lock held.
    Action new_action = initSwapAction(swap_id, ActionTypes::APPLY_LOCK_SIGS);
    int64_t rowid;
    if (0 != saveAction(rowid, new_action)) {
        LOGE("queueApplyLockSigs: saveAction failed.");
        return 1;
    }
    return 0;
}

int64_t BSXModule::lockSigsTime(const std::vector<unsigned char> &msg_id, int64_t now)
{
    return msg_id.size() >= 8 ? std::min((int64_t)ReadBE64(msg_id.data()), now) : 0;
}

int BSXModule::processSwapLockSigs(const std::vector<unsigned char> &msg_id,
                                   const std::vector<unsigned char> &data)
{
    int rv = tryProcessSwapLockSigs(msg_id, data);
    if (rv == ReturnTypes::RETRY) {
        return rv;
    }

    npb::Ack ack;
    ack.message_id = msg_id;
    if (rv == 0) {
        ack.code = AckCodes::RECEIVED;
    } else if (rv == ReturnTypes::DUPLICATE) {
        ack.code = AckCodes::DUPLICATE;
    } else {
        ack.code = AckCodes::ERROR;
        ack.error_code = rv;
    }
    if (0 != sendMessage(ack)) {
        LOGE("Failed to send Ack for message: %s", hex_str(msg_id).c_str());
    }
    return rv;
}

template <typename T> static void readOfferTerms(OfferData &offer_data, const T &msg)
{
    offer_data.m_protocol_version = msg.protocol_version;
    offer_data.m_request_id = msg.swap_request_id;
    offer_data.m_coin_from = msg.coin_type_from;
    offer_data.m_coin_to = msg.coin_type_to;
    offer_data.m_amount_from = msg.amount_from;
    offer_data.m_amount_to = msg.amount_to;
    offer_data.m_lock_type = msg.lock_type;
    offer_data.m_lock_time_1 = msg.lock_time_1;
    offer_data.m_lock_time_2 = msg.lock_time_2;
    offer_data.m_fee_rate_from = msg.fee_rate_from;
    offer_data.m_fee_rate_to = msg.fee_rate_to;
    offer_data.m_expire_at = msg.expire_at;
    offer_data.m_fee_outputs = msg.fee_outputs;
    offer_data.m_core_token_fees = msg.core_token_fees;
    std::vector<npb::CoreTokenFee> token_fees;
    if (!msg.core_token_fees.empty() &&
        0 != npb::unpackCoreTokenFees(token_fees, msg.core_token_fees)) {
        LOGW("Offer: malformed CoreToken fees, not shown");
        offer_data.m_core_token_fees.clear();
    }
}

static int readPrivateOffer(OfferData &offer_data, npb::PrivateOffer &private_offer,
                            const std::vector<unsigned char> &data)
{
    if (0 != private_offer.from_bytes(data.data() + 1, data.size() - 1)) {
        LOGE("processOffer failed to decode PrivateOffer");
        return RefusalCodes::MALFORMED;
    }
    LOGI("Incoming private offer: %s for request: %s", hex_str(offer_data.m_offer_id).c_str(),
         hex_str(private_offer.swap_request_id).c_str());

    // The glue's score of the provider, on a bridged offer's offerer_reliability scale
    if (private_offer.provider_reliability < 0 || private_offer.provider_reliability > 100) {
        LOGE("processOffer bad provider reliability");
        return RefusalCodes::MALFORMED;
    }
    offer_data.m_kind = OfferKinds::PRIVATE;
    offer_data.m_offerer_reliability = private_offer.provider_reliability;
    readOfferTerms(offer_data, private_offer);
    return 0;
}

// basicswap's MessageNetworks ids
static const char *messageNetName(int message_net)
{
    switch (message_net) {
        case 1:
            return "smsg";
        case 2:
            return "simplex";
        case 3:
            return "nostr";
    }
    return nullptr;
}

static int readBridgedOffer(OfferData &offer_data, const std::vector<unsigned char> &data)
{
    npb::BridgedOffer bridged_offer;
    if (0 != bridged_offer.from_bytes(data.data() + 1, data.size() - 1)) {
        LOGE("processOffer failed to decode BridgedOffer");
        return RefusalCodes::MALFORMED;
    }
    LOGI("Incoming bridged offer: %s for request: %s, bsx offer: %s",
         hex_str(offer_data.m_offer_id).c_str(), hex_str(bridged_offer.swap_request_id).c_str(),
         hex_str(bridged_offer.bsx_offer_id).c_str());

    if (bridged_offer.bsx_offer_id.empty()) {
        LOGE("processOffer no bsx offer id");
        return RefusalCodes::MALFORMED;
    }
    // The server's word about the offerer, shown and never enforced - but a
    // server sending nonsense here is not one to take quotes from.
    if (bridged_offer.offerer_address.empty() || bridged_offer.offerer_address.size() > 128 ||
        bridged_offer.offerer_reliability < 0 || bridged_offer.offerer_reliability > 100) {
        LOGE("processOffer bad offerer fields");
        return RefusalCodes::MALFORMED;
    }
    offer_data.m_kind = OfferKinds::BRIDGED;
    offer_data.m_bsx_offer_id = bridged_offer.bsx_offer_id;
    offer_data.m_offerer_address.assign(bridged_offer.offerer_address.begin(),
                                        bridged_offer.offerer_address.end());
    offer_data.m_offerer_reliability = bridged_offer.offerer_reliability;
    offer_data.m_message_net =
        messageNetName(bridged_offer.message_net) ? bridged_offer.message_net : 0;
    readOfferTerms(offer_data, bridged_offer);
    return 0;
}

// What the offer gives in the request's coin_to and wants in its coin_from, in either orientation.
static void offerSides(const OfferData &offer, const SwapRequestInfo &request, int64_t &gives,
                       int64_t &wants)
{
    const bool leads = offer.m_coin_from == request.m_coin_from;
    gives = leads ? offer.m_amount_to : offer.m_amount_from;
    wants = leads ? offer.m_amount_from : offer.m_amount_to;
}

// A bridged bid spends the whole lease, at the offer's rate.
static void offerAmounts(const OfferData &offer, const SwapRequestInfo &request, int64_t &pays,
                         int64_t &receives)
{
    const bool leads = offer.m_coin_from == request.m_coin_from;
    pays = leads ? offer.m_amount_from : offer.m_amount_to;
    receives = leads ? offer.m_amount_to : offer.m_amount_from;
    if (offer.m_kind != OfferKinds::BRIDGED) {
        return;
    }
    pays = request.m_amount_from;
    int64_t gives{0}, wants{0};
    offerSides(offer, request, gives, wants);
    if (wants <= 0) {
        receives = 0;
        return;
    }
    const arith_uint256 sized = arith_uint256((uint64_t)request.m_amount_from) *
                                arith_uint256((uint64_t)gives) / arith_uint256((uint64_t)wants);
    receives = sized > arith_uint256((uint64_t)INT64_MAX) ? INT64_MAX : (int64_t)sized.GetLow64();
}

int BSXModule::seedKnownProviders()
{
    BSX_SCOPED_LOCK lock(m_mtx_db);
    if (0 != openDB()) {
        return 1;
    }
    const int rv = seedListedProviders(m_listed_providers);
    closeDB();
    return rv;
}

int BSXModule::checkProviderSig(const char *message, const std::vector<unsigned char> &key,
                                const std::vector<unsigned char> &context,
                                const std::vector<unsigned char> &sig)
{
    unsigned char hash[32];
    if (key.size() != 33 || sig.size() != 64 ||
        0 != npb::providerProofHash(hash, message, key, context)) {
        return 1;
    }
    return 0 == verifyCompact(hash, key.data(), sig.data()) ? 0 : 1;
}

int BSXModule::checkProviderOffer(OfferData &offer_data, const npb::PrivateOffer &offer)
{
    if (offer.provider_label.size() > npb::MAX_PROVIDER_LABEL_BYTES) {
        LOGE("processOffer: the provider label is over %d bytes",
             (int)npb::MAX_PROVIDER_LABEL_BYTES);
        return RefusalCodes::MALFORMED;
    }
    std::vector<unsigned char> context;
    if (0 != npb::providerOfferContext(context, offer) ||
        0 != checkProviderSig(npb::PROVIDER_OFFER_PROOF, offer.provider_key, context,
                              offer.provider_sig)) {
        LOGE("processOffer: offer %s fails its provider's signature",
             hex_str(offer_data.m_offer_id).c_str());
        return RefusalCodes::PROVIDER_SIGNATURE;
    }
    offer_data.m_provider_key = offer.provider_key;
    offer_data.m_provider_label = offer.provider_label;
    return 0;
}

void BSXModule::addProviderJson(nlohmann::json &j, const std::vector<unsigned char> &key,
                                bool label_changed)
{
    if (key.empty()) {
        return;
    }
    KnownProvider known;
    const bool found = 0 == loadKnownProvider(known, key);
    nlohmann::json warnings = nlohmann::json::array();
    bool held{false};
    if (!found || !known.m_listed) {
        warnings.push_back("unlisted");
        labelHeldByAnotherKey(held, known.m_label, key, found ? known.m_first_seen_at : getTime());
    }
    if (label_changed) {
        warnings.push_back("label_changed");
    }
    if (held) {
        warnings.push_back("label_held_by_another_key");
    }
    j["provider"] = {{"fingerprint", providerFingerprint(key)},
                     {"label", known.m_label},
                     {"listed", found && known.m_listed},
                     {"warnings", warnings}};
}

int BSXModule::readOffer(OfferData &offer_data, const std::vector<unsigned char> &msg_id,
                         const std::vector<unsigned char> &data, int64_t now)
{
    offer_data.m_offer_id = msg_id;
    npb::PrivateOffer private_offer;
    int rv = data[0] == npb::GLUE_PRIVATE_OFFER ? readPrivateOffer(offer_data, private_offer, data)
                                                : readBridgedOffer(offer_data, data);
    if (0 != rv) {
        return rv;
    }
    if (!private_offer.provider_key.empty() || !private_offer.provider_label.empty() ||
        !private_offer.provider_sig.empty()) {
        rv = checkProviderOffer(offer_data, private_offer);
        if (0 != rv) {
            return rv;
        }
    }
    if (offer_data.m_expire_at <= now) {
        LOGE("processOffer offer expired at %" PRId64, offer_data.m_expire_at);
        return RefusalCodes::EXPIRED;
    }
    if (offer_data.m_expire_at > now + m_settings.m_max_offer_valid_seconds) {
        LOGE("processOffer offer expiry too far out: %" PRId64, offer_data.m_expire_at);
        return RefusalCodes::BAD_EXPIRY;
    }
    if (offer_data.m_amount_from <= 0 || offer_data.m_amount_to <= 0) {
        LOGE("processOffer invalid amounts");
        return RefusalCodes::AMOUNTS;
    }
    return 0;
}

int BSXModule::tryProcessOffer(const std::vector<unsigned char> &msg_id,
                               const std::vector<unsigned char> &data)
{
    OfferData offer_data;
    const int64_t now = getTime();
    int rv = readOffer(offer_data, msg_id, data, now);
    if (0 != rv) {
        return rv;
    }
    if (0 != openDB()) {
        return RefusalCodes::INTERNAL;
    }
    rv = checkAndSaveOffer(offer_data, now, false);
    closeDB();
    return rv;
}

int BSXModule::checkAndSaveOffer(OfferData &offer_data, int64_t now, bool recovering)
{
    const bool bridged = offer_data.m_kind == OfferKinds::BRIDGED;
    const std::string request_hex = hex_str(offer_data.m_request_id);
    {
        OfferData existing;
        if (0 == loadOffer(existing, offer_data.m_offer_id)) {
            LOGI("Ignoring duplicate offer: %s", hex_str(offer_data.m_offer_id).c_str());
            return ReturnTypes::DUPLICATE;
        }
    }

    std::vector<SwapRequestInfo> requests;
    if (0 != getSwapRequestList(requests, &offer_data.m_request_id) || requests.empty()) {
        LOGE("processOffer unknown request %s", request_hex.c_str());
        return RefusalCodes::UNKNOWN_REQUEST;
    }
    const SwapRequestInfo &request = requests[0];

    if (request.m_state != SwapRequestStates::SENT &&
        request.m_state != SwapRequestStates::OFFER_RECEIVED) {
        LOGE("processOffer request %s in state %s", request_hex.c_str(),
             SwapRequestStates::to_str(request.m_state));
        return RefusalCodes::REQUEST_ENDED;
    }
    if (request.m_expire_at <= now) {
        LOGE("processOffer request %s expired at %" PRId64, request_hex.c_str(),
             request.m_expire_at);
        return RefusalCodes::REQUEST_ENDED;
    }
    if (!recovering && offer_data.m_protocol_version != request.m_protocol_version) {
        LOGE("processOffer offer version %d differs from request %s's %d",
             offer_data.m_protocol_version, request_hex.c_str(), request.m_protocol_version);
        return RefusalCodes::PROTOCOL_VERSION;
    }
    // Checked here too, as a server before protocol 18 isn't told. Its own offers carry no
    // reputation, and no provider's key
    if (!recovering && (bridged || !offer_data.m_provider_key.empty()) &&
        offer_data.m_offerer_reliability < request.m_min_reputation) {
        LOGW("processOffer %s offer reputation %d under the request's %d",
             OfferKinds::to_str(offer_data.m_kind), offer_data.m_offerer_reliability,
             request.m_min_reputation);
        return RefusalCodes::REPUTATION;
    }
    if (!recovering && offer_data.m_lock_type == TxLockTypes::SEQUENCE_LOCK_TIME &&
        offer_data.m_lock_time_1 < request.m_min_lock_time) {
        LOGW("processOffer %s offer lock time %d under the request's %d",
             OfferKinds::to_str(offer_data.m_kind), offer_data.m_lock_time_1,
             request.m_min_lock_time);
        return RefusalCodes::LOCK_TERMS;
    }

    // A bridged offer mirrors the request unless what it buys cannot hold lock tx a: bsx then
    // reverses the bid, and the offer comes in the request's orientation with the app leading.
    const bool mirrors =
        offer_data.m_coin_from == request.m_coin_to && offer_data.m_coin_to == request.m_coin_from;
    const bool matches =
        offer_data.m_coin_from == request.m_coin_from && offer_data.m_coin_to == request.m_coin_to;
    const auto ci_bought = ci(request.m_coin_to);
    const bool reversed = matches && ci_bought && !ci_bought->canHoldLockA();
    const auto ci_sold = ci(request.m_coin_from);
    const bool app_follows = ci_sold && !ci_sold->canHoldLockA();
    if (bridged ? !(mirrors || reversed) : !(app_follows ? mirrors : matches)) {
        LOGE("processOffer %s offer coins do not fit request %s",
             OfferKinds::to_str(offer_data.m_kind), request_hex.c_str());
        return RefusalCodes::COINS;
    }
    const auto ci_offer_from = ci(offer_data.m_coin_from);
    if (!ci_offer_from) {
        LOGE("processOffer unknown coin from.");
        return RefusalCodes::COIN_INACTIVE;
    }
    if (!ci_offer_from->canHoldLockA()) {
        LOGE("processOffer %s cannot hold lock tx a", ci_offer_from->coinTicker());
        return RefusalCodes::COINS;
    }
    auto ci_request_to = ci(request.m_coin_to);
    if (!ci(offer_data.m_coin_to) || !ci_request_to) {
        LOGE("processOffer unknown coin to.");
        return RefusalCodes::COIN_INACTIVE;
    }

    int64_t pays{0}, receives{0};
    offerAmounts(offer_data, request, pays, receives);
    const int64_t floor_to = offerLimitFloor(pays, request.m_amount_from, request.m_min_amount_to,
                                             m_settings.m_offer_rate_worse_bps);
    int64_t dust_to{0};
    // Recovering, the floor leaves out today's fee estimate, which the accept settled then
    if (recovering) {
        dust_to = ci_request_to->dustThreshold();
    } else if (0 != swapAmountFloor(dust_to, request.m_coin_to)) {
        LOGE("processOffer no %s fee estimate yet", ci_request_to->coinTicker());
        return RefusalCodes::NO_FEE_ESTIMATE;
    }
    std::string str_error;
    if (!checkOfferFloor(pays, receives, request.m_amount_from, request.m_spend_all, floor_to,
                         dust_to, ci_request_to->MaxMoney(), str_error)) {
        LOGE("processOffer %s offer outside the request's bounds: %s",
             OfferKinds::to_str(offer_data.m_kind), str_error.c_str());
        return RefusalCodes::AMOUNTS;
    }
    if (offer_data.m_kind == OfferKinds::BRIDGED &&
        (offer_data.m_lock_type != TxLockTypes::SEQUENCE_LOCK_TIME ||
         !bridgedLockTimesFit(offer_data.m_lock_time_1, offer_data.m_lock_time_2))) {
        str_error =
            strprintf("bridged offer lock type %d, times %d, %d outside %d..%d",
                      offer_data.m_lock_type, offer_data.m_lock_time_1, offer_data.m_lock_time_2,
                      m_settings.m_min_lock_time_bridged, m_settings.m_max_lock_time_bridged);
        if (!m_settings.m_debug || m_settings.m_chain_type != ChainParams::REGTEST) {
            LOGE("processOffer %s", str_error.c_str());
            return RefusalCodes::LOCK_TERMS;
        }
        LOGW("processOffer %s", str_error.c_str());
    }
    // The setup refuses rates outside the bounds, so an offer carrying them is never shown
    if (!recovering) {
        auto ci_offer_from = ci(offer_data.m_coin_from);
        auto ci_offer_to = ci(offer_data.m_coin_to);
        if ((ci_offer_from &&
             !ci_offer_from->checkFeeRate(offer_data.m_fee_rate_from, now, str_error)) ||
            (ci_offer_to && !ci_offer_to->checkFeeRate(offer_data.m_fee_rate_to, now, str_error))) {
            if (!m_settings.m_debug || m_settings.m_chain_type != ChainParams::REGTEST) {
                LOGE("processOffer %s offer %s", OfferKinds::to_str(offer_data.m_kind),
                     str_error.c_str());
                return RefusalCodes::FEE_RATE;
            }
            LOGW("processOffer %s offer %s", OfferKinds::to_str(offer_data.m_kind),
                 str_error.c_str());
        }
    }
    // A spend-all request leaves nothing for a lock priced at any other rate. A bridged
    // lock is built at the request's rate whichever side leads, and the setup holds it there.
    if (request.m_spend_all) {
        const bool app_leads = offer_data.m_coin_from == request.m_coin_from;
        const int64_t app_fee_rate =
            app_leads ? offer_data.m_fee_rate_from : offer_data.m_fee_rate_to;
        if (!bridged && app_fee_rate != request.m_fee_rate_from) {
            LOGE("processOffer %s offer cannot fund spend-all request %s at its fee rate",
                 OfferKinds::to_str(offer_data.m_kind), request_hex.c_str());
            return RefusalCodes::FEE_RATE;
        }
    }

    if (bridged) {
        int64_t gives{0}, wants{0};
        offerSides(offer_data, request, gives, wants);
        arith_uint256 paid = arith_uint256((uint64_t)request.m_min_amount_to) *
                             arith_uint256((uint64_t)wants) * arith_uint256(10000);
        arith_uint256 wanted =
            arith_uint256((uint64_t)request.m_amount_from) * arith_uint256((uint64_t)gives);
        if (paid <
            wanted * arith_uint256((uint64_t)(10000 - m_settings.m_bridged_rate_better_bps))) {
            LOGE("processOffer rate too far above the request's: offering %" PRId64 " for %" PRId64
                 ", request %" PRId64 " for %" PRId64,
                 offer_data.m_amount_from, offer_data.m_amount_to, request.m_min_amount_to,
                 request.m_amount_from);
            return RefusalCodes::RATE;
        }
    }

    if (0 != checkOfferFees(offer_data, request, str_error)) {
        LOGE("processOffer %s offer fees refused: %s", OfferKinds::to_str(offer_data.m_kind),
             str_error.c_str());
        return RefusalCodes::FEES;
    }

    std::vector<OfferData> stored;
    if (0 != loadOffers(stored, offer_data.m_request_id)) {
        LOGE("processOffer loadOffers failed.");
        return RefusalCodes::INTERNAL;
    }
    if ((int)stored.size() >= m_settings.m_max_bridged_offers) {
        LOGE("processOffer request %s already holds %d offers", request_hex.c_str(),
             (int)stored.size());
        return RefusalCodes::TOO_MANY_OFFERS;
    }

    // Nothing unsigned outlives the request, so neither does its offer.
    offer_data.m_expire_at = std::min(offer_data.m_expire_at, request.m_expire_at);
    offer_data.m_received_at = now;

    if (!offer_data.m_provider_key.empty()) {
        KnownProvider known;
        const int found = loadKnownProvider(known, offer_data.m_provider_key);
        if ((0 != found && 2 != found) ||
            0 != noteProvider(offer_data.m_provider_key, offer_data.m_provider_label, now)) {
            LOGE("processOffer noteProvider failed.");
            return RefusalCodes::INTERNAL;
        }
        offer_data.m_provider_label_changed =
            0 == found && known.m_label != offer_data.m_provider_label;
    }
    if (0 != saveOffer(offer_data)) {
        LOGE("processOffer saveOffer failed.");
        return RefusalCodes::INTERNAL;
    }
    if (request.m_state == SwapRequestStates::SENT &&
        0 != setSwapRequestState(offer_data.m_request_id, SwapRequestStates::OFFER_RECEIVED)) {
        LOGE("processOffer setSwapRequestState failed.");
        return RefusalCodes::INTERNAL;
    }
    // Also what tells the app: every logged event notifies it, and the request
    // page has nothing else to react to before a swap exists.
    logEvent(offer_data.m_offer_id, bridged ? EventLogTypes::BRIDGED_OFFER_RECEIVED
                                            : EventLogTypes::PRIVATE_OFFER_RECEIVED);
    return 0;
}

int BSXModule::processOffer(const std::vector<unsigned char> &msg_id,
                            const std::vector<unsigned char> &data)
{
    std::vector<unsigned char> offer_id;
    int rv{RefusalCodes::MALFORMED};
    if (0 == npb::payloadId(offer_id, data[0], msg_id, data.data() + 1, data.size() - 1)) {
        rv = tryProcessOffer(offer_id, data);
    }

    npb::Ack ack;
    ack.message_id = msg_id;
    if (rv == 0) {
        ack.code = AckCodes::RECEIVED;
    } else if (rv == ReturnTypes::DUPLICATE) {
        ack.code = AckCodes::DUPLICATE;
    } else {
        ack.code = AckCodes::ERROR;
        ack.error_code = rv;
    }
    if (0 != sendMessage(ack)) {
        LOGE("Failed to send Ack for message: %s", hex_str(msg_id).c_str());
    }
    return rv;
}

int BSXModule::processSwapRelease(const std::vector<unsigned char> &msg_id,
                                  const std::vector<unsigned char> &data)
{

    npb::SwapRelease swap_release;
    int rv = swap_release.from_bytes(data.data() + 1, data.size() - 1);
    if (rv != 0) {
        LOGE("BSXModule::processSwapRelease failed to decode SwapRelease");
        return 4;
    }

    SwapInfo swap_info;
    openDB();
    rv = loadSwapInfo(swap_info, swap_release.swap_id);
    if (0 != rv) {
        LOGE("loadSwapInfo failed.");
        closeDB();
        return 1;
    }

    if (!swap_info.m_participating) {
        LOGE("Swap %s received swap release with invalid role",
             hex_str(swap_release.swap_id).c_str());
        closeDB();
        return 1;
    }
    if (!swap_info.m_lock_tx_spend_a_otves_l.empty() &&
        swap_info.m_lock_tx_spend_a_otves_l == swap_release.lock_tx_a_spend_otves_l) {
        LOGD("Swap release received again for %s", hex_str(swap_release.swap_id).c_str());
        closeDB();
        npb::Ack ack;
        ack.message_id = msg_id;
        ack.code = AckCodes::DUPLICATE;
        if (0 != sendMessage(ack)) {
            LOGE("Failed to send Ack for message: %s", hex_str(msg_id).c_str());
        }
        return ReturnTypes::DUPLICATE;
    }
    if (swap_info.m_state != SwapStates::SCRIPT_COIN_LOCKED &&
        swap_info.m_state != SwapStates::NOSCRIPT_COIN_LOCKED) {
        LOGE("Swap %s received swap release in state %s", hex_str(swap_release.swap_id).c_str(),
             SwapStates::to_str(swap_info.m_state));
        closeDB();
        return 1;
    }
    auto ci_from = ci(swap_info.m_coin_from);
    if (!ci_from) {
        LOGE("processSwapRelease unknown coin from.");
        closeDB();
        return 5;
    }
    LOGD("Swap release received for %s", hex_str(swap_release.swap_id).c_str());

    if (0 != verifySwapRelease(swap_info, swap_release)) {
        closeDB();
        return 1;
    }
    swap_info.m_lock_tx_spend_a_otves_l = swap_release.lock_tx_a_spend_otves_l;
    if (0 != releaseSwapLockA(swap_info)) {
        closeDB();
        return 1;
    }
    closeDB();
    npb::Ack ack;
    ack.message_id = msg_id;
    ack.code = AckCodes::RECEIVED;
    if (0 != sendMessage(ack)) {
        LOGE("Failed to send Ack for message: %s", hex_str(msg_id).c_str());
    }
    return 0;
}

int BSXModule::verifySwapRelease(const SwapInfo &swap_info, const npb::SwapRelease &swap_release)
{
    auto ci_from = ci(swap_info.m_coin_from);
    if (!ci_from || swap_info.m_Kal.size() != 33 || swap_info.m_Kbf_a.size() != 33) {
        LOGE("Swap %s has invalid pubkey sizes", hex_str(swap_release.swap_id).c_str());
        return 1;
    }
    if (0 != ci_from->verifyTxOtVES(swap_info.m_lock_spend_tx_a,
                                    swap_release.lock_tx_a_spend_otves_l, swap_info.m_Kal.data(),
                                    swap_info.m_Kbf_a.data(), 0, swap_info.m_lock_tx_a_script,
                                    swap_info.m_amount_from)) {
        LOGE("Swap %s received an unverifiable swap release esig",
             hex_str(swap_release.swap_id).c_str());
        return 1;
    }
    return 0;
}

int BSXModule::releaseSwapLockA(SwapInfo &swap_info)
{
    std::string str_error;
    auto ci_from = ci(swap_info.m_coin_from);
    if (!ci_from) {
        return 5;
    }
    // A failure below leaves the swap active on purpose: setSwapError queues
    // DEACTIVATE_SWAP, which drops every watch and action, and ERROR is never
    // reactivated - so on a swap that has already locked chain b that is the
    // difference between recovering those coins and abandoning them.
    std::vector<unsigned char> key_id_af(20);
    secure_bytes kaf, kbf;
    if (0 != get_pubkeyid(key_id_af.data(), swap_info.m_Kaf.data()) ||
        0 != getSigningKey(kaf, swap_info.m_coin_from, key_id_af)) {
        str_error = "Failed to load key kaf";
        LOGE("processSwapRelease: %s", str_error.c_str());
        logEvent(swap_info.m_swap_id, EventLogTypes::ERROR, str_error);
        return 1;
    }
    if (0 != getKbsf(kbf, swap_info)) {
        str_error = "Failed to load key kbf";
        LOGE("processSwapRelease: %s", str_error.c_str());
        logEvent(swap_info.m_swap_id, EventLogTypes::ERROR, str_error);
        return 1;
    }

    SwapTx stx_spend_a;
    stx_spend_a.m_swap_id = swap_info.m_swap_id;
    stx_spend_a.m_coin_type = swap_info.m_coin_from;
    stx_spend_a.m_tx_type = TxTypes::A_LOCK_SPEND;
    stx_spend_a.m_state = TxStates::CREATED;

    int rv = ci_from->setSCLockSpendTxSig(stx_spend_a, swap_info, kaf, kbf, str_error);
    if (rv != 0) {
        std::string event_text = "setSCLockSpendTxSig failed: " + str_error;
        LOGE("processSwapRelease: %s", event_text.c_str());
        logEvent(swap_info.m_swap_id, EventLogTypes::ERROR, event_text);
        return 1;
    }

    Savepoint step(*this, "swap_step");
    if (!step.isOpen()) {
        LOGE("processSwapRelease: savepoint failed.");
        return 1;
    }
    int64_t rowid;
    if (0 != saveSwapTx(rowid, stx_spend_a)) {
        step.rollback();
        str_error = "Failed to save lock tx a spend tx to db";
        LOGE("processSwapRelease: %s", str_error.c_str());
        logEvent(swap_info.m_swap_id, EventLogTypes::ERROR, str_error);
        return 1;
    }

    setSwapState(swap_info, SwapStates::SCRIPT_COIN_LOCK_RELEASED);
    std::vector<std::string> fields = {"state", "lock_tx_spend_a_otves_l"};
    if (0 != updateSwapInfo(swap_info, &fields)) {
        LOGE("updateSwapInfo failed");
        return 1;
    }

    Action new_action = initSwapAction(swap_info.m_swap_id, ActionTypes::SEND_LOCK_TXA_SPEND_TX);
    rv = saveAction(rowid, new_action);
    if (0 != rv) {
        step.rollback();
        str_error = "saveAction failed";
        LOGE("processSwapRelease: %s", str_error.c_str());
        logEvent(swap_info.m_swap_id, EventLogTypes::ERROR, str_error);
        return 1;
    }
    if (0 != step.release()) {
        LOGE("processSwapRelease: release failed.");
        return 1;
    }
    return 0;
}

int BSXModule::processBlockHeader(const std::vector<unsigned char> &msg_id,
                                  const std::vector<unsigned char> &data)
{
    npb::BlockHeader block_header_msg;
    int rv = block_header_msg.from_bytes(data.data() + 1, data.size() - 1);
    if (rv != 0) {
        LOGE("processBlockHeader: Failed to decode BlockHeader");
        return 4;
    }

    auto block_ci = ci(block_header_msg.coin_type);
    if (!block_ci) {
        LOGE("processBlockHeader: Unknown coin type");
        return 1;
    }

    auto block_header = block_ci->getBlockHeader();
    if (!block_header) {
        LOGE("processBlockHeader: %s has no block headers", block_ci->coinTicker());
        return 1;
    }
    if (0 >= block_header->from_bytes(block_header_msg.block_header.data(),
                                      block_header_msg.block_header.size())) {
        LOGE("processBlockHeader: %s - Failed to decode block header", block_ci->coinTicker());
        return 1;
    }

    // Use blockhash from data received to clear request, newBlockHeader might fail
    uint256 iblock_hash;
    block_header->getBlockHash(iblock_hash);
    std::vector<unsigned char> block_hash(32);
    memcpy_reverse(block_hash.data(), iblock_hash.data(), 32);

    LOGD("processBlockHeader received %d %s", block_header_msg.block_height,
         hex_str(block_hash).c_str());
    size_t num_erased = m_headers_requested.erase(block_hash);
    if (num_erased < 1) {
        LOGW("processBlockHeader: Failed to erase requested header %s",
             hex_str(block_hash).c_str());
    }

    block_ci->assertDbLockHeld();
    auto cblockindex = block_ci->newBlockHeader(block_header_msg.block_height, block_header);
    if (!cblockindex) {
        LOGW("processBlockHeader newBlockHeader failed");
    }

    return 0;
}

int BSXModule::requestSwap(SwapOptions &swap_options, SwapRequestReturn &srr)
{
    LOGI("requestSwap %d -> %d", swap_options.m_coin_from, swap_options.m_coin_to);
    srr.m_str_error = "";

    int rv;
    npb::SwapRequest sr;
    std::shared_ptr<CoinInterface> ci_from, ci_to;
    std::vector<unsigned char> script_to;

    // Before the locks: a view-key floor waits on the chain, which a scan holds for seconds
    std::string floor_error;
    const bool below_floor = 0 != checkViewKeyFloor(floor_error, swap_options.m_coin_from,
                                                    swap_options.m_amount_from, "amount_from") ||
                             0 != checkViewKeyFloor(floor_error, swap_options.m_coin_to,
                                                    swap_options.m_amount_to, "min_amount_to");
    const bool handshaken = handshakeReady(10000);
    {
        BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
        if (!m_bridge->isConnected()) {
            srr.m_str_error = "Not connected to server";
            LOGE("requestSwap - %s.", srr.m_str_error.c_str());
            return 1;
        }
        if (!handshaken) {
            srr.m_str_error = "Server handshake pending";
            LOGE("requestSwap - %s.", srr.m_str_error.c_str());
            return 1;
        }

        ci_from = ci(swap_options.m_coin_from);
        if (!ci_from) {
            srr.m_str_error = "Invalid coin type from";
            LOGE("requestSwap - %s.", srr.m_str_error.c_str());
            return 1;
        }
        ci_to = ci(swap_options.m_coin_to);
        if (!ci_to) {
            srr.m_str_error = "Invalid coin type to";
            LOGE("requestSwap - %s.", srr.m_str_error.c_str());
            return 1;
        }
        if (!ci_from->m_bridge_supported || !ci_to->m_bridge_supported) {
            srr.m_str_error = "Coin is not supported by the bridge";
            LOGE("requestSwap - %s.", srr.m_str_error.c_str());
            return 1;
        }
        if (below_floor) {
            srr.m_str_error = floor_error;
            LOGE("requestSwap - %s.", srr.m_str_error.c_str());
            return 1;
        }
        if (!npb::validReferrer(swap_options.m_referrer)) {
            srr.m_str_error = "Invalid referrer";
            LOGE("requestSwap - %s.", srr.m_str_error.c_str());
            return 1;
        }
        if (!validOfferLimits(swap_options.m_min_reputation, swap_options.m_min_lock_time)) {
            srr.m_str_error = "Invalid min_reputation or min_lock_time";
            LOGE("requestSwap - %s.", srr.m_str_error.c_str());
            return 1;
        }

        if (0 != ci_to->getScriptForAddress(script_to, swap_options.m_address_to)) {
            srr.m_str_error = "getScriptForAddress failed";
            LOGE("requestSwap - %s.", srr.m_str_error.c_str());
            return 1;
        }

        sr.protocol_version = connectionProtocolVersion();
        sr.coin_type_from = swap_options.m_coin_from;
        sr.coin_type_to = swap_options.m_coin_to;
        sr.amount_from = swap_options.m_amount_from;
        sr.min_amount_to = swap_options.m_amount_to;
        sr.spend_all = swap_options.m_spend_all;
        sr.fee_rate_from = swap_options.m_fee_rate_from;
        if (sr.protocol_version >= npb::PROTOCOL_REFERRER) {
            sr.referrer = swap_options.m_referrer;
        }
        if (sr.protocol_version >= npb::PROTOCOL_OFFER_LIMITS) {
            sr.min_reputation = swap_options.m_min_reputation;
            sr.min_lock_time = swap_options.m_min_lock_time;
        }
    }

    const int64_t created_at = getTime();
    sr.expire_at = created_at + m_settings.m_swap_request_valid_seconds;

    std::vector<unsigned char> change_dest;
    if (!swap_options.m_change_address.empty()) {
        // A pubkey hash where the coin rebuilds the script from it, else the script itself
        std::vector<unsigned char> change_script;
        if (0 != ci_from->getScriptForAddress(change_script, swap_options.m_change_address)) {
            srr.m_str_error = "Invalid change_address";
            LOGE("requestSwap - %s.", srr.m_str_error.c_str());
            return 1;
        }
        if (0 != ci_from->getPubkeyHashFromScript(change_dest, change_script)) {
            change_dest = change_script;
        }
    }

    const bool view_key = ci_from->viewKeyChain();
    int64_t amount_total = 0;
    std::vector<SwapInput> proof_inputs;
    // Every input given: lock tx a pays its fees from them, so amount_from alone can fall short
    for (const auto &si : swap_options.m_outputs_from) {
        amount_total += si.m_output->value();
        si.m_outpoint->to_bytes(sr.utxos, true);
        proof_inputs.push_back(si);
    }
    if (!view_key && amount_total < swap_options.m_amount_from) {
        srr.m_str_error = "Not enough funds";
        LOGW("requestSwap - %s.", srr.m_str_error.c_str());
        return 2;
    }

    if (view_key) {
        std::string prove_error;
        if (0 != proveViewKeyRequest(sr, swap_options, prove_error)) {
            srr.m_str_error = "Failed to make the reserve proof";
            LOGE("requestSwap - %s: %s.", srr.m_str_error.c_str(), prove_error.c_str());
            return 1;
        }
    } else {
        // Unlocked until the proof is signed: the wallets take m_mtx_db, a host wallet calls js.
        unsigned char commitment[32];
        std::vector<unsigned char> app_pkh;
        std::map<int, SwapInput> prevouts;
        for (size_t i = 0; i < proof_inputs.size(); i++) {
            prevouts[i] = proof_inputs[i];
        }
        auto w = wallet(swap_options.m_coin_from);
        std::string sign_error;
        if (0 != getIdentityPkh(app_pkh) ||
            0 != sr.ownershipCommitment(commitment, m_settings.m_bridge_pubkey, app_pkh) ||
            0 != ci_from->createOwnershipProofTx(sr.ownership_proof, proof_inputs, commitment) ||
            !w || 0 != w->signTx(sr.ownership_proof, prevouts, sign_error)) {
            srr.m_str_error = "Failed to sign the ownership proof";
            LOGE("requestSwap - %s: %s.", srr.m_str_error.c_str(), sign_error.c_str());
            return 1;
        }
    }

    BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);

    bsx::smsg::EncryptOptions encrypt_options;
    encrypt_options.timestamp = created_at;
    encrypt_options.difficulty_target = 0x2100ffff;
    std::vector<unsigned char> vec_message, smsg_msg;
    vec_message.push_back(sr.messageType());
    sr.to_bytes(vec_message, true);
    rv = smsg::encrypt(smsg_msg, identityKey(), m_settings.m_bridge_pubkey, vec_message, this,
                       &encrypt_options);
    if (rv != 0) {
        srr.m_str_error = "sendMessage failed to encrypt message";
        LOGE("requestSwap - %s.", srr.m_str_error.c_str());
        return rv;
    }

    unsigned char smsg_id[smsg::SMSG_ID_LEN];
    int64_t smsg_timestamp{0};
    if (0 != smsg::getID(smsg_id, smsg_msg.data(), smsg_msg.size()) ||
        0 != smsg::getTimestamp(smsg_timestamp, smsg_msg.data(), smsg_msg.size())) {
        srr.m_str_error = "requestSwap failed to read the encrypted message";
        LOGE("requestSwap - %s.", srr.m_str_error.c_str());
        return 1;
    }
    std::vector<unsigned char> request_id;
    if (0 != npb::payloadId(request_id, npb::GLUE_SWAP_REQUEST,
                            std::vector<unsigned char>(smsg_id, smsg_id + 28),
                            vec_message.data() + 1, vec_message.size() - 1)) {
        srr.m_str_error = "requestSwap failed to derive the request id";
        LOGE("requestSwap - %s.", srr.m_str_error.c_str());
        return 1;
    }
    memcpy(srr.m_request_id, request_id.data(), 28);

    db::SwapRequestData swap_request_data;
    swap_request_data.m_protocol_version = sr.protocol_version;
    swap_request_data.m_created_at = smsg_timestamp;
    swap_request_data.m_request_id = request_id.data();
    swap_request_data.m_state = SwapRequestStates::SENT;
    swap_request_data.m_script_to = script_to;
    swap_request_data.m_change_script = change_dest;
    swap_request_data.m_min_reputation = swap_options.m_min_reputation;
    swap_request_data.m_min_lock_time = swap_options.m_min_lock_time;

    openDB();
    std::vector<SwapRequestInfo> stored;
    if (0 != getSwapRequestList(stored, &request_id)) {
        srr.m_str_error = "requestSwap failed to look up the request";
        LOGE("requestSwap - %s.", srr.m_str_error.c_str());
        closeDB();
        return 1;
    }
    if (!stored.empty()) {
        // The same request retried within the second has the same id
        LOGW("requestSwap - request %s is already stored, not sending it again.",
             hex_str(request_id).c_str());
        closeDB();
        return 0;
    }
    int64_t req_rowid{0};
    rv = saveSwapRequest(req_rowid, swap_request_data, sr, proof_inputs);
    if (rv) {
        srr.m_str_error = "saveSwapRequest failed";
        LOGE("requestSwap - %s.", srr.m_str_error.c_str());
    } else {
        logSentMessage(request_id, npb::MessageTypes::GLUE_SWAP_REQUEST,
                       std::vector<unsigned char>(smsg_id, smsg_id + sizeof(smsg_id)));
    }

    closeDB();

    if (rv == 0) {
        LOGD("Sending swap request %s", hex_str(request_id).c_str());
        if (0 != m_bridge->send(smsg_msg)) {
            srr.m_str_error = "Failed to send the swap request";
            LOGE("requestSwap - %s.", srr.m_str_error.c_str());
            if (0 == openDB()) {
                setSwapRequestState(request_id, SwapRequestStates::EXPIRED);
                closeDB();
            }
            return 1;
        }
    }

    return rv;
}

static std::shared_ptr<OutPoint> depositOutpoint(const CoinInterface &c_i, const DepositUtxo &utxo);

int BSXModule::selectWalletInputs(std::vector<WalletOutput> &chosen, std::string &str_error,
                                  int coin_type, int coin_to, int64_t amount)
{
    chosen.clear();
    auto c_i = ci(coin_type);
    if (!c_i) {
        str_error = "Unknown coin";
        return 1;
    }
    const int64_t fee_rate = c_i->m_est_fee_rate;
    if (fee_rate <= 0) {
        str_error = strprintf("No %s fee estimate yet", c_i->coinTicker());
        return 1;
    }
    std::vector<SwapFeeOutput> fee_outputs;
    std::vector<WalletOutput> spendable;
    {
        BSX_SCOPED_LOCK lock(m_mtx_db);
        if (0 != openDB()) {
            str_error = "Unable to open the database";
            return 1;
        }
        const bool loaded = 0 == getSwapFeeOutputs(fee_outputs, coin_type, coin_to, amount) &&
                            0 == loadSpendableWalletOutputs(spendable, coin_type);
        closeDB();
        if (!loaded) {
            str_error = "Unable to read the swap fees or the wallet's outputs";
            return 1;
        }
    }
    // Confirmed only: the counterparty's bridge looks each input up on its own node
    std::erase_if(spendable, [](const WalletOutput &output) {
        return output.m_state != WalletOutputStates::CONFIRMED;
    });
    std::stable_sort(spendable.begin(), spendable.end(),
                     [](const WalletOutput &a, const WalletOutput &b) {
                         return a.m_txout_value > b.m_txout_value;
                     });
    int64_t needed = amount;
    for (const auto &fee_output : fee_outputs) {
        needed += fee_output.m_value;
    }
    int64_t total{0};
    // The change is sized as a wallet output: every wallet script is one type
    const std::vector<unsigned char> change_script =
        spendable.empty() ? std::vector<unsigned char>() : spendable[0].m_txout_script;
    for (size_t k = 1; k <= spendable.size(); ++k) {
        total += spendable[k - 1].m_txout_value;
        int64_t lock_fee{0};
        if (0 != depositLockFee(lock_fee, coin_type, fee_outputs, k, fee_rate, &change_script)) {
            str_error = "Unable to size lock tx a";
            return 1;
        }
        if (total >= needed + lock_fee) {
            chosen.assign(spendable.begin(), spendable.begin() + k);
            return 0;
        }
    }
    str_error = strprintf("Insufficient funds: %s %s confirmed", c_i->formatAmount(total),
                          c_i->coinTicker());
    return 2;
}

int BSXModule::requestWalletSwap(SwapOptions &swap_options, SwapRequestReturn &srr)
{
    const int coin_type = swap_options.m_coin_from;
    auto account = std::dynamic_pointer_cast<AccountWallet>(wallet(coin_type));
    auto c_i = account ? ci(coin_type) : nullptr;
    if (!c_i) {
        srr.m_str_error = strprintf("No account wallet for %s", Coins::to_str(coin_type));
        return 1;
    }
    // Before the change key is taken: a request refused here would leave it unused
    if (!m_bridge->isConnected()) {
        srr.m_str_error = "Not connected to server";
        return 1;
    }
    std::vector<WalletOutput> spendable;
    const int selected = selectWalletInputs(spendable, srr.m_str_error, coin_type,
                                            swap_options.m_coin_to, swap_options.m_amount_from);
    if (selected != 0) {
        return selected;
    }

    // Held under a placeholder until requestSwap names the request, so no send takes them meanwhile
    std::vector<unsigned char> placeholder(28);
    if (0 != get_strong_random_bytes(placeholder.data(), placeholder.size())) {
        srr.m_str_error = "No strong random bytes";
        return 1;
    }
    {
        BSX_SCOPED_LOCK lock(m_mtx_db);
        if (0 != openDB()) {
            srr.m_str_error = "Unable to open the database";
            return 1;
        }
        std::vector<WalletOutput> still_spendable;
        const bool loaded = 0 == loadSpendableWalletOutputs(still_spendable, coin_type);
        const bool unheld =
            loaded &&
            std::all_of(spendable.begin(), spendable.end(), [&](const WalletOutput &chosen) {
                return std::any_of(still_spendable.begin(), still_spendable.end(),
                                   [&](const WalletOutput &output) {
                                       return output.m_txid == chosen.m_txid &&
                                              output.m_txout_n == chosen.m_txout_n;
                                   });
            });
        std::vector<WalletHold> holds;
        for (const auto &output : spendable) {
            holds.push_back({.m_coin_type = coin_type,
                             .m_txid = output.m_txid,
                             .m_txout_n = output.m_txout_n,
                             .m_held_for = placeholder,
                             .m_held_at = getTime(),
                             .m_held_for_type = WalletHoldTypes::REQUEST});
        }
        const bool held = unheld && 0 == saveWalletHolds(holds);
        closeDB();
        if (!held) {
            srr.m_str_error = unheld ? "Unable to hold the wallet's outputs"
                                     : "The wallet's outputs changed, try again";
            return 1;
        }
    }

    std::vector<unsigned char> change_script;
    std::string change_address;
    const bool changed = 0 == account->getChangeScript(change_script) &&
                         0 == c_i->getAddressForScript(change_address, change_script);
    swap_options.m_outputs_from.clear();
    for (const auto &output : spendable) {
        SwapInput input;
        DepositUtxo utxo;
        utxo.m_txid = output.m_txid;
        utxo.m_vout = (uint32_t)output.m_txout_n;
        input.m_outpoint = depositOutpoint(*c_i, utxo);
        input.m_output = c_i->getOutput();
        if (!input.m_outpoint) {
            break;
        }
        input.m_output->setValue(output.m_txout_value);
        *input.m_output->script() = output.m_txout_script;
        swap_options.m_outputs_from.push_back(std::move(input));
    }
    swap_options.m_change_address = change_address;
    swap_options.m_spend_all = false;
    int rv = changed && swap_options.m_outputs_from.size() == spendable.size()
                 ? requestSwap(swap_options, srr)
                 : 1;
    if (rv != 0 && srr.m_str_error.empty()) {
        srr.m_str_error =
            changed ? "Unable to build the request's inputs" : "Unable to derive a change address";
    }

    BSX_SCOPED_LOCK lock(m_mtx_db);
    if (0 != openDB()) {
        LOGE("requestWalletSwap: the %s holds stay under their placeholder", c_i->coinTicker());
        return rv != 0 ? rv : 1;
    }
    int released{0};
    const std::vector<unsigned char> request_id(srr.m_request_id, srr.m_request_id + 28);
    if (rv == 0 ? 0 != rekeyWalletHolds(coin_type, placeholder, request_id)
                : 0 != releaseWalletHolds(released, coin_type, placeholder)) {
        LOGE("requestWalletSwap: the %s holds stay under their placeholder", c_i->coinTicker());
    }
    closeDB();
    return rv;
}

int BSXModule::signSwapSetup(nlohmann::json &ai, const std::vector<unsigned char> &swap_id,
                             const SignReplay *replay)
{
    LOGD("BSXModule::signSwapSetup %s", hex_str(swap_id).c_str());
    // Before anything is committed: an accept the server cannot receive would
    // still put lock tx a on chain, for a counterparty that never hears of it.
    if (!replay && !handshakeReady(10000)) {
        ai["error"] = "Server handshake pending";
        return 1;
    }
    if (replay && replay->m_sign.swap_id != swap_id) {
        ai["error"] = "The sent sign names another swap";
        return 1;
    }
    BSX_SCOPED_LOCK accept_lock(m_mtx_accept);

    int rv{0};
    std::string str_error;
    SwapInfo swap_info;
    int64_t sign_by{0};
    std::shared_ptr<CoinInterface> ci_from, ci_to;
    {
        BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
        if (0 != openDB()) {
            return 1;
        }
        rv = loadSwapInfo(swap_info, swap_id);
        if (0 != rv) {
            LOGE("loadSwapInfo failed.");
            closeDB();
            return 1;
        }

        if (swap_info.m_state != SwapStates::RECEIVED) {
            ai["error"] = "Invalid swap state to accept";
            closeDB();
            return 1;
        }
        if (swap_info.m_expire_at <= (replay ? replay->m_at : getTime())) {
            ai["error"] = "The offer has expired";
            closeDB();
            return 1;
        }

        // RECEIVED is a stored state, so the swap is held to its offer again where it commits.
        rv = checkAcceptedSwap(swap_info, str_error, replay != nullptr);
        if (rv == 2) {
            ai["error"] = str_error;
            closeDB();
            return 1;
        }
        if (0 != rv) {
            LOGE("BSXModule::signSwapSetup %s does not match the accepted offer: %s",
                 hex_str(swap_id).c_str(), str_error.c_str());
            std::string log_message =
                strprintf("Does not match the accepted offer: %s", str_error.c_str());
            if (0 != setSwapState(swap_info, SwapStates::REJECTED)) {
                LOGE("setSwapState failed: %s", hex_str(swap_id).c_str());
            }
            logEvent(swap_id, EventLogTypes::ERROR, log_message,
                     npb::MessageTypes::GLUE_SWAP_SETUP);
            ai["error"] = "The swap does not match the accepted offer";
            closeDB();
            return 1;
        }

        // Unsigned, the swap ends with its request
        db::SwapRequestData request;
        std::vector<std::string> request_fields = {"expire_at"};
        if (0 != loadSwapRequest(request, swap_info.m_request_id, &request_fields)) {
            LOGE("loadSwapRequest failed.");
            closeDB();
            return 1;
        }
        sign_by = std::min<int64_t>(swap_info.m_expire_at, request.m_expire_at);
        if (request.m_expire_at <= (replay ? replay->m_at : getTime())) {
            ai["error"] = "The offer has expired";
            closeDB();
            return 1;
        }

        ci_from = ci(swap_info.m_coin_from);
        ci_to = ci(swap_info.m_coin_to);
        if (!ci_from) {
            LOGE("BSXModule::signSwapSetup unknown coin from.");
            closeDB();
            return 5;
        }
        if (!ci_to) {
            LOGE("BSXModule::signSwapSetup unknown coin to.");
            closeDB();
            return 6;
        }
        std::vector<SwapFeeOutput> spend_fee_outputs;
        if (0 != decodeFeeOutputs(spend_fee_outputs, swap_info.m_lock_spend_a_fee_outputs) ||
            0 != ci_from->verifySCLockSpendTx(swap_info, spend_fee_outputs, str_error) ||
            0 != ci_from->verifySCLockRefundTx(swap_info, str_error) ||
            0 != ci_from->verifySCLockRefundSpendTx(swap_info, str_error)) {
            LOGE("BSXModule::signSwapSetup failed verification: %s", str_error.c_str());
            ai["error"] = "The offer failed verification";
            closeDB();
            return 1;
        }
        closeDB();
    }

    npb::SwapSign sa;
    sa.swap_id = swap_info.m_swap_id;
    std::vector<std::string> update_fields = {
        "state",
    };
    const bool await_lock_sigs =
        swap_info.m_initiating && swap_info.m_lock_tx_refund_a_sig_f.empty();

    bool sign_later{false};
    try {
        if (swap_info.m_initiating) {
            std::vector<unsigned char> lock_refund_spend_tx_a, key_id_al(20);
            secure_bytes kal, kbl;
            if (0 != get_pubkeyid(key_id_al.data(), swap_info.m_Kal.data()) ||
                0 != getSigningKeySL(kal, swap_info.m_coin_from, key_id_al)) {
                throw std::runtime_error("Failed to load key kal");
            }
            if (0 != getKbsl(kbl, swap_info)) {
                throw std::runtime_error("Failed to load key kbl");
            }
            if (!await_lock_sigs) {
                if (0 != ci_from->setSCLockRefundSpendTxSig(lock_refund_spend_tx_a, swap_info, kal,
                                                            kbl, str_error)) {
                    throw std::runtime_error("setSCLockRefundSpendTxSig failed: " + str_error);
                }
                swap_info.m_lock_refund_spend_tx_a = lock_refund_spend_tx_a;
                update_fields.emplace_back("lock_refund_spend_tx_a");
            }

            update_fields.emplace_back("lock_tx_refund_a_sig_l");
            update_fields.emplace_back("lock_tx_spend_a_otves_l");

            // A replay never signs or sends lock tx a, it only watches for it
            if (!replay) {
                rv =
                    signTxDebug(swap_info.m_lock_tx_a, swap_info.m_coin_from, swap_info, str_error);
                sign_later = rv == BaseWallet::SIGN_LATER;
                if (rv != 0) {
                    throw std::runtime_error("Failed to sign lock tx a: " + str_error);
                }
            }

            bsx::SignatureHashes hash_cache;

            rv = ci_from->getTxSignature(swap_info.m_lock_tx_refund_a_sig_l, hash_cache, kal,
                                         swap_info.m_lock_refund_tx_a, 0,
                                         swap_info.m_lock_tx_a_script, swap_info.m_amount_from);
            if (rv != 0) {
                LOGE("getTxSignature failed: %d.", rv);
                throw std::runtime_error("Failed to sign for lock refund tx a: " + str_error);
            }

            rv = ci_from->signTxOtVES(
                swap_info.m_lock_tx_spend_a_otves_l, swap_info.m_lock_spend_tx_a, kal.data(),
                swap_info.m_Kbf_a.data(), 0, swap_info.m_lock_tx_a_script, swap_info.m_amount_from);
            if (rv != 0) {
                LOGE("signTxOtVES failed: %d.", rv);
                throw std::runtime_error("Failed to sign otves for lock spend tx a: " + str_error);
            }

            sa.lock_tx_a_refund_sig_l = swap_info.m_lock_tx_refund_a_sig_l;

            if (await_lock_sigs) {
                if (0 != ci_from->signKeyProof(swap_info.m_kal_sig, kal, "proof key owned for swap",
                                               swap_info.m_bsx_bid_id)) {
                    throw std::runtime_error("Failed to sign the kal proof");
                }
                update_fields.emplace_back("kal_sig");
                sa.kal_sig = swap_info.m_kal_sig;
                if (ci_to->curveType() == Curves::secp256k1) {
                    if (0 != ci_to->signKeyProof(swap_info.m_kbsl_dleag, kbl,
                                                 "proof kbsl owned for swap",
                                                 swap_info.m_bsx_bid_id)) {
                        throw std::runtime_error("Failed to sign the kbsl proof");
                    }
                    update_fields.emplace_back("kbsl_dleag");
                    sa.kbsl_dleag = swap_info.m_kbsl_dleag;
                }
            }
        } else {
            update_fields.emplace_back("lock_tx_refund_a_sig_f");
            update_fields.emplace_back("lock_tx_refund_spend_a_otves_f");

            std::vector<unsigned char> key_id_af(20);
            secure_bytes ka;
            if (swap_info.m_Kaf.size() != 33 ||
                0 != get_pubkeyid(key_id_af.data(), swap_info.m_Kaf.data()) ||
                0 != getSigningKeySL(ka, swap_info.m_coin_from, key_id_af)) {
                throw std::runtime_error("Failed to load signing key: " + str_error);
            }

            bsx::SignatureHashes hash_cache;
            rv = ci_from->getTxSignature(swap_info.m_lock_tx_refund_a_sig_f, hash_cache, ka,
                                         swap_info.m_lock_refund_tx_a, 0,
                                         swap_info.m_lock_tx_a_script, swap_info.m_amount_from);
            if (rv != 0) {
                LOGE("getTxSignature failed: %d.", rv);
                throw std::runtime_error("Failed to sign for lock refund tx a: " + str_error);
            }

            uint32_t tx_refund_sequence;
            if (0 != ci_from->getExpectedSequence(tx_refund_sequence, swap_info.m_lock_type,
                                                  swap_info.m_lock_time_2, str_error)) {
                throw std::runtime_error("getExpectedSequence failed: " + str_error);
            }
            std::vector<unsigned char> refund_script, refund_script_script_sig;
            if (0 != ci_from->getScriptLockRefundTxScript(refund_script, swap_info.m_Kal.data(),
                                                          swap_info.m_Kaf.data(),
                                                          tx_refund_sequence)) {
                throw std::runtime_error(strprintf("getScriptLockRefundTxScript failed: %d", rv));
            }
            auto tx_refund = ci_from->getTransaction();
            rv = tx_refund->from_bytes(swap_info.m_lock_refund_tx_a.data(),
                                       swap_info.m_lock_refund_tx_a.size());
            if (rv <= 0 || tx_refund->m_vout.size() < 1) {
                throw std::runtime_error(strprintf("tx_refund from_bytes failed: %d", rv));
            }
            int tx_refund_vout{0};
            int64_t tx_refund_value = tx_refund->m_vout[tx_refund_vout]->value();

            if (swap_info.m_Kbl_a.size() != 33) {
                throw std::runtime_error("Pubkey Kbf_a invalid size");
            }
            rv = ci_from->signTxOtVES(swap_info.m_lock_tx_refund_spend_a_otves_f,
                                      swap_info.m_lock_refund_spend_tx_a, ka.data(),
                                      swap_info.m_Kbl_a.data(), tx_refund_vout, refund_script,
                                      tx_refund_value);
            if (rv != 0) {
                LOGE("signTxOtVES failed: %d.", rv);
                throw std::runtime_error("Failed to sign otves for lock spend tx a: " + str_error);
            }

            sa.lock_tx_a_refund_sig_f = swap_info.m_lock_tx_refund_a_sig_f;
            sa.lock_tx_a_refund_spend_otves_f = swap_info.m_lock_tx_refund_spend_a_otves_f;
        }
    } catch (std::exception &e) {
        BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
        if (0 != openDB()) {
            return 1;
        }
        str_error = e.what();
        if (sign_later) {
            // Left in RECEIVED, so sendSwapSign or the recovery asks again
            waitingForHostSignature(swap_info.m_swap_id, sign_by - getTime(), str_error);
            ai["error"] = str_error;
        } else {
            setSwapError(swap_info, "", str_error);
        }
        closeDB();
        return sign_later ? BaseWallet::SIGN_LATER : 1;
    }
    if (replay) {
        const npb::SwapSign &sent = replay->m_sign;
        const bool signs_kbsl = await_lock_sigs && ci_to->curveType() == Curves::secp256k1;
        const bool fits = swap_info.m_initiating ? !sent.lock_tx_a_refund_sig_l.empty() &&
                                                       await_lock_sigs != sent.kal_sig.empty() &&
                                                       signs_kbsl != sent.kbsl_dleag.empty()
                                                 : !sent.lock_tx_a_refund_sig_f.empty() &&
                                                       !sent.lock_tx_a_refund_spend_otves_f.empty();
        if (!fits) {
            ai["error"] = "The sent sign does not fit the swap";
            return 1;
        }
        if (swap_info.m_initiating) {
            swap_info.m_lock_tx_refund_a_sig_l = sent.lock_tx_a_refund_sig_l;
            if (await_lock_sigs) {
                swap_info.m_kal_sig = sent.kal_sig;
                swap_info.m_kbsl_dleag = sent.kbsl_dleag;
            }
            if (!replay->m_otves_l.empty()) {
                swap_info.m_lock_tx_spend_a_otves_l = replay->m_otves_l;
            }
        } else {
            swap_info.m_lock_tx_refund_a_sig_f = sent.lock_tx_a_refund_sig_f;
            swap_info.m_lock_tx_refund_spend_a_otves_f = sent.lock_tx_a_refund_spend_otves_f;
        }
    }

    {
        BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
        if (0 != openDB()) {
            return 1;
        }
        // The locks were dropped while signing; the expiry tick may have run since.
        {
            db::SwapRequestData request_now;
            std::vector<std::string> request_fields = {"state"};
            SwapInfo swap_now;
            std::vector<std::string> swap_fields = {"state"};
            if (0 != loadSwapRequest(request_now, swap_info.m_request_id, &request_fields) ||
                0 != loadSwapInfo(swap_now, swap_info.m_swap_id, &swap_fields)) {
                LOGE("signSwapSetup: reload failed.");
                closeDB();
                return 1;
            }
            if (request_now.m_state != SwapRequestStates::ACCEPT_SENT ||
                swap_now.m_state != SwapStates::RECEIVED) {
                ai["error"] = "The offer ended before the accept completed";
                closeDB();
                return 1;
            }
        }

        Savepoint step(*this, "swap_step");
        if (!step.isOpen()) {
            LOGE("signSwapSetup: savepoint failed.");
            closeDB();
            return 1;
        }
        rv = setSwapState(swap_info,
                          await_lock_sigs ? SwapStates::AWAITING_LOCK_SIGS : SwapStates::ACCEPTED,
                          /* sync_db */ false);
        if (0 != rv) {
            LOGE("setSwapState failed: %s", hex_str(swap_info.m_swap_id).c_str());
            closeDB();
            return 1;
        }

        if (0 != updateSwapInfo(swap_info, &update_fields)) {
            LOGE("updateSwapInfo failed");
            closeDB();
            return 1;
        }

        if (swap_info.m_initiating) {
            SwapTx stx_lock_a;
            stx_lock_a.m_swap_id = swap_info.m_swap_id;
            stx_lock_a.m_coin_type = swap_info.m_coin_from;
            stx_lock_a.m_tx_type = TxTypes::A_LOCK;
            // Unsigned on a replay; its txid is final all the same, the refund tx spends it
            if (!replay) {
                stx_lock_a.m_tx_data = swap_info.m_lock_tx_a;
            }
            stx_lock_a.m_txout_n = swap_info.m_lock_a_txo_n;
            stx_lock_a.m_txout_value = swap_info.m_amount_from;
            stx_lock_a.m_state = TxStates::CREATED;
            stx_lock_a.m_txid.resize(32);
            int64_t rowid;
            if (0 != ci_from->getTxid(stx_lock_a.m_txid, swap_info.m_lock_tx_a) ||
                0 != saveSwapTx(rowid, stx_lock_a)) {
                LOGE("Failed to save the signed lock tx a.");
                closeDB();
                return 1;
            }
            // A live sign's lock tx a is queued on the server's ack, in processAck
        }
        // Not on a recovery's replay: the app before the restore may have sent a lock tx b of its own
        if (!replay && swap_info.m_participating && ci_to && !ci_to->viewKeyChain()) {
            Action sign_action = initSwapAction(swap_info.m_swap_id, ActionTypes::SIGN_LOCK_TXB);
            int64_t action_rowid;
            if (0 != saveAction(action_rowid, sign_action)) {
                LOGE("saveAction failed.");
                closeDB();
                return 1;
            }
        }
        rv = activateSwap(swap_info);
        if (0 != rv) {
            LOGE("activateSwap failed: %s", hex_str(swap_info.m_swap_id).c_str());
            closeDB();
            return 1;
        }
        if (0 != step.release()) {
            LOGE("signSwapSetup: release failed.");
            closeDB();
            return 1;
        }
        closeDB();
    }

    // Persisted before the send: a swap that dies here resumes as ACCEPTED and
    // the resend path retries; the reverse order hands the server a signed lock
    // tx the local db knows nothing about.
    std::vector<unsigned char> smsg_id;
    if (!replay && 0 != sendMessage(sa, &smsg_id)) {
        LOGW("signSwapSetup: SwapSign not sent, the resend path will retry.");
    } else {
        BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
        if (0 == openDB()) {
            logSentMessage(swap_id, npb::MessageTypes::GLUE_SWAP_SIGN, smsg_id);
            closeDB();
        }
    }

    ai["result"] = "swap accepted";

    return 0;
}

template <typename T>
static void fillAccept(T &accept, const OfferData &offer, int protocol_version)
{
    accept.protocol_version = protocol_version;
    accept.pubkey_a = offer.m_pubkey_a;
    accept.pubkey_b = offer.m_pubkey_b;
    accept.kbs_dleag = offer.m_kbs_dleag;
    accept.kbv = offer.m_kbv;
    accept.utxos = offer.m_accept_utxos;
    accept.change_script = offer.m_change_script;
    accept.coin_to_dest = offer.m_coin_to_dest;
}

int BSXModule::sendAccept(const OfferData &offer, std::vector<unsigned char> *smsg_id)
{
    db::SwapRequestData request;
    std::vector<std::string> request_fields = {"protocol_version"};
    if (0 != loadSwapRequest(request, offer.m_request_id, &request_fields)) {
        LOGE("sendAccept: loadSwapRequest failed.");
        return 1;
    }
    // Stamped with the swap keys' time, so a restore can find the keys from what the glue kept
    if (offer.m_kind == OfferKinds::PRIVATE) {
        npb::PrivateAccept accept;
        fillAccept(accept, offer, request.m_protocol_version);
        accept.private_offer_id = offer.m_offer_id;
        return sendMessage(accept, smsg_id, offer.m_accepted_at);
    }
    npb::BridgeAccept accept;
    fillAccept(accept, offer, request.m_protocol_version);
    accept.bridged_offer_id = offer.m_offer_id;
    return sendMessage(accept, smsg_id, offer.m_accepted_at);
}

int BSXModule::deriveAcceptKeys(OfferData &offer, bool leads, secure_bytes &key_b,
                                std::string &str_error)
{
    auto ci_b = ci(offer.m_coin_to);
    if (!ci_b) {
        str_error = "Unsupported coin to";
        return 1;
    }
    const auto path = [&](int key_no) {
        return swapKeyPath(offer.m_accepted_at, offer.m_day_key_count, key_no);
    };
    if (0 != getSwapPathKey(nullptr, offer.m_pubkey_a, offer.m_coin_from,
                            path(leads ? KeyTypes::KAL : KeyTypes::KAF))) {
        str_error = "getSwapPathKey failed";
        return 1;
    }
    if (ci_b->viewKeyChain()) {
        secure_bytes kbv;
        std::vector<unsigned char> pk_kbv;
        if (0 != getWalletlessSwapKey(key_b, offer.m_pubkey_b, offer.m_coin_to,
                                      path(leads ? KeyTypes::KBSL : KeyTypes::KBSF)) ||
            0 != getWalletlessSwapKey(kbv, pk_kbv, offer.m_coin_to,
                                      path(leads ? KeyTypes::KBVL : KeyTypes::KBVF))) {
            str_error = "getWalletlessSwapKey failed";
            return 1;
        }
        offer.m_kbv.assign(kbv.begin(), kbv.end());
    } else if (0 != getSwapPathKey(&key_b, offer.m_pubkey_b, offer.m_coin_to,
                                   path(leads ? KeyTypes::KBSL : KeyTypes::KBSF))) {
        str_error = "getSwapPathKey failed";
        return 1;
    }
    return 0;
}

int BSXModule::recordAccept(nlohmann::json &ai, OfferData &offer,
                            const std::vector<unsigned char> &offer_id)
{
    SwapRequestInfo request;
    db::SwapRequestData request_data;
    std::vector<SwapInput> request_outputs;
    {
        BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
        if (0 != openDB()) {
            return 1;
        }
        if (0 != loadOffer(offer, offer_id)) {
            ai["error"] = "Unknown offer";
            closeDB();
            return 1;
        }
        if (offer.m_expire_at <= getTime()) {
            ai["error"] = "The offer has expired";
            closeDB();
            return 1;
        }
        if (offer.m_state == OfferStates::REVOKED) {
            ai["error"] = "The offer has been withdrawn";
            closeDB();
            return 1;
        }
        if (offer.m_state == OfferStates::REJECTED) {
            ai["error"] = "The server's swap did not match this offer";
            closeDB();
            return 1;
        }

        std::vector<SwapRequestInfo> requests;
        if (0 != getSwapRequestList(requests, &offer.m_request_id) || requests.empty()) {
            LOGE("BSXModule::acceptOffer getSwapRequestList failed.");
            closeDB();
            return 1;
        }
        request = requests[0];
        if (request.m_state == SwapRequestStates::ACCEPT_SENT) {
            ai["error"] = "An offer for this request has already been accepted";
            closeDB();
            return 1;
        }
        if (request.m_state != SwapRequestStates::OFFER_RECEIVED) {
            ai["error"] = "Invalid request state to accept an offer";
            closeDB();
            return 1;
        }

        std::vector<std::string> fields = {"script_to", "change_script"};
        if (0 != loadSwapRequest(request_data, offer.m_request_id, &fields) ||
            0 != loadSwapRequestOutputs(request_outputs, offer.m_request_id)) {
            LOGE("BSXModule::acceptOffer failed to load request %s.",
                 hex_str(offer.m_request_id).c_str());
            closeDB();
            return 1;
        }
        offer.m_accepted_at = getTime();
        if (0 != allocateDayKeyCount(offer.m_day_key_count, offer.m_accepted_at)) {
            LOGE("BSXModule::acceptOffer allocateDayKeyCount failed.");
            closeDB();
            return 1;
        }
        closeDB();
    }

    // The offer's coin_from is chain A in either orientation.
    const bool leads = offer.m_coin_from == request.m_coin_from;
    auto ci_b = ci(offer.m_coin_to);
    if (!ci_b || (ci_b->curveType() != Curves::secp256k1 && !ci_b->viewKeyChain())) {
        ai["error"] = "Unsupported coin to";
        return 1;
    }
    if (ci_b->viewKeyChain() && viewKeyChainHeight(offer.m_coin_to) < 0) {
        ai["error"] = strprintf("No %s chain height yet", ci_b->coinTicker());
        return 1;
    }

    // Unlocked: the wallets take m_mtx_db, a host wallet calls js.
    secure_bytes key_b;
    std::string key_error;
    if (0 != deriveAcceptKeys(offer, leads, key_b, key_error)) {
        ai["error"] = key_error;
        return 1;
    }
    if (ci_b->curveType() == Curves::ed25519) {
        unsigned char msg32[32];
        const char *role = leads ? "proof kbsl owned for swap" : "proof kbsf owned for swap";
        if (0 != ci_b->proveDLEAG(offer.m_kbs_dleag, key_b, dleagMsg32(msg32, offer, role))) {
            ai["error"] = "DLEAG proof failed";
            return 1;
        }
    } else if (offer.m_kind != OfferKinds::BRIDGED || !leads) {
        // A bridged swap's kbsl proof is bound to the bsx bid, which the glue makes after this
        // accept, so the app signs it with SwapSign instead
        const char *msg = leads ? "proof kbsl owned for swap" : "proof kbsf owned for swap";
        const std::vector<unsigned char> &context =
            offer.m_kind == OfferKinds::BRIDGED ? offer.m_bsx_offer_id : offer.m_offer_id;
        if (0 != ci_b->signKeyProof(offer.m_kbs_dleag, key_b, msg, context)) {
            ai["error"] = "Key proof failed";
            return 1;
        }
    }

    offer.m_change_script = request_data.m_change_script;
    // A view-key lock tx b returns its change to the deposit
    if (offer.m_change_script.empty() && (leads || !ci_b->viewKeyChain())) {
        std::vector<unsigned char> pk_change;
        offer.m_change_script.resize(20);
        if (0 != getNewSwapKey(nullptr, pk_change, request.m_coin_from, 1) ||
            pk_change.size() != 33 ||
            0 != get_pubkeyid(offer.m_change_script.data(), pk_change.data())) {
            ai["error"] = "Failed to make a change key";
            return 1;
        }
    }

    const auto &script_to = request_data.m_script_to;
    auto ci_request_to = ci(request.m_coin_to);
    if (!ci_request_to ||
        0 != ci_request_to->getPubkeyHashFromScript(offer.m_coin_to_dest, script_to)) {
        offer.m_coin_to_dest = script_to;
    }

    // The whole lease: lock tx a pays its fees from it, so amount_from alone can fall short.
    offer.m_accept_utxos.clear();
    for (const auto &si : request_outputs) {
        si.m_outpoint->to_bytes(offer.m_accept_utxos, true);
    }

    BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
    if (0 != openDB()) {
        return 1;
    }
    // Rechecked: the request can expire or be revoked while the keys are made.
    db::SwapRequestData current;
    std::vector<std::string> state_field = {"state"};
    if (0 != loadSwapRequest(current, offer.m_request_id, &state_field) ||
        current.m_state != SwapRequestStates::OFFER_RECEIVED) {
        ai["error"] = "Invalid request state to accept an offer";
        closeDB();
        return 1;
    }
    Savepoint step(*this, "accept");
    if (!step.isOpen()) {
        LOGE("BSXModule::acceptOffer savepoint failed.");
        closeDB();
        return 1;
    }
    if (0 != saveOfferAccept(offer)) {
        LOGE("BSXModule::acceptOffer saveOfferAccept failed.");
        closeDB();
        return 1;
    }
    if (0 != setSwapRequestState(offer.m_request_id, SwapRequestStates::ACCEPT_SENT)) {
        LOGE("BSXModule::acceptOffer setSwapRequestState failed.");
        closeDB();
        return 1;
    }
    if (0 != step.release()) {
        LOGE("BSXModule::acceptOffer release failed.");
        closeDB();
        return 1;
    }
    closeDB();
    return 0;
}

int BSXModule::acceptOffer(nlohmann::json &ai, const std::vector<unsigned char> &offer_id)
{
    LOGD("BSXModule::acceptOffer %s", hex_str(offer_id).c_str());
    if (!handshakeReady(10000)) {
        ai["error"] = "Server handshake pending";
        return 1;
    }
    // Shared with signSwapSetup: both decide what one request commits to, and
    // the check and the write have to be one step against each other.
    BSX_SCOPED_LOCK accept_lock(m_mtx_accept);

    OfferData offer;
    if (0 != recordAccept(ai, offer, offer_id)) {
        return 1;
    }

    // Persisted before the send: the accept is what the module must not lose,
    // and the glue answers a repeat of one it has already acted on.
    std::vector<unsigned char> smsg_id;
    {
        // Held across the send: processAck matches the ack to the row logged here
        BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
        if (0 != openDB()) {
            LOGW("acceptOffer: accept not sent.");
        } else {
            if (0 != sendAccept(offer, &smsg_id)) {
                LOGW("acceptOffer: accept not sent.");
            } else {
                logSentMessage(offer_id, acceptType(offer), smsg_id);
            }
            closeDB();
        }
    }

    ai["result"] = "offer accepted";
    return 0;
}

int BSXModule::recordWalletLock(const RequestId &request_id, int coin,
                                const std::vector<unsigned char> &txid, int vout,
                                const std::vector<unsigned char> &handle, int64_t value)
{
    if (request_id.size() != 28) {
        LOGE("recordWalletLock: invalid request_id size.");
        return 1;
    }
    if (txid.size() != 32) {
        LOGE("recordWalletLock: invalid txid size.");
        return 1;
    }

    BSX_SCOPED_LOCK lock_db(m_mtx_db);
    if (0 != openDB()) {
        return 1;
    }
    WalletLock lock;
    lock.m_coin = coin;
    lock.m_txid = txid;
    lock.m_vout = vout;
    lock.m_handle = handle;
    lock.m_request_id = request_id;
    lock.m_value = value;
    lock.m_locked_at = getTime();
    int rv = saveWalletLock(lock);
    if (0 != rv) {
        LOGE("recordWalletLock: saveWalletLock failed");
    }
    closeDB();
    return rv;
}

int BSXModule::listWalletLocks(nlohmann::json &js, bool unreleased_only)
{
    BSX_SCOPED_LOCK lock_db(m_mtx_db);
    if (0 != openDB()) {
        js["error"] = "Failed to open database";
        return 1;
    }
    std::vector<WalletLock> locks;
    int rv = loadWalletLocks(locks, nullptr, unreleased_only);
    closeDB();
    if (0 != rv) {
        LOGE("listWalletLocks: loadWalletLocks failed");
        js["error"] = "Failed to load wallet locks";
        return rv;
    }

    nlohmann::json locks_j = nlohmann::json::array();
    for (const auto &lock : locks) {
        nlohmann::json lock_j;
        std::string hex_value;
        lock_j["coin"] = Coins::to_str(lock.m_coin);
        encode_hex(hex_value, lock.m_txid);
        lock_j["txid"] = hex_value;
        lock_j["vout"] = lock.m_vout;
        encode_hex(hex_value, lock.m_handle);
        lock_j["handle"] = hex_value;
        encode_hex(hex_value, lock.m_request_id);
        lock_j["request_id"] = hex_value;
        lock_j["value"] = lock.m_value;
        lock_j["locked_at"] = lock.m_locked_at;
        lock_j["released"] = lock.m_released;
        locks_j.push_back(std::move(lock_j));
    }
    js["locks"] = locks_j;
    return 0;
}

int BSXModule::markWalletLockReleased(int coin, const std::vector<unsigned char> &txid, int vout,
                                      const RequestId &request_id)
{
    if (request_id.size() != 28) {
        LOGE("markWalletLockReleased: invalid request_id size.");
        return 1;
    }
    if (txid.size() != 32) {
        LOGE("markWalletLockReleased: invalid txid size.");
        return 1;
    }

    BSX_SCOPED_LOCK lock_db(m_mtx_db);
    if (0 != openDB()) {
        return 1;
    }
    int rv = setWalletLockReleased(coin, txid, vout, request_id);
    if (2 == rv) {
        LOGI("markWalletLockReleased: lock no longer held by this request");
    } else if (0 != rv) {
        LOGE("markWalletLockReleased: setWalletLockReleased failed");
    }
    closeDB();
    return rv;
}

int BSXModule::revokeSwapRequest(const RequestId &request_id)
{
    // Spans an accept, whose request reads as unaccepted until its last block.
    BSX_SCOPED_LOCK accept_lock(m_mtx_accept);
    {
        BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
        if (0 != openDB()) {
            return 1;
        }
        db::SwapRequestData request;
        std::vector<std::string> fields = {"state"};
        if (0 != loadSwapRequest(request, request_id, &fields)) {
            LOGE("revokeSwapRequest: unknown request %s", hex_str(request_id).c_str());
            closeDB();
            return 1;
        }
        if (request.m_state != SwapRequestStates::SENT &&
            request.m_state != SwapRequestStates::OFFER_RECEIVED) {
            LOGE("revokeSwapRequest: request %s in state %s", hex_str(request_id).c_str(),
                 SwapRequestStates::to_str(request.m_state));
            closeDB();
            return 2;
        }
        std::vector<std::vector<unsigned char>> swap_ids;
        if (0 != loadSwapRequestSwaps(swap_ids, request_id)) {
            LOGE("revokeSwapRequest: loadSwapRequestSwaps failed.");
            closeDB();
            return 1;
        }
        for (const auto &swap_id : swap_ids) {
            SwapInfo swap;
            std::vector<std::string> swap_fields = {"state"};
            if (0 != loadSwapInfo(swap, swap_id, &swap_fields)) {
                LOGE("revokeSwapRequest: loadSwapInfo failed.");
                closeDB();
                return 1;
            }
            if (swap.m_state == SwapStates::RECEIVING || swap.m_state == SwapStates::RECEIVED) {
                setSwapState(swap_id, SwapStates::REJECTED);
            }
        }
        Savepoint step(*this, "request_revoke");
        Action new_action =
            initAction(Concepts::SWAP_REQUEST, request_id, ActionTypes::SEND_REQUEST_REVOKE);
        int64_t rowid;
        if (!step.isOpen() || 0 != setSwapRequestState(request_id, SwapRequestStates::REVOKED) ||
            0 != saveAction(rowid, new_action) || 0 != step.release()) {
            LOGE("revokeSwapRequest: revoking %s failed.", hex_str(request_id).c_str());
            closeDB();
            return 1;
        }
        closeDB();
    }
    // Also sent now: a host may stop the module before the next action pass
    if (handshakeReady(0)) {
        npb::RequestRevoke msg;
        msg.request_id = request_id;
        if (0 == sendMessage(msg)) {
            BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
            if (0 == openDB()) {
                std::vector<FilterData> filters = {
                    FilterData("linked_id", request_id),
                    FilterData("action_type", ActionTypes::SEND_REQUEST_REVOKE)};
                if (0 != removeActions(filters)) {
                    LOGW("revokeSwapRequest: the sent revoke's action is left to resend it");
                }
                closeDB();
            }
        }
    }
    return 0;
}

int BSXModule::sendRequestRevoke(Action &action)
{
    const auto &request_id = action.m_linked_id;
    const int64_t now = getTime();
    {
        BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
        if (0 != openDB()) {
            return ReturnTypes::RETRY;
        }
        db::SwapRequestData request;
        std::vector<std::string> fields = {"expire_at"};
        if (0 != loadSwapRequest(request, request_id, &fields) || request.m_expire_at <= now) {
            closeDB();
            return ReturnTypes::REMOVE;
        }
        // Waits quietly: the app may be offline until the request expires
        if (!handshakeReady(0)) {
            action.m_trigger_at = now + getActionInterval(action.m_action_type);
            std::vector<std::string> action_fields = {"trigger_at"};
            updateAction(action, &action_fields);
            closeDB();
            return ReturnTypes::SUCCESS;
        }
        closeDB();
    }
    npb::RequestRevoke msg;
    msg.request_id = request_id;
    if (0 != sendMessage(msg)) {
        return ReturnTypes::RETRY;
    }
    return ReturnTypes::REMOVE;
}

int BSXModule::revokeOpenRequests(nlohmann::json &js)
{
    std::vector<RequestId> request_ids;
    {
        BSX_SCOPED_LOCK lock_db(m_mtx_db);
        if (0 != openDB()) {
            js["error"] = "Failed to open database";
            return 1;
        }
        int rv = getOpenRequestIds(request_ids, getTime());
        closeDB();
        if (0 != rv) {
            js["error"] = "Failed to load requests";
            return 1;
        }
    }
    nlohmann::json revoked = nlohmann::json::array();
    for (const auto &request_id : request_ids) {
        if (0 == revokeSwapRequest(request_id)) {
            revoked.push_back(hex_str(request_id));
        }
    }
    js["revoked"] = revoked;
    return 0;
}

int BSXModule::revokeDeadRequests(int64_t now)
{
    std::vector<RequestId> request_ids;
    {
        BSX_SCOPED_LOCK lock_db(m_mtx_db);
        if (0 != openDB()) {
            return 1;
        }
        int rv = getDeadRequestIds(request_ids, now);
        closeDB();
        if (0 != rv) {
            return 1;
        }
    }
    for (const auto &request_id : request_ids) {
        LOGI("Revoking request %s, it has no live offer", hex_str(request_id).c_str());
        revokeSwapRequest(request_id);
    }
    return 0;
}

int BSXModule::getSwapRequestInfo(nlohmann::json &sri, const std::vector<unsigned char> &request_id)
{
    LOGD("BSXModule::getSwapRequestInfo");
    BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);

    if (request_id.size() != 28) {
        LOGE("Invalid request_id size.");
        sri["error"] = "Invalid request_id size";
        return 2;
    }

    std::string str_id;
    encode_hex(str_id, request_id);
    sri["id"] = str_id;

    std::vector<std::vector<unsigned char>> swap_ids;

    openDB();
    std::vector<SwapRequestInfo> requests;
    int rv = getSwapRequestList(requests, &request_id);
    if (0 != rv || requests.empty()) {
        LOGE("getSwapRequestList failed: %s", hex_str(request_id).c_str());
        sri["error"] = "Swap request not found";
        closeDB();
        return 5;
    }
    const SwapRequestInfo &request_info = requests.front();
    sri["created_at"] = unix_to_iso(request_info.m_created_at);
    sri["expire_at"] = unix_to_iso(request_info.m_expire_at);
    sri["state"] = SwapRequestStates::to_str(request_info.m_state);
    sri["coin_from"] = Coins::to_str(request_info.m_coin_from);
    sri["coin_to"] = Coins::to_str(request_info.m_coin_to);
    sri["amount_from"] = formatAmount(request_info.m_coin_from, request_info.m_amount_from);
    sri["min_amount_to"] = formatAmount(request_info.m_coin_to, request_info.m_min_amount_to);

    sri["min_reputation"] = request_info.m_min_reputation;
    sri["min_lock_time"] = request_info.m_min_lock_time;

    // Priced on the request's amounts, whichever role an offer assigns
    addSwapFeesJson(sri, request_info.m_coin_from, request_info.m_coin_to,
                    request_info.m_amount_from, request_info.m_min_amount_to);

    bool swaps_active{false};
    if (0 != requestHasActiveSwaps(swaps_active, request_id)) {
        LOGE("requestHasActiveSwaps failed.");
        sri["error"] = "Swap states not loaded";
        closeDB();
        return 5;
    }
    sri["swaps_active"] = swaps_active;

    rv = loadSwapRequestSwaps(swap_ids, request_id);
    if (0 != rv) {
        LOGE("loadSwapRequestSwaps failed.");
        sri["swapids"] = "error";
    } else {
        std::vector<std::string> swap_id_strings;
        for (const auto &swap_id : swap_ids) {
            std::string str_id;
            encode_hex(str_id, swap_id);
            swap_id_strings.push_back(str_id);
        }
        sri["swapids"] = swap_id_strings;
    }

    std::vector<OfferData> offers;
    if (0 != loadOffers(offers, request_id)) {
        LOGE("loadOffers failed.");
    } else {
        nlohmann::json offers_j = nlohmann::json::array();
        for (const auto &offer : offers) {
            nlohmann::json offer_j;
            std::string offer_id_str;
            encode_hex(offer_id_str, offer.m_offer_id);
            offer_j["id"] = offer_id_str;
            offer_j["kind"] = OfferKinds::to_str(offer.m_kind);
            offer_j["expire_at"] = unix_to_iso(offer.m_expire_at);
            offer_j["accepted"] = offer.m_chosen;
            offer_j["state"] = OfferStates::to_str(offer.m_state);
            if (offer.m_kind == OfferKinds::BRIDGED) {
                offer_j["offerer_address"] = offer.m_offerer_address;
                if (const char *network = messageNetName(offer.m_message_net)) {
                    offer_j["network"] = network;
                }
            }
            offer_j["offerer_reliability"] = offer.m_offerer_reliability;
            int64_t amount_send{0}, amount_receive{0};
            offerAmounts(offer, request_info, amount_send, amount_receive);
            offer_j["coin_send"] = Coins::to_str(request_info.m_coin_from);
            offer_j["coin_receive"] = Coins::to_str(request_info.m_coin_to);
            offer_j["amount_send"] = formatAmount(request_info.m_coin_from, amount_send);
            offer_j["amount_receive"] = formatAmount(request_info.m_coin_to, amount_receive);
            int64_t received = amount_receive;
            std::vector<npb::FeeOutput> fee_outputs;
            if (0 == npb::unpackFeeOutputs(fee_outputs, offer.m_fee_outputs)) {
                std::vector<FeeTx> txs;
                const bool priced =
                    0 == appFeeTxs(txs, offer.m_coin_from == request_info.m_coin_from,
                                   offer.m_kind == OfferKinds::BRIDGED, request_info.m_coin_from,
                                   request_info.m_coin_to, amount_send, amount_receive);
                received -= addFeeOutputsJson(offer_j, fee_outputs, request_info.m_coin_from,
                                              request_info.m_coin_to, amount_send, amount_receive,
                                              priced ? &txs : nullptr);
            }
            offer_j["amount_receive_after_fees"] = formatAmount(request_info.m_coin_to, received);
            addCoreTokenFeesJson(offer_j, offer.m_core_token_fees);
            addProviderJson(offer_j, offer.m_provider_key, offer.m_provider_label_changed);
            offer_j["lock_time"] = offer.m_lock_time_1;
            if (offer.m_kind == OfferKinds::BRIDGED &&
                offer.m_lock_type == TxLockTypes::SEQUENCE_LOCK_TIME) {
                offer_j["short_lock"] = offer.m_lock_time_1 < m_settings.m_warn_lock_time_bridged;
            }
            offer_j["below_minimum"] = received < request_info.m_min_amount_to;
            if (received < request_info.m_min_amount_to) {
                offer_j["shortfall"] =
                    formatAmount(request_info.m_coin_to, request_info.m_min_amount_to - received);
            }
            int64_t market{0};
            if (marketAmount(request_info.m_coin_from, request_info.m_coin_to, amount_send,
                             market)) {
                offer_j["market_amount_receive"] = formatAmount(request_info.m_coin_to, market);
            }
            offers_j.push_back(offer_j);
        }
        sri["offers"] = offers_j;
    }

    closeDB();
    return 0;
}

void BSXModule::setBridgeProblem(const char *reason)
{
    {
        BSX_SCOPED_LOCK lock(m_mtx_bridge_problem);
        if (m_bridge_problem.reason == reason) {
            return;
        }
        m_bridge_problem = {reason};
    }
    const bool connected = m_bridge->isConnected();
    notifyBridgeState(connected);
    // Lost meanwhile, the app heard of that before it was told otherwise here
    if (connected && !m_bridge->isConnected()) {
        notifyBridgeState(false);
    }
}

BridgeProblem BSXModule::bridgeProblem() const
{
    BSX_SCOPED_LOCK lock(m_mtx_bridge_problem);
    return m_bridge_problem;
}

void BSXModule::bridgeClosed(const std::string &reason)
{
    static const std::map<std::string, const char *> problems = {
        {"ban", "banned"},
        {"misb", "banned"},
        {"busy", "too_many_connections"},
        {"badv", "version"},
        {"badn", "network"},
        {"dup", "duplicate"},
        {"Too many clients", "server_full"},
    };
    const std::string word = reason.substr(0, reason.find(' '));
    BSX_SCOPED_LOCK lock(m_mtx_bridge_problem);
    if (word == "clock") {
        m_bridge_problem = {"clock"};
        if (reason.size() > word.size()) {
            m_bridge_problem.clock_ahead =
                ToIntegral<int64_t>(reason.substr(word.size() + 1)).value_or(0);
        }
        return;
    }
    const auto it = problems.find(reason);
    if (it == problems.end()) {
        return;
    }
    // Handshakes with a wrong clock get the address banned, and the ban alone doesn't say why
    if (m_bridge_problem.reason == "clock" && std::string("banned") == it->second) {
        m_bridge_problem.banned = true;
        return;
    }
    m_bridge_problem = {it->second};
}

int BSXModule::getInfo(nlohmann::json &ji)
{
    ji["connected"] = m_bridge->isConnected();
    if (const BridgeProblem problem = bridgeProblem(); !problem.reason.empty()) {
        nlohmann::json j = {{"reason", problem.reason}};
        if (problem.reason == "clock") {
            j["clock_ahead"] = problem.clock_ahead;
            j["banned"] = problem.banned;
        }
        ji["connection_problem"] = std::move(j);
    }
    ji["protocol_version"] = connectionProtocolVersion();
    std::vector<unsigned char> identity_pubkey;
    if (0 == getIdentityPubkey(identity_pubkey) && identity_pubkey.size() == 33) {
        unsigned char identity_keyid[20];
        get_pubkeyid(identity_keyid, identity_pubkey.data());
        ji["identity_keyid"] = hex_str(identity_keyid, sizeof(identity_keyid));
    }
    {
        BSX_SCOPED_LOCK lock(m_mtx_db);
        int db_version{0};
        if (0 == openDB()) {
            getDbVersion(db_version);
            int64_t max_margin_bps{0};
            if (0 == getKVInt(maxMarginKey(), max_margin_bps)) {
                ji["max_margin_bps"] = max_margin_bps;
            }
            bool recovering{false};
            size_t queued{0};
            if (0 == swapRecoveryPending(recovering, queued) && recovering) {
                ji["swap_recovery"] = {{"count", queued}};
            }
            closeDB();
        }
        ji["db_version"] = db_version;
    }
    nlohmann::json j_coins = nlohmann::json::object();
    for (auto &ci : coinInterfaces()) {
        nlohmann::json j_coin;
        j_coin["chain_height"] = ci->getChainHeight();
        j_coin["bridge_supported"] = ci->m_bridge_supported;
        if (ci->viewKeyChain()) {
            BSX_SCOPED_LOCK lock(m_mtx_view_key_info);
            const auto it = m_view_key_info.find(ci->coinType());
            if (it != m_view_key_info.end()) {
                j_coin.update(it->second);
            }
        }
        {
            BSX_SCOPED_LOCK lock(m_mtx_swap_state);
            for (const auto &scan : m_deposit_scans) {
                if (scan.m_coin_type == ci->coinType()) {
                    depositScanInfo(j_coin["deposit_scan"], scan, ci->viewKeyChain());
                }
            }
            if (const auto it = m_deposit_scans_stopped.find(ci->coinType());
                it != m_deposit_scans_stopped.end()) {
                j_coin["deposit_scan_stopped_at"] = it->second;
            }
        }
        {
            BSX_SCOPED_LOCK lock(m_mtx_db);
            ci->assertDbLockHeld();
            ci->getStakeStatus(j_coin);
            if (const size_t failed = ci->numFailedBlocks(); failed > 0) {
                j_coin["failed_blocks"] = failed;
            }
            nlohmann::json j_servers = nlohmann::json::array();
            const int64_t now = getTime();
            for (auto &client : ci->electrumServers()) {
                const char *state = client->active()                 ? "active"
                                    : client->m_cooldown_until > now ? "cooldown"
                                                                     : "idle";
                j_servers.push_back({{"url", client->m_url},
                                     {"state", state},
                                     {"live", client->live(now)},
                                     {"version", client->remoteVersion()},
                                     {"error", client->lastError()}});
            }
            j_coin["electrum_servers"] = j_servers;
            if (auto node = ci->nodeClient()) {
                j_coin["node"] = {
                    {"url", node->m_url}, {"live", node->live(now)}, {"error", node->lastError()}};
            }
            auto dispute = m_anchor_disputes.find(ci->coinType());
            if (dispute != m_anchor_disputes.end()) {
                j_coin["anchor_dispute"] = {
                    {"url", dispute->second.m_url},
                    {"height", dispute->second.m_height},
                    {"source", dispute->second.m_reloaded ? "database" : "glue"}};
            }
        }
        j_coins[ci->coinTicker()] = j_coin;
    }
    ji["coins"] = j_coins;

    // Every coin this build has, where "coins" holds only the ones config
    // enabled: a coin switched off has to stay on screen to be switched back on.
    nlohmann::json j_compiled = nlohmann::json::array();
    for (int coin_type : compiledCoins()) {
        j_compiled.push_back(Coins::to_str(coin_type));
    }
    ji["compiled_coins"] = j_compiled;
    return 0;
}

// Reads size fields from /proc/self/status, which are reported in kB.
static int readProcStatus(nlohmann::json &j)
{
    std::ifstream fs("/proc/self/status");
    if (!fs.is_open()) {
        return 1;
    }
    const std::map<std::string, std::string> wanted{
        {"VmSize:", "vm_size"},
        {"VmRSS:", "rss"},
        {"RssAnon:", "rss_anon"}, // Heap and stacks, without the file backed pages
        {"VmData:", "data"},
    };
    std::string line;
    while (std::getline(fs, line)) {
        size_t sep = line.find(':');
        if (sep == std::string::npos) {
            continue;
        }
        auto it = wanted.find(line.substr(0, sep + 1));
        if (it == wanted.end()) {
            continue;
        }
        const std::string_view value = TrimStringView(std::string_view(line).substr(sep + 1));
        j[it->second] = ToIntegral<uint64_t>(value.substr(0, value.find(' '))).value_or(0) * 1024;
    }
    return 0;
}

int BSXModule::getMemStats(nlohmann::json &ji)
{
    // Wall clock rather than getTime(): regtest sets mocktime, and this field exists
    // to line samples up against logcat and dumpsys.
    ji["time_epoch"] =
        (int64_t)std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());

    // The native build type, and only where the distinction means something.  The
    // standalone is always built Debug, so reporting it there would say nothing
    // while looking like it did.  The js bundle's __DEV__ is a separate switch,
    // added by the bridge.
#if defined(__ANDROID__)
#if defined(NDEBUG)
    ji["dev_build"] = false;
#else
    ji["dev_build"] = true;
#endif
#endif

    nlohmann::json j_alloc;
    // in_use is what the process actually holds.  RSS includes arena the allocator
    // has claimed and not returned, so it grows without in_use growing.
    // All zero means malloc has been replaced - valgrind and asan both supply a
    // mallinfo that reports nothing.  The proc figures below still hold.
#if defined(_WIN32)
    // The crt heap has no cheap aggregate; the proc figures below carry the picture.
    j_alloc["in_use"] = (uint64_t)0;
    j_alloc["free"] = (uint64_t)0;
    j_alloc["arena"] = (uint64_t)0;
#elif defined(__APPLE__)
    malloc_statistics_t ms;
    malloc_zone_statistics(nullptr, &ms);
    j_alloc["in_use"] = (uint64_t)ms.size_in_use;
    j_alloc["free"] = (uint64_t)(ms.size_allocated - ms.size_in_use);
    j_alloc["arena"] = (uint64_t)ms.size_allocated;
#else
#if defined(BSX_HAVE_MALLINFO2)
    struct mallinfo2 mi = mallinfo2();
#else
    struct mallinfo mi = mallinfo();
#endif
    j_alloc["in_use"] = (uint64_t)mi.uordblks;
    j_alloc["free"] = (uint64_t)mi.fordblks;
    j_alloc["arena"] = (uint64_t)mi.arena;
    j_alloc["mmapped"] = (uint64_t)mi.hblkhd;
#endif
    ji["alloc"] = j_alloc;

    nlohmann::json j_proc;
    if (0 == readProcStatus(j_proc)) {
        ji["proc"] = j_proc;
    }

    {
        BSX_SCOPED_LOCK lock(m_mtx_swap_state);
        ji["watched_scripts"] = m_watched_scripts.size();
        ji["watched_txns"] = m_watched_txns.size();
        ji["merkle_mismatches"] = m_merkle_mismatches.size();
        size_t rejected_spenders{0};
        for (const auto &[swap_id, rejected] : m_rejected_spenders) {
            rejected_spenders += rejected.m_order.size();
        }
        ji["rejected_spenders"] = rejected_spenders;
        ji["headers_requested"] = m_headers_requested.size();
    }

    nlohmann::json j_coins = nlohmann::json::object();
    for (auto &c_i : coinInterfaces()) {
        nlohmann::json j_coin;
        c_i->getMemStats(j_coin);
        j_coins[c_i->coinTicker()] = j_coin;
    }
    ji["coins"] = j_coins;
    return 0;
}

bool BSXModule::marketAmount(int coin_from, int coin_to, int64_t amount_from, int64_t &market)
{
    auto price_from = m_coin_prices.find(coin_from);
    auto price_to = m_coin_prices.find(coin_to);
    auto ci_from = ci(coin_from);
    auto ci_to = ci(coin_to);
    if (price_from == m_coin_prices.end() || price_to == m_coin_prices.end() ||
        price_from->second <= 0 || price_to->second <= 0 || !ci_from || !ci_to ||
        amount_from <= 0) {
        return false;
    }
    arith_uint256 value =
        arith_uint256((uint64_t)amount_from) * arith_uint256((uint64_t)price_from->second) *
        arith_uint256((uint64_t)ci_to->Coin()) /
        (arith_uint256((uint64_t)price_to->second) * arith_uint256((uint64_t)ci_from->Coin()));
    if (value > arith_uint256((uint64_t)ci_to->MaxMoney())) {
        return false;
    }
    market = (int64_t)value.GetLow64();
    return true;
}

void BSXModule::addOfferKind(nlohmann::json &j, const SwapInfo &swap_info)
{
    OfferData offer;
    if (0 == loadOffer(offer, swap_info.m_offer_id)) {
        j["kind"] = OfferKinds::to_str(offer.m_kind);
    }
}

int BSXModule::getSwapInfo(nlohmann::json &si, const std::vector<unsigned char> &swap_id,
                           bool all_events)
{
    LOGD("BSXModule::getSwapInfo");
    BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);

    if (swap_id.size() != 28) {
        LOGE("invalid swap_id size.");
        return 2;
    }

    SwapInfo swap_info;

    openDB();
    std::vector<std::string> fields = {
        "request_id",    "state",       "created_at", "expire_at",   "coin_from",
        "coin_to",       "amount_from", "amount_to",  "initiating",  "participating",
        "fee_rate_from", "fee_rate_to", "lock_type",  "lock_time_1", "lock_time_2",
        "offer_id",      "fee_outputs", "script_to"};
    int rv = loadSwapInfo(swap_info, swap_id, &fields);
    if (0 != rv) {
        LOGE("loadSwapInfo failed.");
        si["error"] = "Swap not found";
        closeDB();
        return 5;
    }
    std::string str_id;
    encode_hex(str_id, swap_id);
    si["id"] = str_id;
    encode_hex(str_id, swap_info.m_request_id);
    si["request_id"] = str_id;
    OfferData offer;
    const bool have_offer = 0 == loadOffer(offer, swap_info.m_offer_id);
    if (have_offer) {
        addProviderJson(si, offer.m_provider_key, offer.m_provider_label_changed);
    }
    int64_t expire_at = swap_info.m_expire_at;
    if (swap_info.m_state == SwapStates::RECEIVING || swap_info.m_state == SwapStates::RECEIVED) {
        // Unsigned, the swap ends with its request
        db::SwapRequestData request;
        std::vector<std::string> request_fields = {"expire_at"};
        if (0 == loadSwapRequest(request, swap_info.m_request_id, &request_fields)) {
            expire_at = std::min<int64_t>(expire_at, request.m_expire_at);
        }
    }
    si["created_at"] = unix_to_iso(swap_info.m_created_at);
    si["expire_at"] = unix_to_iso(expire_at);
    si["state"] = SwapStates::to_str(swap_info.m_state);
    si["coin_from"] = Coins::to_str(swap_info.m_coin_from);
    si["coin_to"] = Coins::to_str(swap_info.m_coin_to);
    si["amount_from"] = formatAmount(swap_info.m_coin_from, swap_info.m_amount_from);
    si["amount_to"] = formatAmount(swap_info.m_coin_to, swap_info.m_amount_to);
    si["initiating"] = swap_info.m_initiating;
    si["participating"] = swap_info.m_participating;
    si["funds_at_risk"] = fundsAtRisk(swap_id, swap_info);
    addOfferKind(si, swap_info);
    // Sats per kvB, so not an amount in the coin's scale and not formatted as one.
    si["fee_rate_from"] = swap_info.m_fee_rate_from;
    si["fee_rate_to"] = swap_info.m_fee_rate_to;
    // What the chain costs at that rate: a lock tx and the spend of it, which is
    // what each chain carries however the two sides divide them.
    auto ci_fee_from = ci(swap_info.m_coin_from);
    auto ci_fee_to = ci(swap_info.m_coin_to);
    if (ci_fee_from && ci_fee_to) {
        int64_t vsize_from = ci_fee_from->estLockTxVSize() + ci_fee_from->estLockASpendTxVSize();
        int64_t vsize_to = ci_fee_to->estLockTxVSize() + ci_fee_to->estLockBSpendTxVSize();

        // The platform fee outputs ride in one of the two lock txs, and the
        // estimates above are for a lock tx without them.
        const int fee_coin =
            swap_info.m_participating ? swap_info.m_coin_to : swap_info.m_coin_from;
        std::vector<SwapFeeOutput> fee_outputs;
        if (0 == loadSwapFees(fee_outputs, swap_info)) {
            int64_t fee_output_vsize{0};
            for (const auto &fee_output : fee_outputs) {
                fee_output_vsize += 8 + bsx::bytes_compactsize(fee_output.m_script.size()) +
                                    (int64_t)fee_output.m_script.size();
            }
            (fee_coin == swap_info.m_coin_from ? vsize_from : vsize_to) += fee_output_vsize;
        }

        si["chain_fee_from"] =
            formatAmount(swap_info.m_coin_from,
                         CoinInterface::feeForVSize(swap_info.m_fee_rate_from, vsize_from));
        si["chain_fee_to"] = formatAmount(
            swap_info.m_coin_to, CoinInterface::feeForVSize(swap_info.m_fee_rate_to, vsize_to));
    }
    si["lock_type"] = TxLockTypes::to_str(swap_info.m_lock_type);
    si["lock_time_1"] = swap_info.m_lock_time_1;
    si["lock_time_2"] = swap_info.m_lock_time_2;
    if (have_offer) {
        addCoreTokenFeesJson(si, offer.m_core_token_fees);
    }
    std::vector<SwapFeeOutput> paid, paid_on_spend;
    if (!swap_info.m_fee_outputs.empty() && 0 == decodeFeeOutputs(paid, swap_info.m_fee_outputs)) {
        const bool participating = swap_info.m_participating;
        const int coin = participating ? swap_info.m_coin_to : swap_info.m_coin_from;
        std::vector<npb::FeeOutput> outputs;
        auto add = [&](const SwapFeeOutput &fee, int fee_coin) {
            npb::FeeOutput output;
            output.payer = npb::FEE_PARTY_APP;
            output.coin = fee_coin;
            output.address = fee.m_address;
            output.amount = fee.m_value;
            output.desc = fee.m_desc;
            outputs.push_back(std::move(output));
        };
        for (const auto &fee : paid) {
            add(fee, coin);
        }
        if (0 == decodeFeeOutputs(paid_on_spend, participating
                                                     ? swap_info.m_lock_spend_a_fee_outputs
                                                     : swap_info.m_lock_spend_b_fee_outputs)) {
            for (const auto &fee : paid_on_spend) {
                add(fee, participating ? swap_info.m_coin_from : swap_info.m_coin_to);
            }
        }
        addFeeOutputsJson(si, outputs, coin,
                          participating ? swap_info.m_coin_from : swap_info.m_coin_to,
                          participating ? swap_info.m_amount_to : swap_info.m_amount_from,
                          participating ? swap_info.m_amount_from : swap_info.m_amount_to);
    }
    si["amount_receive_after_fees"] =
        formatAmount(swap_info.m_participating ? swap_info.m_coin_from : swap_info.m_coin_to,
                     swapAmountReceived(swap_info));
    {
        auto ci_receive =
            ci(swap_info.m_participating ? swap_info.m_coin_from : swap_info.m_coin_to);
        std::string address_to;
        if (ci_receive && !swap_info.m_script_to.empty() &&
            0 == ci_receive->getAddressForScript(address_to, swap_info.m_script_to) &&
            !address_to.empty()) {
            si["address_to"] = address_to;
        }
    }

    std::vector<SwapTx> swap_txs;
    std::vector<FilterData> tx_filters = {FilterData("swap_id", swap_id)};
    if (0 != listSwapTxs(swap_txs, tx_filters)) {
        LOGE("listSwapTxs failed.");
        si["error"] = "Swap transactions not loaded";
        closeDB();
        return 5;
    }
    nlohmann::json txns_j = nlohmann::json::array();
    for (const auto &stx : swap_txs) {
        auto c_i = ci(stx.m_coin_type);
        if (!c_i || stx.m_txid.empty() || stx.m_state < TxStates::PUBLISHING) {
            continue;
        }
        nlohmann::json txn_j;
        txn_j["type"] = TxTypes::to_str(stx.m_tx_type);
        txn_j["txid"] = hex_str(stx.m_txid);
        txn_j["state"] = TxStates::to_str(stx.m_state);
        const int64_t tip = c_i->viewKeyChain() ? viewKeyChainHeight(stx.m_coin_type)
                                                : (int64_t)c_i->getChainHeight();
        if (stx.m_block_height < 0) {
            txn_j["confirms"] = 0;
        } else if (tip >= 0) {
            txn_j["confirms"] = std::max<int64_t>(tip - stx.m_block_height + 1, 0);
        }
        uint64_t confirms_needed = (uint64_t)std::max(c_i->m_blocks_confirmed, 1);
        if (stx.m_tx_type == TxTypes::B_LOCK && c_i->viewKeyChain()) {
            withViewKeyChain(stx.m_coin_type, [&](ViewKeyChain &chain) {
                confirms_needed = chain.spendableDepth();
                return 0;
            });
        }
        txn_j["confirms_needed"] = confirms_needed;
        txns_j.push_back(std::move(txn_j));
    }
    si["txns"] = txns_j;
    addRefundTimes(si, swap_info, swap_txs);

    std::vector<Event> events;
    std::vector<FilterData> filters = {FilterData("swap_id", swap_id)};
    if (!all_events) {
        filters.emplace_back("visible", 1);
    }
    rv = getEvents(events, filters);
    if (0 != rv) {
        LOGE("loadSwapEvents failed.");
        si["error"] = "Swap events not loaded";
        closeDB();
        return 5;
    }

    nlohmann::ordered_json events_j = nlohmann::json::array();
    for (const auto &event : events) {
        nlohmann::ordered_json event_j = describe_event(event);
        events_j.push_back(std::move(event_j));
    }
    si["events"] = events_j;

    closeDB();
    return 0;
}

int BSXModule::listSwaps(nlohmann::json &js)
{
    LOGD("BSXModule::listSwaps");
    BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);

    std::vector<SwapInfo> swaps;

    openDB();
    int rv = getSwapList(swaps);
    if (0 != rv) {
        LOGE("getSwapList failed.");
        js["error"] = "Failed to list swaps";
        closeDB();
        return 5;
    }

    nlohmann::json swaps_j = nlohmann::json::array();
    for (const auto &swap_info : swaps) {
        nlohmann::json swap_j;
        std::string str_id;
        encode_hex(str_id, swap_info.m_swap_id);
        swap_j["id"] = str_id;
        encode_hex(str_id, swap_info.m_request_id);
        swap_j["request_id"] = str_id;
        swap_j["created_at"] = unix_to_iso(swap_info.m_created_at);
        swap_j["state"] = SwapStates::to_str(swap_info.m_state);
        swap_j["coin_from"] = Coins::to_str(swap_info.m_coin_from);
        swap_j["coin_to"] = Coins::to_str(swap_info.m_coin_to);
        swap_j["amount_from"] = formatAmount(swap_info.m_coin_from, swap_info.m_amount_from);
        swap_j["amount_to"] = formatAmount(swap_info.m_coin_to, swap_info.m_amount_to);
        swap_j["initiating"] = swap_info.m_initiating;
        swap_j["participating"] = swap_info.m_participating;
        swap_j["amount_receive_after_fees"] =
            formatAmount(swap_info.m_participating ? swap_info.m_coin_from : swap_info.m_coin_to,
                         swapAmountReceived(swap_info));
        addOfferKind(swap_j, swap_info);
        swaps_j.push_back(std::move(swap_j));
    }
    js["swaps"] = swaps_j;

    closeDB();
    return 0;
}

int BSXModule::listRequests(nlohmann::json &js)
{
    LOGD("BSXModule::listRequests");
    BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);

    std::vector<SwapRequestInfo> requests;

    openDB();
    int rv = getSwapRequestList(requests);
    if (0 != rv) {
        LOGE("getSwapRequestList failed.");
        js["error"] = "Failed to list requests";
        closeDB();
        return 5;
    }

    nlohmann::json requests_j = nlohmann::json::array();
    for (const auto &request_info : requests) {
        nlohmann::json request_j;
        std::string str_id;
        encode_hex(str_id, request_info.m_request_id);
        request_j["id"] = str_id;
        request_j["created_at"] = unix_to_iso(request_info.m_created_at);
        request_j["expire_at"] = unix_to_iso(request_info.m_expire_at);
        request_j["state"] = SwapRequestStates::to_str(request_info.m_state);
        request_j["coin_from"] = Coins::to_str(request_info.m_coin_from);
        request_j["coin_to"] = Coins::to_str(request_info.m_coin_to);
        request_j["amount_from"] =
            formatAmount(request_info.m_coin_from, request_info.m_amount_from);
        request_j["min_amount_to"] =
            formatAmount(request_info.m_coin_to, request_info.m_min_amount_to);
        requests_j.push_back(std::move(request_j));
    }
    js["requests"] = requests_j;

    closeDB();
    return 0;
}

int BSXModule::getTxChainInfo(TxChainState &chain_state, int coin_type,
                              const std::vector<unsigned char> &tx_id)
{

    return -1;
}

int BSXModule::setSwapState(SwapInfo &swap, int new_state, bool sync_db)
{
    if (!isDBOpen()) {
        LOGE("setSwapState DB not open");
        return 1;
    }
    LOGI("Swap %s - State changed %s.", hex_str(swap.m_swap_id).c_str(),
         SwapStates::to_str(new_state));

    const int prev_state = swap.m_state;
    swap.m_state = new_state;
    if (sync_db) {
        std::vector<std::string> fields = {"state"};
        if (0 != updateSwapInfo(swap, &fields)) {
            LOGE("updateSwapInfo failed");
            swap.m_state = prev_state;
            return 1;
        }
    }
    std::string event_msg = SwapStates::to_str(new_state);
    logEvent(swap.m_swap_id, EventLogTypes::STATE_CHANGED, event_msg, new_state);
    queueSwapEnded(swap.m_swap_id, new_state);
    return 0;
}

int BSXModule::setSwapState(const std::vector<unsigned char> &swap_id, int new_state)
{
    if (!isDBOpen()) {
        LOGE("setSwapState DB not open");
        return 1;
    }
    LOGI("Swap %s - State changed %s.", hex_str(swap_id).c_str(), SwapStates::to_str(new_state));

    if (0 != updateSwapState(swap_id, new_state)) {
        LOGE("updateSwapState failed");
        return 1;
    }
    std::string event_msg;
    logEvent(swap_id, EventLogTypes::STATE_CHANGED, event_msg, new_state);
    queueSwapEnded(swap_id, new_state);
    return 0;
}

void BSXModule::queueSwapEnded(const std::vector<unsigned char> &swap_id, int new_state)
{
    if (!SwapStates::reported(new_state)) {
        return;
    }
    Action action = initSwapAction(swap_id, ActionTypes::SEND_SWAP_ENDED);
    int64_t rowid;
    if (0 != saveAction(rowid, action)) {
        LOGE("queueSwapEnded: saveAction failed for swap %s", hex_str(swap_id).c_str());
    }
}

int BSXModule::setSwapRequestState(const RequestId &request_id, int new_state)
{
    if (!isDBOpen()) {
        LOGE("setSwapRequestState DB not open");
        return 1;
    }
    LOGI("Request %s - State changed %s.", hex_str(request_id).c_str(),
         SwapRequestStates::to_str(new_state));

    if (0 != updateSwapRequestState(request_id, new_state)) {
        LOGE("updateSwapRequestState failed");
        return 1;
    }
    Event new_event = {.m_linked_type = Concepts::SWAP_REQUEST,
                       .m_linked_id = request_id,
                       .m_event_type = EventLogTypes::REQUEST_STATE_CHANGED,
                       .m_event_sub_type = new_state};
    return logEvent(request_id, new_event);
}

// Once per swap, so the host can tell the user once rather than on every retry
void BSXModule::waitingForHostSignature(const SwapId &swap_id, int64_t seconds_left,
                                        const std::string &reason)
{
    int64_t logged{0};
    if (0 != countEvents(logged, {FilterData("swap_id", swap_id),
                                  FilterData("event_type",
                                             int(EventLogTypes::WAITING_FOR_HOST_SIGNATURE))}) ||
        logged > 0) {
        return;
    }
    Event event = {.m_event_type = EventLogTypes::WAITING_FOR_HOST_SIGNATURE,
                   .m_event_msg = reason,
                   .m_event_data_int =
                       (int)std::clamp<int64_t>(seconds_left, 0, std::numeric_limits<int>::max())};
    logEvent(swap_id, event);
}

int BSXModule::setSwapError(SwapInfo &swap, const char *str_prefix, std::string &str_error)
{
    if (!isDBOpen()) {
        LOGE("setSwapError DB not open");
        return 1;
    }
    std::string swap_event_text;
    if (strlen(str_prefix) > 0) {
        swap_event_text = strprintf("%s: %s", str_prefix, str_error.c_str());
    } else {
        swap_event_text = str_error;
    }
    LOGE("Swap %s - %s.", hex_str(swap.m_swap_id).c_str(), swap_event_text.c_str());
    swap.m_state = SwapStates::ERROR;

    Savepoint step(*this, "swap_error");
    int rv = 0;
    if (0 != updateSwapState(swap.m_swap_id, swap.m_state)) {
        LOGE("updateSwapState failed");
        rv = 1;
    }
    logEvent(swap.m_swap_id, EventLogTypes::ERROR, swap_event_text);

    Action new_action = initSwapAction(swap.m_swap_id, ActionTypes::DEACTIVATE_SWAP);
    int64_t rowid;
    if (0 != saveAction(rowid, new_action)) {
        LOGE("saveAction failed.");
        rv = 1;
    }
    if (rv != 0) {
        step.rollback();
    } else if (step.isOpen() && 0 != step.release()) {
        rv = 1;
    }
    return rv;
}

// Past lock tx a the swap stays active: its refund and swipe paths still need it
int BSXModule::reportSwapError(const SwapId &swap_id, const char *str_prefix,
                               const std::string &str_error)
{
    std::string text =
        str_error.empty() ? str_prefix : strprintf("%s: %s", str_prefix, str_error.c_str());
    if (!m_reported_swap_errors.emplace(swap_id, text).second) {
        return 0;
    }
    LOGE("Swap %s - %s.", hex_str(swap_id).c_str(), text.c_str());
    notifyMessage("error", strprintf("Swap %s: %s", hex_str(swap_id).c_str(), text.c_str()));
    return logEvent(swap_id, EventLogTypes::ERROR, text);
}

int BSXModule::activateSwap(SwapInfo &swap)
{
    LOGI("Activate swap: %s, state: %s", hex_str(swap.m_swap_id).c_str(),
         SwapStates::to_str(swap.m_state));
    m_swap_since[swap.m_swap_id] = swap.m_created_at;
    if (!isDBOpen()) {
        LOGE("setSwapState DB not open");
        return 1;
    }
    if (swap.m_state == SwapStates::AWAITING_LOCK_SIGS && !swap.m_lock_tx_refund_a_sig_f.empty()) {
        queueApplyLockSigs(swap.m_swap_id);
    }

    std::string str_error;
    SwapTx stx_lock_a;
    std::vector<FilterData> filters;
    auto ci_from = ci(swap.m_coin_from);
    auto ci_to = ci(swap.m_coin_to);
    if (!ci_from || !ci_to) {
        LOGE("activateSwap: swap %s needs %s and %s, one of which is not loaded.",
             hex_str(swap.m_swap_id).c_str(), Coins::to_str(swap.m_coin_from),
             Coins::to_str(swap.m_coin_to));
        return 1;
    }

    uint32_t lock_sequence, lock_sequence_2;
    int lock_value{0}, lock_value_2{0};

    int rv = ci_from->getExpectedSequence(lock_sequence, swap.m_lock_type, swap.m_lock_time_1,
                                          str_error);
    if (rv != 0) {
        LOGE("setSwapState getExpectedSequence failed %s", str_error.c_str());
        return 1;
    }
    ci_from->decodeSequence(lock_value, lock_sequence);
    rv = ci_from->getExpectedSequence(lock_sequence_2, swap.m_lock_type, swap.m_lock_time_2,
                                      str_error);
    if (rv != 0) {
        LOGE("setSwapState getExpectedSequence 2 failed %s", str_error.c_str());
        return 1;
    }
    ci_from->decodeSequence(lock_value_2, lock_sequence_2);

    filters = {FilterData("swap_id", swap.m_swap_id), FilterData("tx_type", int(TxTypes::A_LOCK))};
    bool watch_lock_a =
        swap.m_state >= SwapStates::ACCEPTED && swap.m_state <= SwapStates::SCRIPT_COIN_LOCKED;
    if (swap.m_state == SwapStates::NOSCRIPT_COIN_LOCKED) {
        // Lock B can confirm first, and the release needs lock A's height.
        // Only a stored lock A that is known confirmed needs no watch; a row
        // that is missing is watched by script below, like one that is not
        // confirmed yet.
        SwapTx lock_a;
        std::vector<std::string> state_field = {"state"};
        watch_lock_a =
            0 != loadSwapTx(lock_a, filters, &state_field) || lock_a.m_state < TxStates::CONFIRMED;
    }
    if (watch_lock_a) {
        std::vector<std::string> fields = {"txid", "tx_data"};

        // A row with neither tx_data nor lock tx a's own txid is the server's: script watched
        std::vector<unsigned char> lock_a_txid(32);
        if (swap.m_lock_tx_a.empty() || 0 != ci_from->getTxid(lock_a_txid, swap.m_lock_tx_a)) {
            lock_a_txid.clear();
        }
        if (0 == loadSwapTx(stx_lock_a, filters, &fields) && stx_lock_a.m_txid.size() &&
            (!stx_lock_a.m_tx_data.empty() || stx_lock_a.m_txid == lock_a_txid)) {
            WatchedTxn wtx;
            wtx.m_coin_type = swap.m_coin_from;
            wtx.m_tx_type = TxTypes::A_LOCK;
            wtx.m_swap_id = swap.m_swap_id;
            wtx.m_txid = stx_lock_a.m_txid;
            addWatchedTransaction(wtx);
        } else {
            WatchedScript ws;
            ws.m_coin_type = swap.m_coin_from;
            ws.m_tx_type = TxTypes::A_LOCK;
            ws.m_expect_value = swap.m_amount_from;
            ws.m_swap_id = swap.m_swap_id;
            if (0 != ci_from->getScriptDest(ws.m_script, swap.m_lock_tx_a_script)) {
                LOGE("activateSwap getScriptDest failed.");
            } else {
                addWatchedScript(ws);
            }
        }
    }

    if (ci_to->viewKeyChain()) {
        if (swap.m_state >= SwapStates::ACCEPTED) {
            watchViewKeyLock(swap);
        }
    } else if (swap.m_state >= SwapStates::ACCEPTED &&
               swap.m_state <= SwapStates::NOSCRIPT_COIN_LOCKED) {
        std::vector<unsigned char> pubkey_sum, pubkey_hash;
        int rv = ci_to->sumPubkeys(pubkey_sum, swap.m_Kbl, swap.m_Kbf);
        if (rv != 0) {
            LOGE("activateSwap sumPubkeys failed.");
        } else {
            filters = {FilterData("swap_id", swap.m_swap_id),
                       FilterData("tx_type", int(TxTypes::B_LOCK))};
            std::vector<std::string> fields = {"txid", "tx_data", "state"};
            SwapTx stx;
            if (0 == loadSwapTx(stx, filters, &fields) && stx.m_txid.size() &&
                !stx.m_tx_data.empty() && stx.m_state >= TxStates::PUBLISHING) {
                WatchedTxn wtx;
                wtx.m_coin_type = swap.m_coin_to;
                wtx.m_tx_type = TxTypes::B_LOCK;
                wtx.m_swap_id = swap.m_swap_id;
                wtx.m_txid = stx.m_txid;
                addWatchedTransaction(wtx);
            } else {
                WatchedScript ws;
                ws.m_coin_type = swap.m_coin_to;
                ws.m_tx_type = TxTypes::B_LOCK;
                ws.m_expect_value = swap.m_amount_to;
                ws.m_swap_id = swap.m_swap_id;
                if (0 != ci_to->getPubkeyHash(pubkey_hash, pubkey_sum) ||
                    0 != ci_to->getScriptForPubkeyHash(ws.m_script, pubkey_hash)) {
                    LOGE("activateSwap getScriptForPubkeyHash failed.");
                } else {
                    addWatchedScript(ws);
                }
            }
        }
    }

    if (swap.m_state >= SwapStates::ACCEPTED &&
        swap.m_state <= SwapStates::SCRIPT_COIN_LOCK_RELEASED) {

        WatchedTxn wtx;
        wtx.m_coin_type = swap.m_coin_from;
        wtx.m_swap_id = swap.m_swap_id;
        auto ci_from = ci(swap.m_coin_from);
        wtx.m_tx_type = TxTypes::A_LOCK_SPEND;
        // The stored templates are serialised without witness.
        if (0 != ci_from->getTxid(wtx.m_txid, swap.m_lock_spend_tx_a, false)) {
            LOGE("activateSwap a lock spend txid failed.");
        } else {
            addWatchedTransaction(wtx);
        }

        wtx.m_tx_type = TxTypes::A_LOCK_REFUND;
        // Stored as the leader sent it, and a Particl tx always carries its witness counts.
        if (0 != ci_from->getTxid(wtx.m_txid, swap.m_lock_refund_tx_a)) {
            LOGE("activateSwap get a lock refund txid failed.");
        } else {
            addWatchedTransaction(wtx);
        }
    }
    if (swap.m_state == SwapStates::SCRIPT_COIN_LOCK_PREREFUND) {
        WatchedTxn wtx;
        wtx.m_coin_type = swap.m_coin_from;
        wtx.m_swap_id = swap.m_swap_id;
        auto ci_from = ci(swap.m_coin_from);

        wtx.m_tx_type = TxTypes::A_LOCK_REFUND_SPEND;
        if (0 != ci_from->getTxid(wtx.m_txid, swap.m_lock_refund_spend_tx_a)) {
            LOGE("activateSwap get a lock refund txid failed.");
        } else {
            addWatchedTransaction(wtx);
        }

        if (swap.m_initiating) {
            auto tx_refund = ci_from->getTransaction();
            int refund_n{-1};
            if (tx_refund->from_bytes(swap.m_lock_refund_tx_a.data(),
                                      swap.m_lock_refund_tx_a.size()) < 1 ||
                0 != ci_from->findTxSpendableOutput(refund_n, swap.m_lock_refund_tx_a)) {
                LOGE("activateSwap could not read the lock a refund tx output to watch it.");
            } else {
                WatchedScript ws;
                ws.m_coin_type = swap.m_coin_from;
                ws.m_tx_type = TxTypes::A_LOCK_REFUND_SWIPE;
                ws.m_expect_value = tx_refund->m_vout[refund_n]->value();
                ws.m_swap_id = swap.m_swap_id;
                ws.m_script = *tx_refund->m_vout[refund_n]->script();
                addWatchedScript(ws);
            }
        }
    }
    if (swap.m_state >= SwapStates::ACCEPTED) {
        SwapTx lock_b_spend_tx;
        std::vector<FilterData> filters = {FilterData("swap_id", swap.m_swap_id),
                                           FilterData("tx_type", int(TxTypes::B_LOCK_SPEND))};
        if (0 != loadSwapTx(lock_b_spend_tx, filters)) {
            LOGD("activateSwap Failed to load swap lock b spend tx.");
        } else if (!ci_to->viewKeyChain()) {
            WatchedTxn wtx;
            wtx.m_coin_type = lock_b_spend_tx.m_coin_type;
            wtx.m_tx_type = TxTypes::B_LOCK_SPEND;
            wtx.m_swap_id = lock_b_spend_tx.m_swap_id;
            wtx.m_txid = lock_b_spend_tx.m_txid;
            addWatchedTransaction(wtx);
        }

        SwapTx stx_b_refund;
        filters = {FilterData("swap_id", swap.m_swap_id),
                   FilterData("tx_type", int(TxTypes::B_LOCK_REFUND))};
        if (!ci_to->viewKeyChain() && 0 == loadSwapTx(stx_b_refund, filters) &&
            stx_b_refund.m_state < TxStates::CONFIRMED && stx_b_refund.m_txid.size() == 32) {
            WatchedTxn wtx;
            wtx.m_coin_type = swap.m_coin_to;
            wtx.m_swap_id = swap.m_swap_id;
            wtx.m_tx_type = TxTypes::B_LOCK_REFUND;
            wtx.m_txid = stx_b_refund.m_txid;
            addWatchedTransaction(wtx);
        }

        std::vector<Action> actions;
        std::vector<Event> events;
        filters = {FilterData("swap_id", swap.m_swap_id)};
        int rv = getEvents(events, filters);
        if (0 != rv) {
            LOGE("activateSwap: getEvents failed");
        }
        filters = {FilterData("linked_id", swap.m_swap_id)};
        rv = getActions(actions, filters);
        if (rv != 0) {
            LOGE("activateSwap: Failed to load actions");
        }
        if (std::any_of(actions.begin(), actions.end(), [](Action a) {
                return ActionTypes::SEND_LOCK_TXA_REFUND_TX == a.m_action_type;
            })) {
            LOGD("activateSwap: SEND_LOCK_TXA_REFUND_TX action exists.");
        } else {
            Action new_action =
                initSwapAction(swap.m_swap_id, ActionTypes::SEND_LOCK_TXA_REFUND_TX);
            if (swap.m_lock_type == TxLockTypes::SEQUENCE_LOCK_TIME) {
                if (stx_lock_a.m_block_time) {
                    new_action.m_trigger_at = stx_lock_a.m_block_time + lock_value;
                } else {
                    new_action.m_trigger_at = swap.m_created_at + lock_value;
                }
            }

            int64_t rowid;
            rv = saveAction(rowid, new_action);
            if (0 != rv) {
                LOGE("saveAction failed.");
            }
        }
        if (swap.m_initiating && std::none_of(actions.begin(), actions.end(), [](const Action &a) {
                return ActionTypes::SEND_REFUND_HANDOVER == a.m_action_type;
            })) {
            Action new_action = initSwapAction(swap.m_swap_id, ActionTypes::SEND_REFUND_HANDOVER);
            if (swap.m_lock_type == TxLockTypes::SEQUENCE_LOCK_TIME) {
                // The timelock counts from a median time, which can be before the swap's creation
                new_action.m_trigger_at =
                    swap.m_created_at + lock_value - 2 * m_settings.m_sc_lock_release_min_margin;
            }
            int64_t rowid;
            if (0 != saveAction(rowid, new_action)) {
                LOGE("saveAction failed.");
            }
        }
    }

    SwapTx stx_lock_a_refund;
    filters = {FilterData("swap_id", swap.m_swap_id),
               FilterData("tx_type", int(TxTypes::A_LOCK_REFUND))};
    if (0 == loadSwapTx(stx_lock_a_refund, filters) &&
        stx_lock_a_refund.m_state >= TxStates::IN_MEMPOOL) {
        if (swap.m_initiating) {
            Action new_action =
                initSwapAction(swap.m_swap_id, ActionTypes::SEND_LOCK_TXA_REFUND_SPEND_TX);
            int64_t rowid;
            rv = saveAction(rowid, new_action);
            if (0 != rv) {
                LOGE("saveAction failed.");
                closeDB();
                return 1;
            }
        } else {
            Action new_action =
                initSwapAction(swap.m_swap_id, ActionTypes::SEND_LOCK_TXA_REFUND_SWIPE_TX);
            if (swap.m_lock_type == TxLockTypes::SEQUENCE_LOCK_TIME) {
                if (stx_lock_a_refund.m_block_time) {
                    new_action.m_trigger_at = stx_lock_a_refund.m_block_time + lock_value_2;
                } else {
                    new_action.m_trigger_at = swap.m_created_at + lock_value + lock_value_2;
                }
            }
            int64_t rowid;
            rv = saveAction(rowid, new_action);
            if (0 != rv) {
                LOGE("saveAction failed.");
                closeDB();
                return 1;
            }
        }
    }
    // Watches live only in memory, so a restart between the swipe and the mercy
    // tx would otherwise strand the swap: the swiper at SENDING_MERCY with
    // nothing to settle it, and the leader never reading a keyshare that may
    // already be on chain - the give-up timeout runs inside the watch it lost.
    SwapTx stx_mercy, stx_swipe;
    filters = {FilterData("swap_id", swap.m_swap_id), FilterData("tx_type", int(TxTypes::MERCY))};
    const bool have_mercy = (0 == loadSwapTx(stx_mercy, filters));
    filters = {FilterData("swap_id", swap.m_swap_id),
               FilterData("tx_type", int(TxTypes::A_LOCK_REFUND_SWIPE))};
    const bool have_swipe = (0 == loadSwapTx(stx_swipe, filters));

    if (have_mercy && stx_mercy.m_state < TxStates::CONFIRMED && stx_mercy.m_txid.size() == 32 &&
        !haveWatchedTx(stx_mercy.m_txid)) {
        WatchedTxn wtx;
        wtx.m_coin_type = swap.m_coin_from;
        wtx.m_swap_id = swap.m_swap_id;
        wtx.m_tx_type = TxTypes::MERCY;
        wtx.m_txid = stx_mercy.m_txid;
        addWatchedTransaction(wtx);
    } else if (!have_mercy && have_swipe && swap.m_initiating && !stx_swipe.m_tx_data.empty() &&
               ci_from->canSendMercyTx()) {
        std::vector<int> watch_vouts;
        if (0 == ci_from->getMercyWatchVouts(watch_vouts, stx_swipe.m_tx_data)) {
            for (const int vout_n : watch_vouts) {
                std::vector<unsigned char> payout_script;
                int64_t payout_value{0};
                if (0 != ci_from->getTxOutput(payout_script, payout_value, stx_swipe.m_tx_data,
                                              vout_n)) {
                    continue;
                }
                WatchedScript ws;
                ws.m_coin_type = swap.m_coin_from;
                ws.m_tx_type = TxTypes::MERCY;
                ws.m_expect_value = payout_value;
                ws.m_swap_id = swap.m_swap_id;
                ws.m_script = payout_script;
                addWatchedScript(ws);
            }
        }
    }

    if (swap.m_chain_from_height > 0) {
        if (ci_from->m_height_lowest_active < 0 ||
            swap.m_chain_from_height < ci_from->m_height_lowest_active) {
            ci_from->m_height_lowest_active = swap.m_chain_from_height;
        }
    }
    if (swap.m_chain_to_height > 0) {
        if (ci_to->m_height_lowest_active < 0 ||
            swap.m_chain_to_height < ci_to->m_height_lowest_active) {
            ci_to->m_height_lowest_active = swap.m_chain_to_height;
        }
    }

    return 0;
}

int BSXModule::deactivateSwap(const SwapId &swap_id)
{
    LOGI("Deactivate swap: %s", hex_str(swap_id).c_str());

    BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
    m_swap_since.erase(swap_id);
    if (0 != openDB()) {
        return 1;
    }

    for (auto it = m_watched_scripts.begin(); it != m_watched_scripts.end();) {
        auto &watched_script = *it;
        if (watched_script->m_swap_id == swap_id) {
            LOGD("Removing watched script %" PRId64 " for swap %s", watched_script->m_watched_id,
                 hex_str(watched_script->m_swap_id).c_str());
            it = m_watched_scripts.erase(it);
            continue;
        }
        ++it;
    }
    for (auto it = m_watched_txns.begin(); it != m_watched_txns.end();) {
        auto &watched_tx = *it;
        if (watched_tx->m_swap_id == swap_id) {
            LOGD("Removing watched transaction %" PRId64 " for swap %s", watched_tx->m_watched_id,
                 hex_str(watched_tx->m_swap_id).c_str());
            it = m_watched_txns.erase(it);
            continue;
        }
        ++it;
    }
    m_rejected_spenders.erase(swap_id);
    forgetViewKeyLock(swap_id);

    // The report of the swap's end can still be waiting for the glue
    std::vector<FilterData> filters = {
        FilterData("linked_id", swap_id),
        FilterData("action_type", ComparisonTypes::NOT_EQUAL, ActionTypes::SEND_SWAP_ENDED)};
    if (0 != removeActions(filters)) {
        LOGE("deactivateSwap removeActions failed, swap %s", hex_str(swap_id).c_str());
    }

    closeDB();
    return 0;
}

int BSXModule::activateSwaps()
{
    LOGI("Activating swaps");
    BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);

    if (0 != openDB()) {
        return 1;
    }

    std::vector<std::vector<unsigned char>> swap_ids;
    if (0 != getActiveSwapIds(swap_ids)) {
        closeDB();
        return 1;
    }

    for (const auto &swap_id : swap_ids) {
        SwapInfo swap_info;
        if (0 != loadSwapInfo(swap_info, swap_id)) {
            LOGE("loadSwapInfo failed %s", hex_str(swap_id).c_str());
            continue;
        }
        if (0 != activateSwap(swap_info)) {
            LOGE("activateSwap failed %s", hex_str(swap_id).c_str());
            continue;
        }
    }

    closeDB();

    return 0;
}

int BSXModule::hasActiveSwaps(bool &has_swaps)
{
    has_swaps = false;
    const std::string db_path = m_settings.m_datadir + "/db.sqlite";
    if (!file_exists(db_path.c_str())) {
        return 0;
    }
    bool scanning{false};
    if (m_running) {
        BSX_SCOPED_LOCK lock(m_mtx_swap_state);
        scanning = !m_deposit_scans.empty();
    }

    BSX_SCOPED_LOCK lock(m_mtx_db);
    // Only before initialise(): rewriting it under a running main loop frees the path openDB() reads
    if (m_db_path != db_path) {
        m_db_path = db_path;
    }
    if (!m_running && 0 != db::check_db(db_path, m_db_key)) {
        LOGE("hasActiveSwaps: check_db failed");
        return 1;
    }
    if (0 != openDB()) {
        LOGE("hasActiveSwaps: openDB failed");
        return 1;
    }
    std::vector<std::vector<unsigned char>> swap_ids;
    bool has_locks{false};
    bool has_deposits{false};
    int rv = getActiveSwapIds(swap_ids);
    if (0 == rv && swap_ids.empty()) {
        rv = hasOpenRequestLocks(has_locks, getTime());
    }
    if (0 == rv && swap_ids.empty() && !has_locks) {
        std::vector<DepositInfo> deposits;
        rv = loadDeposits(
            deposits, {FilterData("state", ComparisonTypes::IN, DepositStates::watchedStates())});
        has_deposits = !deposits.empty();
    }
    bool recovering{false};
    size_t queued{0};
    if (0 == rv && swap_ids.empty() && !has_locks && !has_deposits && !scanning) {
        rv = swapRecoveryPending(recovering, queued);
    }
    closeDB();
    if (0 != rv) {
        LOGE("hasActiveSwaps: db query failed");
        return 1;
    }
    has_swaps = !swap_ids.empty() || has_locks || has_deposits || scanning || recovering;
    LOGI("hasActiveSwaps: %d", (int)has_swaps);
    return 0;
}

int BSXModule::selectElectrumServers(CoinInterface &c_i)
{
    std::string stored;
    {
        BSX_SCOPED_LOCK lock(m_mtx_db);
        if (0 != openDB()) {
            return 1;
        }
        if (0 != getKVString(std::string("electrum_active:") + c_i.coinTicker(), stored)) {
            stored.clear();
        }
        closeDB();
    }
    std::set<std::string> kept;
    std::istringstream lines(stored);
    for (std::string url; std::getline(lines, url);) {
        kept.insert(url);
    }
    const size_t cap = c_i.m_max_electrum_servers;
    size_t active{0};
    std::vector<std::shared_ptr<ElectrumClient>> idle;
    for (auto &client : c_i.electrumServers()) {
        client->m_active = kept.count(client->m_url) && active < cap;
        if (client->active()) {
            ++active;
        } else {
            idle.push_back(client);
        }
    }
    while (active < cap && !idle.empty()) {
        const int pick = m_random_context.randomInt(0, (int)idle.size() - 1);
        idle[pick]->m_active = true;
        idle.erase(idle.begin() + pick);
        ++active;
    }
    return persistElectrumServers(c_i);
}

int BSXModule::persistElectrumServers(CoinInterface &c_i)
{
    std::string urls;
    for (auto &client : c_i.electrumServers()) {
        if (client->active()) {
            urls += client->m_url + "\n";
        }
    }
    BSX_SCOPED_LOCK lock(m_mtx_db);
    if (0 != openDB()) {
        return 1;
    }
    const int rv = setKVString(std::string("electrum_active:") + c_i.coinTicker(), urls);
    closeDB();
    return rv;
}

void BSXModule::rotateElectrumServers(CoinInterface &c_i, int64_t now)
{
    const auto servers = c_i.electrumServers();
    for (auto &client : servers) {
        if (!client->active()) {
            continue;
        }
        if (client->live(now)) {
            client->m_down_since = 0;
        } else if (client->m_down_since == 0) {
            client->m_down_since = now;
        }
    }
    for (auto &client : servers) {
        if (!client->active()) {
            continue;
        }
        const bool down =
            client->m_down_since > 0 && now - client->m_down_since > m_electrum_down_rotate;
        const bool failing = client->failing(now);
        if (!down && !failing && !c_i.serverUnbacked(client->m_client_id, now)) {
            continue;
        }
        // Every server down at once is the device offline, not the servers
        const bool network_up = m_bridge->isConnected() ||
                                std::any_of(servers.begin(), servers.end(), [&](const auto &other) {
                                    return other != client && other->active() && other->live(now);
                                });
        if (!network_up) {
            continue;
        }
        std::vector<std::shared_ptr<ElectrumClient>> ready;
        for (auto &other : servers) {
            if (!other->active() && other->m_cooldown_until <= now) {
                ready.push_back(other);
            }
        }
        if (ready.empty()) {
            continue;
        }
        auto next = ready[m_random_context.randomInt(0, (int)ready.size() - 1)];
        LOGI("Electrum %s: replacing %s (%s) with %s", c_i.coinTicker(), client->m_url.c_str(),
             down      ? "down"
             : failing ? "bad replies"
                       : "unbacked tip",
             next->m_url.c_str());
        client->m_active = false;
        client->stop();
        client->m_cooldown_until = now + m_electrum_cooldown;
        client->m_down_since = 0;
        c_i.forgetServerTip(client->m_client_id);
        next->m_active = true;
        next->m_down_since = 0;
        c_i.forgetServerTip(next->m_client_id);
        if (0 != loadServerAnchors(*next)) {
            LOGW("Unable to load trust anchors: %s %s", c_i.coinTicker(), next->m_host.c_str());
        }
        if (0 != next->start(now)) {
            LOGW("Unable to start Electrum server: %s %s", c_i.coinTicker(), next->m_host.c_str());
        }
        if (0 != persistElectrumServers(c_i)) {
            LOGW("Unable to persist the %s electrum servers", c_i.coinTicker());
        }
        return;
    }
}

void BSXModule::notePins(const std::string &host, uint16_t port,
                         std::vector<std::vector<unsigned char>> pins)
{
    if (host.empty() || pins.empty()) {
        return;
    }
    m_settings.m_required_pins[host + ":" + std::to_string(port)] = std::move(pins);
}

int BSXModule::applyTrustAnchors(const std::string &host, uint16_t port, TlsOptions &options)
{
    if (VerifyCertsMode::OPTIONAL != options.mode && VerifyCertsMode::STRICT != options.mode) {
        return 0;
    }

    std::string user_pem;
    int rv;
    {
        BSX_SCOPED_LOCK lock(m_mtx_db);
        if (0 != openDB()) {
            return 1;
        }
        rv = loadCaCerts(user_pem, host, port);
        closeDB();
    }
    if (1 == rv) {
        return 1;
    }

    // A certificate supplied for this server stands alone: leaving the built in
    // roots in place would mean any Let's Encrypt certificate for the same name
    // still passed, which is the opposite of what supplying one is for.
    options.ca_pem = (2 == rv) ? isrgRoots() : user_pem;
    return 0;
}

int BSXModule::loadServerAnchors(ElectrumClient &client)
{
    TlsOptions options = client.tlsOptions();
    if (0 != applyTrustAnchors(client.m_host, (uint16_t)client.m_port, options)) {
        return 1;
    }
    client.setTlsOptions(options);
    return 0;
}

int BSXModule::addCaCert(const std::string &label, const std::string &host, uint16_t port,
                         const std::string &pem)
{
    std::string clean, str_error;
    if (0 != normalisePem(pem, clean, str_error)) {
        LOGE("addCaCert: %s", str_error.c_str());
        return 2;
    }

    BSX_SCOPED_LOCK lock(m_mtx_db);
    if (0 != openDB()) {
        return 1;
    }
    const int rv = saveCaCert(label, host, port, clean, getTime());
    closeDB();
    if (0 == rv) {
        m_reload_anchors = true;
    }
    return rv;
}

int BSXModule::removeCaCert(int64_t id)
{
    BSX_SCOPED_LOCK lock(m_mtx_db);
    if (0 != openDB()) {
        return 1;
    }
    const int rv = BSXDB::deleteCaCert(id);
    closeDB();
    if (0 == rv) {
        m_reload_anchors = true;
    }
    return rv;
}

int BSXModule::listCaCerts(nlohmann::json &jc)
{
    std::vector<CaCertInfo> certs;
    {
        BSX_SCOPED_LOCK lock(m_mtx_db);
        if (0 != openDB()) {
            return 1;
        }
        const int rv = BSXDB::listCaCerts(certs);
        closeDB();
        if (0 != rv) {
            return rv;
        }
    }

    nlohmann::json certs_j = nlohmann::json::array();
    for (const auto &cert : certs) {
        nlohmann::json j;
        j["id"] = cert.m_id;
        j["label"] = cert.m_label;
        j["host"] = cert.m_host;
        j["port"] = cert.m_port;
        certs_j.push_back(std::move(j));
    }
    jc["certs"] = certs_j;
    return 0;
}

int BSXModule::listPinnedCerts(nlohmann::json &jc)
{
    std::vector<PinnedCertInfo> certs;
    {
        BSX_SCOPED_LOCK lock(m_mtx_db);
        if (0 != openDB()) {
            return 1;
        }
        const int rv = BSXDB::listPinnedCerts(certs);
        closeDB();
        if (0 != rv) {
            return rv;
        }
    }

    nlohmann::json certs_j = nlohmann::json::array();
    for (const auto &cert : certs) {
        certs_j.push_back({{"host", cert.m_host},
                           {"port", cert.m_port},
                           {"fingerprint", hex_str(cert.m_fingerprint)},
                           {"first_seen", cert.m_first_seen},
                           {"ca_signed", cert.m_can_change}});
    }
    jc["certs"] = certs_j;
    return 0;
}

int BSXModule::savedAddresses(nlohmann::json &j, int coin_type)
{
    std::vector<SavedAddress> saved;
    {
        BSX_SCOPED_LOCK lock(m_mtx_db);
        if (0 != openDB()) {
            return 1;
        }
        const int rv = loadSavedAddresses(saved, coin_type);
        closeDB();
        if (0 != rv) {
            return 1;
        }
    }
    j = nlohmann::json::array();
    for (const auto &entry : saved) {
        j.push_back({{"address", entry.m_address},
                     {"label", entry.m_label},
                     {"last_used_at", entry.m_last_used_at}});
    }
    return 0;
}

int BSXModule::rememberAddress(int coin_type, const std::string &address, const std::string *label)
{
    BSX_SCOPED_LOCK lock(m_mtx_db);
    if (0 != openDB()) {
        return 1;
    }
    const int rv = saveAddress(coin_type, address, label);
    closeDB();
    return rv;
}

int BSXModule::forgetAddress(int coin_type, const std::string &address)
{
    BSX_SCOPED_LOCK lock(m_mtx_db);
    if (0 != openDB()) {
        return 1;
    }
    const int rv = deleteSavedAddress(coin_type, address);
    closeDB();
    return rv;
}

int BSXModule::removePinnedCert(const std::string &host, uint16_t port)
{
    BSX_SCOPED_LOCK lock(m_mtx_db);
    if (0 != openDB()) {
        return 1;
    }
    const int rv = BSXDB::deletePinnedCert(host, port);
    closeDB();
    if (0 == rv) {
        LOGI("Forgot the pinned certificate for %s:%d", host.c_str(), port);
    }
    return rv;
}

bool BSXModule::verifyServerCert(const std::string &host, uint16_t port,
                                 const std::vector<unsigned char> &fingerprint, bool chain_valid)
{
    BSX_SCOPED_LOCK lock(m_mtx_db);
    if (0 != openDB()) {
        LOGE("verifyServerCert: openDB failed");
        return false;
    }

    const auto required = m_settings.m_required_pins.find(host + ":" + std::to_string(port));
    const bool configured = required != m_settings.m_required_pins.end();
    if (configured) {
        const bool matches =
            std::any_of(required->second.begin(), required->second.end(),
                        [&](const std::vector<unsigned char> &pin) { return pin == fingerprint; });
        if (!matches) {
            closeDB();
            LOGE("verifyServerCert: %s:%d is not a configured certificate", host.c_str(), port);
            return false;
        }
    }

    std::vector<unsigned char> pinned;
    bool can_change{false};
    const int rv = loadPinnedCert(pinned, can_change, host, port);

    if (2 == rv) {
        // First sight of this server: pin it. A configured pin is frozen, so a
        // later certificate is refused even when a chain would allow rotation.
        // Without one, only a certificate that came with a valid chain may
        // later be replaced.
        const int save_rv =
            savePinnedCert(host, port, fingerprint, getTime(), configured ? false : chain_valid);
        closeDB();
        if (0 != save_rv) {
            LOGE("verifyServerCert: could not pin %s:%d", host.c_str(), port);
            return false;
        }
        LOGI("Pinned certificate for %s:%d", host.c_str(), port);
        return true;
    }
    if (0 != rv) {
        closeDB();
        LOGE("verifyServerCert: could not read the pin for %s:%d", host.c_str(), port);
        return false;
    }

    if (pinned == fingerprint) {
        closeDB();
        return true;
    }

    // The configured pin is what the operator published. A pin learned on an
    // earlier run does not keep a matching certificate out.
    if (configured) {
        const int save_rv = savePinnedCert(host, port, fingerprint, getTime(), false);
        closeDB();
        if (0 != save_rv) {
            LOGE("verifyServerCert: could not store the configured pin for %s:%d", host.c_str(),
                 port);
            return false;
        }
        LOGI("Replaced the pin for %s:%d with the configured certificate", host.c_str(), port);
        return true;
    }

    if (!can_change || !chain_valid) {
        closeDB();
        LOGE("verifyServerCert: %s:%d presented a different certificate", host.c_str(), port);
        return false;
    }

    // A ca signed server rotates legitimately, so the new certificate replaces
    // the old rather than failing the connection. Requiring the chain again is
    // what stops the rotation being used to swap in an unattested certificate.
    const int save_rv = savePinnedCert(host, port, fingerprint, getTime(), true);
    closeDB();
    if (0 != save_rv) {
        LOGE("verifyServerCert: could not update the pin for %s:%d", host.c_str(), port);
        return false;
    }
    LOGI("Updated certificate for %s:%d", host.c_str(), port);
    return true;
}

// A sent lock tx can confirm unseen, and only the swap's rows hold the counterparty's keys and
// signatures a refund or claim needs
bool BSXModule::fundsAtRisk(const SwapId &swap_id, const SwapInfo &swap_info)
{
    switch (swap_info.m_state) {
        case SwapStates::COMPLETED:
        case SwapStates::FAILED_REFUNDED:
        case SwapStates::FAILED_SWIPED:
        case SwapStates::FAILED_SWIPED_MERCY_UNUSED:
        case SwapStates::FAILED_SWIPED_USED_MERCY:
            return false;
        default:
            break;
    }
    SwapTx lock_tx;
    return 0 == loadSwapTx(lock_tx,
                           {FilterData("swap_id", swap_id),
                            FilterData("tx_type", swap_info.m_initiating ? TxTypes::A_LOCK
                                                                         : TxTypes::B_LOCK)}) &&
           lock_tx.m_state >= TxStates::PUBLISHING;
}

int BSXModule::removeSwap(const SwapId &swap_id)
{
    LOGI("Remove swap: %s", hex_str(swap_id).c_str());

    {
        BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
        if (0 != openDB()) {
            return 1;
        }
        SwapInfo swap_info;
        std::vector<std::string> fields = {"state", "initiating"};
        StateData state_info;
        int check_rv = loadSwapInfo(swap_info, swap_id, &fields);
        if (0 == check_rv) {
            check_rv = getStateInfo(state_info, swap_info.m_state);
        }
        const bool at_risk = 0 == check_rv && fundsAtRisk(swap_id, swap_info);
        closeDB();
        if (0 != check_rv) {
            LOGE("removeSwap: could not read swap %s", hex_str(swap_id).c_str());
            return 1;
        }
        // Coins are committed from ACCEPTED on, and every state past that is
        // either in progress or ended - so what this refuses is a swap with
        // funds at stake, not one that was merely offered and never taken up.
        if (state_info.m_in_progress) {
            LOGE("removeSwap: swap %s is in progress, state %s", hex_str(swap_id).c_str(),
                 SwapStates::to_str(swap_info.m_state));
            return 2;
        }
        if (at_risk) {
            LOGW("removeSwap: swap %s sent its lock tx and has not settled, so it is kept",
                 hex_str(swap_id).c_str());
            return 3;
        }
    }

    int rv = deactivateSwap(swap_id);
    if (rv != 0) {
        LOGE("removeSwap: deactivateSwap failed for swap %s", hex_str(swap_id).c_str());
    }
    {
        BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
        if (0 != openDB()) {
            return 1;
        }

        Savepoint step(*this, "remove_swap");
        if (!step.isOpen()) {
            LOGE("removeSwap: savepoint failed for swap %s", hex_str(swap_id).c_str());
            closeDB();
            return 1;
        }
        int rows_rv = 0;

        // Remove all rows keyed directly by swap_id
        std::vector<FilterData> swap_filters = {FilterData("swap_id", swap_id)};
        for (const char *table : {"swapinfo", "swaptxns", "eventlog", "swapkeys"}) {
            if (0 != removeRows(table, swap_filters)) {
                LOGE("removeSwap: failed to remove from %s for swap %s", table,
                     hex_str(swap_id).c_str());
                rows_rv = 1;
            }
        }

        // Actions are keyed by linked_id
        std::vector<FilterData> action_filters = {FilterData("linked_id", swap_id)};
        if (0 != removeActions(action_filters)) {
            LOGE("removeSwap: failed to remove actions for swap %s", hex_str(swap_id).c_str());
            rows_rv = 1;
        }

        // Debug flags, which links keys by the id they were set against.
        std::vector<FilterData> link_filters = {FilterData("from_id", swap_id)};
        if (0 != removeRows("links", link_filters)) {
            LOGE("removeSwap: failed to remove links for swap %s", hex_str(swap_id).c_str());
            rows_rv = 1;
        }

        if (rows_rv != 0) {
            step.rollback();
            rv = 1;
        } else if (0 != step.release()) {
            LOGE("removeSwap: release failed for swap %s", hex_str(swap_id).c_str());
            rv = 1;
        }
        closeDB();
    }
    return rv;
}

// bsx's abandon bid: the swap stops where it stands, with nothing refunded or swept
int BSXModule::abandonSwap(const SwapId &swap_id)
{
    LOGI("Abandon swap: %s", hex_str(swap_id).c_str());
    {
        BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
        if (0 != openDB()) {
            return 1;
        }
        SwapInfo swap_info;
        std::vector<std::string> fields = {"state"};
        if (0 != loadSwapInfo(swap_info, swap_id, &fields)) {
            LOGE("abandonSwap: could not read swap %s", hex_str(swap_id).c_str());
            closeDB();
            return 1;
        }
        if (swap_info.m_state == SwapStates::ABANDONED ||
            swap_info.m_state == SwapStates::COMPLETED) {
            closeDB();
            return 2;
        }
        if (0 != setSwapState(swap_id, SwapStates::ABANDONED)) {
            LOGE("abandonSwap: could not abandon swap %s", hex_str(swap_id).c_str());
            closeDB();
            return 1;
        }
        closeDB();
    }
    if (0 != deactivateSwap(swap_id)) {
        LOGE("abandonSwap: deactivateSwap failed for swap %s", hex_str(swap_id).c_str());
    }
    return 0;
}

int BSXModule::removeRequest(const RequestId &request_id)
{
    LOGI("Remove request: %s", hex_str(request_id).c_str());

    // Collect the swaps linked to this request, then release the locks: removeSwap is
    // LOCKS_EXCLUDED and takes its own locks (the mutexes are not recursive).
    std::vector<std::vector<unsigned char>> swap_ids;
    int request_state{0};
    int request_coin_from{0};
    {
        BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
        if (0 != openDB()) {
            return 1;
        }
        if (0 != loadSwapRequestSwaps(swap_ids, request_id)) {
            LOGE("removeRequest: failed to load swaps for request %s", hex_str(request_id).c_str());
            closeDB();
            return 1;
        }
        std::vector<SwapRequestInfo> requests;
        if (0 == getSwapRequestList(requests, &request_id) && !requests.empty()) {
            request_state = requests[0].m_state;
            request_coin_from = requests[0].m_coin_from;
        }
        std::vector<DepositInfo> deposits;
        if (0 != loadDeposits(deposits, {FilterData("swap_request_id", request_id),
                                         FilterData("state", DepositStates::REQUESTED)})) {
            LOGE("removeRequest: failed to load deposits");
            closeDB();
            return 1;
        }
        if (!deposits.empty() && request_state == SwapRequestStates::ACCEPT_SENT) {
            LOGW("removeRequest: deposit %s waits on the accept sent for request %s",
                 hex_str(deposits.front().m_deposit_id).c_str(), hex_str(request_id).c_str());
            closeDB();
            return 4;
        }
        closeDB();
    }

    // A request whose swaps could not go must stay: without it they are
    // unreachable rather than removed.
    for (const auto &swap_id : swap_ids) {
        int swap_rv = removeSwap(swap_id);
        if (0 != swap_rv) {
            LOGE("removeRequest: removeSwap failed for swap %s", hex_str(swap_id).c_str());
            return swap_rv;
        }
    }
    int rv = 0;
    std::vector<std::vector<unsigned char>> no_offer;

    // Remove the request itself once all its swaps are gone
    {
        BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
        if (0 != openDB()) {
            return 1;
        }
        Savepoint step(*this, "remove_request");
        if (!step.isOpen()) {
            LOGE("removeRequest: savepoint failed for request %s", hex_str(request_id).c_str());
            closeDB();
            return 1;
        }
        // Before the swaprequests row: the link rows join on its rowid, which
        // sqlite hands out again to the next request inserted.
        if (0 != removeSwapRequestOutputs(request_id)) {
            LOGE("removeRequest: failed to remove outputs for request %s",
                 hex_str(request_id).c_str());
            rv = 1;
        }
        int released{0};
        if (0 != releaseWalletHolds(released, request_coin_from, request_id)) {
            LOGE("removeRequest: failed to release the wallet outputs held for request %s",
                 hex_str(request_id).c_str());
            rv = 1;
        }
        std::vector<FilterData> link_filters = {FilterData("from_id", request_id)};
        if (0 != removeRows("links", link_filters)) {
            LOGE("removeRequest: failed to remove links for request %s",
                 hex_str(request_id).c_str());
            rv = 1;
        }
        std::vector<FilterData> bridged_filters = {FilterData("request_id", request_id)};
        if (0 != removeRows("offers", bridged_filters)) {
            LOGE("removeRequest: failed to remove bridged offers for request %s",
                 hex_str(request_id).c_str());
            rv = 1;
        }
        std::vector<FilterData> request_filters = {FilterData("swap_request_id", request_id)};
        if (0 != removeRows("swaprequests", request_filters)) {
            LOGE("removeRequest: failed to remove swaprequest %s", hex_str(request_id).c_str());
            rv = 1;
        }
        std::vector<DepositInfo> deposits;
        if (rv == 0 && 0 != loadDeposits(deposits, {FilterData("swap_request_id", request_id)})) {
            LOGE("removeRequest: failed to load deposits");
            rv = 1;
        }
        for (auto &deposit : deposits) {
            if (rv != 0) {
                continue;
            }
            if (deposit.m_state == DepositStates::REQUESTED) {
                deposit.m_state = DepositStates::NO_OFFER;
                no_offer.push_back(deposit.m_deposit_id);
            }
            deposit.m_request_id.clear();
            if (0 != updateDeposit(deposit)) {
                LOGE("removeRequest: failed to update deposit %s",
                     hex_str(deposit.m_deposit_id).c_str());
                rv = 1;
            }
        }
        if (rv != 0) {
            step.rollback();
        } else if (0 != step.release()) {
            LOGE("removeRequest: release failed for request %s", hex_str(request_id).c_str());
            rv = 1;
        }
        closeDB();
    }
    if (rv == 0) {
        for (const auto &deposit_id : no_offer) {
            LOGI("Deposit %s - State changed %s.", hex_str(deposit_id).c_str(),
                 DepositStates::to_str(DepositStates::NO_OFFER));
        }
    }

    // Not gated on the send: the coins are already free.
    if (0 == rv && (request_state == SwapRequestStates::SENT ||
                    request_state == SwapRequestStates::OFFER_RECEIVED ||
                    request_state == SwapRequestStates::ACCEPT_SENT)) {
        npb::RequestRevoke revoke;
        revoke.request_id = request_id;
        if (0 != sendMessage(revoke)) {
            LOGW("removeRequest: revoke not sent for request %s", hex_str(request_id).c_str());
        }
    }

    return rv;
}

int BSXModule::resetState(nlohmann::json &jr)
{
    LOGI("BSXModule::resetState");

    static const char *reset_tables[] = {"swaprequests", "swapinfo", "swaptxns",  "outputs",
                                         "outputlinks",  "eventlog", "actions",   "links",
                                         "blockindex",   "swapkeys", "debug_keys"};

    if (m_settings.m_chain_type != ChainParams::REGTEST) {
        jr["error"] = "resetState is only available on regtest";
        return 1;
    }

    // Stop the main loop before taking any lock.
    const bool was_running = m_running.load();
    if (was_running) {
        m_stopping.store(true);
        m_running.store(false);
        m_cv.notify_all();
        for (auto &t : m_threads) {
            if (t.joinable()) {
                t.join();
            }
        }
        m_threads.clear();
    }

    int rv = 0;
    std::string str_error;
    {
        BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);

        m_watched_scripts.clear();
        m_watched_txns.clear();
        forgetViewKeyWatches();
        m_deposit_scans.clear();
        m_deposit_scans_stopped.clear();
        m_deposit_scans_started = false;
        m_deposit_watches.clear();
        m_merkle_mismatches.clear();
        m_headers_requested.clear();
        m_header_roots_requested.clear();
        m_anchor_checks.clear();
        m_commitment_checks.clear();
        m_anchor_disputes.clear();
        m_reported_swap_errors.clear();
        m_disputed_anchor_servers.clear();
        m_broadcasts.clear();
        m_held_swap_setups.clear();
        m_watched_count = 0;
        m_last_checked_watched = 0;
        m_last_polled = 0;

        // Force a new handshake: the chain anchor is only ever set from its reply.
        m_bridge->finalise();

        // Before the blockindex rows are dropped, so no half loaded index survives.
        for (auto &c_i : coinInterfaces()) {
            if (0 != c_i->resetChainState()) {
                LOGE("resetState: resetChainState failed for %s", c_i->coinTicker());
                str_error = "Failed to reset chain state";
                rv = 3;
            }
            for (auto &client : c_i->chainClients()) {
                client->clearPending();
            }
        }

        if (0 != openDB()) {
            LOGE("resetState: openDB failed");
            str_error = "Failed to open database";
            rv = 3;
        } else {
            for (const char *table : reset_tables) {
                if (0 != removeRows(table, {})) {
                    LOGE("resetState: failed to clear %s", table);
                    str_error = "Failed to clear database";
                    rv = 3;
                }
            }
            closeDB();
        }
    }

    m_stopping.store(false);
    if (was_running) {
        m_running.store(true);
        m_threads.push_back(CoopThread(&BSXModule::mainLoop, this));
    }

    if (rv != 0) {
        jr["error"] = str_error;
        return rv;
    }

    jr["result"] = "ok";
    notifyMessage("info", "State reset");
    return 0;
}

static std::string depositScanKey(int coin_type) { return strprintf("deposit_scan_%d", coin_type); }

static std::string depositScanStateKey(int coin_type)
{
    return strprintf("deposit_scan_state_%d", coin_type);
}

static std::string depositScanStoppedKey(int coin_type)
{
    return strprintf("deposit_scan_stopped_%d", coin_type);
}

static std::string depositSpentKey(int coin_type)
{
    return strprintf("deposit_spent_%d", coin_type);
}

int64_t BSXModule::scanFromTime(int coin_type, int64_t from_time) const
{
    if (m_settings.m_chain_type != ChainParams::MAINNET || from_time <= 0 ||
        from_time >= MAINNET_SCAN_FLOOR) {
        return from_time;
    }
    LOGI("%s scan starts at %s, not %s", Coins::to_str(coin_type),
         unix_to_iso_date(MAINNET_SCAN_FLOOR).c_str(), unix_to_iso_date(from_time).c_str());
    return MAINNET_SCAN_FLOOR;
}

int BSXModule::startDepositScans()
{
    std::map<int64_t, uint32_t> pending;
    openDB();
    std::map<int, int64_t> from_times;
    for (const auto &w : wallets()) {
        auto native = std::dynamic_pointer_cast<NativeWallet>(w);
        if (native && native->haveAccountKey()) {
            from_times[native->coinType()] = -1;
        }
    }
    int64_t birthday{0};
    const int rv_birthday = m_have_main_key ? getKVInt(RESTORE_BIRTHDAY_KEY, birthday) : 2;
    if (rv_birthday == 0) {
        BSX_SCOPED_LOCK lock(m_mtx_view_key_chains);
        for (const auto &[coin_type, chain] : m_view_key_chains) {
            from_times[coin_type] = birthday;
        }
    } else if (rv_birthday != 2) {
        LOGE("startDepositScans: reading the restore birthday failed");
    }
    std::set<int> resume_only;
    {
        BSX_SCOPED_LOCK lock(m_mtx_view_key_chains);
        m_deposit_scans_stopped.clear();
        for (const auto &[coin_type, chain] : m_view_key_chains) {
            int64_t stopped_at{-1};
            if (0 == getKVInt(depositScanStoppedKey(coin_type), stopped_at)) {
                m_deposit_scans_stopped[coin_type] = stopped_at;
            }
            std::string saved;
            if (!from_times.count(coin_type) &&
                0 == getKVString(depositScanStateKey(coin_type), saved)) {
                from_times[coin_type] = -1;
                resume_only.insert(coin_type);
            }
        }
    }
    for (const auto &[coin_type, from_time] : from_times) {
        if (0 == depositScanPending(pending, coin_type)) {
            continue;
        }
        int64_t scanned_at{0};
        int rv = getKVInt(depositScanKey(coin_type), scanned_at);
        if (rv == 0) {
            continue;
        }
        if (rv != 2) {
            LOGE("startDepositScans: reading the scan state failed for %s",
                 Coins::to_str(coin_type));
            continue;
        }
        DepositScan scan;
        scan.m_coin_type = coin_type;
        scan.m_from_time = scanFromTime(coin_type, from_time);
        if (0 != loadKeyBirthday(scan.m_since)) {
            LOGE("startDepositScans: reading the key's birthday failed");
        }
        auto c_i = ci(coin_type);
        if (c_i && c_i->viewKeyChain() && 0 != loadViewKeyDepositScan(scan) &&
            resume_only.count(coin_type)) {
            continue;
        }
        if (c_i && !c_i->viewKeyChain()) {
            loadUtxoDepositScan(scan);
        }
        m_deposit_scans.push_back(scan);
        LOGI("Scanning the %s deposit chain", Coins::to_str(scan.m_coin_type));
    }
    closeDB();
    return 0;
}

void BSXModule::checkViewKeyDepositScans(int64_t now)
{
    for (auto it = m_deposit_scans.begin(); it != m_deposit_scans.end();) {
        auto c_i = ci(it->m_coin_type);
        if (!c_i || !c_i->viewKeyChain()) {
            ++it;
            continue;
        }
        bool done{false};
        checkViewKeyDepositScan(done, *it, now);
        it = done ? m_deposit_scans.erase(it) : std::next(it);
    }
}

int BSXModule::checkDepositScans(int64_t now)
{
    if (!m_deposit_scans_started) {
        m_deposit_scans_started = true;
        startDepositScans();
    }
    for (auto it = m_deposit_scans.begin(); it != m_deposit_scans.end();) {
        auto &scan = *it;
        auto ci_scan = ci(scan.m_coin_type);
        if (ci_scan && ci_scan->viewKeyChain()) {
            ++it;
            continue;
        }
        auto native = std::dynamic_pointer_cast<NativeWallet>(wallet(scan.m_coin_type));
        if (!native) {
            it = m_deposit_scans.erase(it);
            continue;
        }
        const int64_t scan_end = scan.m_highest_used + 1 + DEPOSIT_SCAN_GAP_LIMIT;
        if (scan.m_pending.empty() && scan.m_fetching.empty() && scan.m_unspent.empty() &&
            scan.m_next_index >= scan_end) {
            if (scan.m_unproven) {
                LOGW("Scanned the %s deposit chain to index %" PRId64
                     ", but an index's history showed no payment, so it scans again at start",
                     Coins::to_str(scan.m_coin_type), scan.m_highest_used);
                if (scan.m_rescan) {
                    DepositScan again;
                    again.m_coin_type = scan.m_coin_type;
                    again.m_rescan = true;
                    saveUtxoDepositScan(again);
                } else {
                    openDB();
                    deleteKVString(depositScanStateKey(scan.m_coin_type));
                    closeDB();
                }
                it = m_deposit_scans.erase(it);
                continue;
            }
            openDB();
            int rv = setKVInt(depositScanKey(scan.m_coin_type), now);
            if (rv == 0) {
                deleteKVString(depositScanStateKey(scan.m_coin_type));
            }
            closeDB();
            if (rv != 0) {
                LOGE("checkDepositScans: recording the %s scan failed",
                     Coins::to_str(scan.m_coin_type));
                ++it;
                continue;
            }
            LOGI("Scanned the %s deposit chain, highest used index %" PRId64,
                 Coins::to_str(scan.m_coin_type), scan.m_highest_used);
            it = m_deposit_scans.erase(it);
            continue;
        }
        while (scan.m_next_index < scan_end) {
            scan.m_pending[m_watched_count++] = scan.m_next_index++;
        }
        saveUtxoDepositScan(scan);
        auto ec = getElectrumClient(scan.m_coin_type);
        if (ec && ec->live(now)) {
            for (const auto &[watched_id, index] : scan.m_pending) {
                if (ec->waitingForResponse(watched_id, ElectrumMessageTypes::GET_HISTORY)) {
                    continue;
                }
                std::vector<unsigned char> script;
                if (0 != native->getDepositScript(script, index)) {
                    LOGE("checkDepositScans: no script for %s deposit index %u",
                         Coins::to_str(scan.m_coin_type), index);
                    continue;
                }
                ec->watchSince(script, scan.m_since);
                ec->getHistory(watched_id, script);
            }
            for (const auto &[watched_id, fetch] : scan.m_fetching) {
                if (!ec->waitingForResponse(watched_id, ElectrumMessageTypes::DEPOSIT_SCAN_TX)) {
                    ec->getTransaction(watched_id, fetch.m_txid,
                                       ElectrumMessageTypes::DEPOSIT_SCAN_TX);
                }
            }
            for (const auto &[watched_id, index] : scan.m_unspent) {
                std::vector<unsigned char> script;
                if (!ec->waitingForResponse(watched_id,
                                            ElectrumMessageTypes::DEPOSIT_SCAN_UNSPENT) &&
                    0 == native->getDepositScript(script, index)) {
                    ec->watchSince(script, scan.m_since);
                    ec->listUnspent(watched_id, script, ElectrumMessageTypes::DEPOSIT_SCAN_UNSPENT);
                }
            }
        }
        ++it;
    }
    return 0;
}

void BSXModule::depositScanInfo(nlohmann::json &j, const DepositScan &scan, bool view_key) const
{
    if (!view_key) {
        j["state"] = "scanning";
        j["rescan"] = scan.m_rescan;
        j["next_index"] = scan.m_next_index;
        j["to_index"] = scan.m_highest_used + 1 + DEPOSIT_SCAN_GAP_LIMIT;
        return;
    }
    const char *state =
        scan.m_from_height < 0     ? "searching"
        : !scan.m_catching.empty() ? "catching_up"
        : scan.m_watching.empty() && scan.m_restore.empty() && !scan.m_checking.empty()
            ? "checking"
            : "scanning";
    j["state"] = state;
    j["rescan"] = scan.m_rescan;
    if (scan.m_from_height < 0 && scan.m_from_time >= 0) {
        j["from_date"] = unix_to_iso_date(scan.m_from_time);
    }
    j["from_height"] = scan.m_pass_from >= 0 ? scan.m_pass_from : scan.m_from_height;
    j["to_height"] = scan.m_pass_to;
    j["next_index"] = scan.m_next_index;
    j["highest_used"] = scan.m_highest_used;
}

int BSXModule::depositScanPending(std::map<int64_t, uint32_t> &pending, int coin_type) const
{
    for (const auto &scan : m_deposit_scans) {
        if (scan.m_coin_type == coin_type) {
            pending = scan.m_pending;
            return 0;
        }
    }
    return 2;
}

int BSXModule::depositScanFetching(std::map<int64_t, uint32_t> &fetching, int coin_type) const
{
    for (const auto &scan : m_deposit_scans) {
        if (scan.m_coin_type == coin_type) {
            fetching.clear();
            for (const auto &[watched_id, fetch] : scan.m_fetching) {
                fetching[watched_id] = fetch.m_index;
            }
            return 0;
        }
    }
    return 2;
}

int BSXModule::depositScanUnspent(std::map<int64_t, uint32_t> &unspent, int coin_type) const
{
    for (const auto &scan : m_deposit_scans) {
        if (scan.m_coin_type == coin_type) {
            unspent = scan.m_unspent;
            return 0;
        }
    }
    return 2;
}

int BSXModule::rescanDepositChain(int coin_type, int64_t from_height, const std::string &from_date)
{
    int64_t from_time{-1};
    if (!from_date.empty() &&
        (0 != iso_date_to_unix(from_time, from_date) || from_time > getTime())) {
        LOGE("rescanDepositChain: unusable date '%s'", from_date.c_str());
        return 4;
    }
    BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
    auto c_i = ci(coin_type);
    const bool view_key = c_i && c_i->viewKeyChain();
    auto native = std::dynamic_pointer_cast<NativeWallet>(wallet(coin_type));
    if (view_key && from_height < 0 && from_time < 0) {
        LOGE("rescanDepositChain: %s needs a height or a date to scan from", c_i->coinTicker());
        return 3;
    }
    if (view_key ? !m_have_main_key : (!native || !native->haveAccountKey())) {
        LOGE("rescanDepositChain: no native wallet for coin %d", coin_type);
        return 1;
    }
    std::map<int64_t, uint32_t> pending;
    if (0 == depositScanPending(pending, coin_type)) {
        return 2;
    }
    DepositScan scan;
    scan.m_coin_type = coin_type;
    scan.m_from_height = view_key ? from_height : -1;
    scan.m_from_time = view_key && from_height < 0 ? scanFromTime(coin_type, from_time) : -1;
    scan.m_since = from_time;
    if (from_time <= 0) {
        openDB();
        loadKeyBirthday(scan.m_since);
        closeDB();
    }
    scan.m_rescan = true;
    if (view_key) {
        scan.m_save_due = true;
        saveViewKeyDepositScan(scan, -1);
    } else {
        saveUtxoDepositScan(scan);
    }
    if (view_key ? !scan.m_save_due : !scan.m_saved_state.empty()) {
        openDB();
        int rv = deleteKVInt(depositScanKey(coin_type));
        if (rv == 0 && view_key) {
            rv = deleteKVInt(depositScanStoppedKey(coin_type));
        }
        closeDB();
        if (rv != 0) {
            LOGE("rescanDepositChain: clearing the %s scan record failed",
                 Coins::to_str(coin_type));
        }
    }
    m_deposit_scans_stopped.erase(coin_type);
    m_deposit_scans.push_back(scan);
    LOGI("Rescanning the %s deposit chain", Coins::to_str(coin_type));
    return 0;
}

int BSXModule::stopDepositScan(int64_t &stopped_at, int coin_type)
{
    stopped_at = -1;
    BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
    auto c_i = ci(coin_type);
    if (!c_i || !c_i->viewKeyChain()) {
        return 3;
    }
    const auto it = std::find_if(
        m_deposit_scans.begin(), m_deposit_scans.end(),
        [coin_type](const DepositScan &scan) { return scan.m_coin_type == coin_type; });
    if (it == m_deposit_scans.end()) {
        return 2;
    }
    if (it->m_from_height >= 0) {
        int64_t scanned{-1};
        withViewKeyChain(coin_type, [&](ViewKeyChain &chain) {
            scanned = chain.scannedHeight();
            return 0;
        });
        stopped_at = std::max<int64_t>(it->m_from_height, scanned - VIEW_KEY_SCAN_RESUME_MARGIN);
    }
    openDB();
    int rv = setKVInt(depositScanKey(coin_type), getTime());
    if (rv == 0) {
        rv = stopped_at >= 0 ? setKVInt(depositScanStoppedKey(coin_type), stopped_at)
                             : deleteKVInt(depositScanStoppedKey(coin_type));
    }
    if (rv == 0) {
        rv = deleteKVString(depositScanStateKey(coin_type));
    }
    closeDB();
    if (rv != 0) {
        LOGE("stopDepositScan: recording the stopped %s scan failed", c_i->coinTicker());
        return 1;
    }
    forgetDepositScan(*it);
    m_deposit_scans.erase(it);
    withViewKeyChain(coin_type, [&](ViewKeyChain &chain) {
        chain.releaseHold();
        return 0;
    });
    if (stopped_at >= 0) {
        m_deposit_scans_stopped[coin_type] = stopped_at;
    } else {
        m_deposit_scans_stopped.erase(coin_type);
    }
    LOGI("Stopped the %s deposit scan at height %" PRId64, c_i->coinTicker(), stopped_at);
    return 0;
}

int BSXModule::depositLockFee(int64_t &fee, int coin_type,
                              const std::vector<SwapFeeOutput> &fee_outputs, size_t num_inputs,
                              int64_t fee_rate, const std::vector<unsigned char> *change_script)
{
    auto c_i = ci(coin_type);
    if (!c_i || num_inputs < 1) {
        return 1;
    }
    if (c_i->viewKeyChain()) {
        uint64_t lock_fee{0};
        if (0 != viewKeyLockFee(lock_fee, coin_type, num_inputs, fee_outputs.size())) {
            return 2;
        }
        fee = (int64_t)lock_fee;
        return 0;
    }
    if (fee_rate <= 0) {
        return 2;
    }
    // Priced as the lock tx it funds, with no change: the deposit is spent whole
    auto tx = c_i->getTransaction();
    std::vector<std::vector<std::vector<unsigned char>>> witness_stacks(num_inputs);
    for (auto &witness_stack : witness_stacks) {
        tx->m_vin.push_back(tx->makeInput());
        if (0 != c_i->getP2WPKHDummyWitness(witness_stack)) {
            return 1;
        }
    }
    auto lock_output = tx->makeOutput();
    const int lock_rv = c_i->canHoldLockA()
                            ? c_i->getScriptDest(*lock_output->script(), {})
                            : c_i->getScriptForPubkeyHash(*lock_output->script(),
                                                          std::vector<unsigned char>(20, 0));
    if (lock_rv != 0) {
        return 1;
    }
    tx->m_vout.push_back(std::move(lock_output));
    for (const auto &fee_output : fee_outputs) {
        auto txout = tx->makeOutput();
        *txout->script() = fee_output.m_script;
        tx->m_vout.push_back(std::move(txout));
    }
    if (change_script) {
        auto change = tx->makeOutput();
        *change->script() = *change_script;
        tx->m_vout.push_back(std::move(change));
    }
    const int64_t vsize =
        c_i->getTxVSize(tx.get(), 0, c_i->getWitnessStackSerialisedLength(witness_stacks));
    fee = CoinInterface::feeForVSize(fee_rate, vsize);
    return 0;
}

int64_t BSXModule::spendAllAmount(int64_t total, int64_t lock_fee,
                                  const std::vector<SwapFeeOutput> &fee_outputs)
{
    int64_t total_bps{0};
    for (const auto &fee_output : fee_outputs) {
        total_bps += fee_output.m_bps;
    }
    auto spent = [&](int64_t amount) {
        int64_t sum = amount + lock_fee;
        for (const auto &fee_output : fee_outputs) {
            sum += feeValue(amount, fee_output.m_bps);
        }
        return sum;
    };
    const int64_t net = total - lock_fee, per = 10000 + total_bps;
    int64_t amount = std::max<int64_t>(0, (net / per) * 10000 + (net % per) * 10000 / per);
    while (spent(amount + 1) <= total) {
        amount++;
    }
    while (amount > 0 && spent(amount) > total) {
        amount--;
    }
    return amount;
}

int BSXModule::depositAmountDue(int64_t &amount_due, int coin_type, int coin_to, int64_t amount)
{
    std::vector<SwapFeeOutput> fee_outputs;
    if (0 != getSwapFeeOutputs(fee_outputs, coin_type, coin_to, amount)) {
        return 1;
    }
    auto c_i = ci(coin_type);
    if (!c_i) {
        return 1;
    }
    int64_t lock_fee{0};
    const int rv = depositLockFee(lock_fee, coin_type, fee_outputs, 1, c_i->m_est_fee_rate);
    if (rv != 0) {
        return rv;
    }
    amount_due = amount + lock_fee;
    for (const auto &fee_output : fee_outputs) {
        amount_due += fee_output.m_value;
    }
    return 0;
}

static bool refundAddressOpen(const DepositInfo &deposit, bool request_active)
{
    return deposit.m_refund_address.empty() &&
           (DepositStates::watched(deposit.m_state) ||
            (deposit.m_state == DepositStates::SPENT && request_active));
}

int BSXModule::depositJson(nlohmann::json &jd, const DepositInfo &deposit, int64_t unconfirmed,
                           const std::vector<DepositUtxo> &payments, bool watched,
                           bool request_active)
{
    auto c_i = ci(deposit.m_coin_type);
    std::string address;
    if (!c_i || 0 != c_i->getAddressForScript(address, deposit.m_script)) {
        return 1;
    }
    jd["deposit_id"] = hex_str(deposit.m_deposit_id);
    jd["coin"] = Coins::to_str(deposit.m_coin_type);
    jd["address"] = address;
    jd["state"] = DepositStates::to_str(deposit.m_state);
    jd["cancelled"] = deposit.m_cancelled;
    jd["amount_due"] = formatAmount(deposit.m_coin_type, deposit.m_amount_due);
    jd["received"] = formatAmount(deposit.m_coin_type, deposit.m_received);
    jd["unconfirmed"] = formatAmount(deposit.m_coin_type, unconfirmed);
    nlohmann::json payments_j = nlohmann::json::array();
    for (const auto &payment : payments) {
        payments_j.push_back({{"txid", hex_str(payment.m_txid)},
                              {"vout", payment.m_vout},
                              {"amount", formatAmount(deposit.m_coin_type, payment.m_value)},
                              {"height", payment.m_height}});
    }
    jd["payments"] = std::move(payments_j);
    const int64_t remaining =
        std::max<int64_t>(0, deposit.m_amount_due - deposit.m_received - unconfirmed);
    jd["remaining"] = formatAmount(deposit.m_coin_type, remaining);
    jd["payable"] =
        watched &&
        (deposit.m_state == DepositStates::WAITING || deposit.m_state == DepositStates::SEEN ||
         deposit.m_state == DepositStates::SHORT) &&
        remaining > 0 && getTime() < deposit.m_expire_at;
    jd["refund_address"] = deposit.m_refund_address;
    jd["refund_address_open"] = refundAddressOpen(deposit, request_active);
    if (deposit.m_coin_to != 0) {
        jd["coin_to"] = Coins::to_str(deposit.m_coin_to);
        jd["min_amount_to"] = formatAmount(deposit.m_coin_to, deposit.m_min_amount_to);
        jd["address_to"] = deposit.m_address_to;
    }
    jd["created_at"] = deposit.m_created_at;
    jd["expire_at"] = deposit.m_expire_at;
    if (!deposit.m_request_id.empty()) {
        jd["request_id"] = hex_str(deposit.m_request_id);
    }
    if (!deposit.m_sweep_txid.empty()) {
        jd["sweep_txid"] = hex_str(deposit.m_sweep_txid);
    }
    return 0;
}

int BSXModule::createDeposit(nlohmann::json &jr, const DepositOptions &options)
{
    if (!npb::validReferrer(options.m_referrer)) {
        jr["error"] = "Invalid referrer";
        return 1;
    }
    if (!validOfferLimits(options.m_min_reputation, options.m_min_lock_time)) {
        jr["error"] = "Invalid min_reputation or min_lock_time";
        return 1;
    }
    auto native = std::dynamic_pointer_cast<NativeWallet>(wallet(options.m_coin_from));
    auto ci_from = ci(options.m_coin_from);
    auto ci_to = ci(options.m_coin_to);
    const bool view_key = ci_from && ci_from->viewKeyChain();
    if (!ci_from || (!native && !view_key)) {
        jr["error"] = "No native wallet for the coin";
        return 1;
    }
    if (view_key && viewKeyChainHeight(options.m_coin_from) < 0) {
        jr["error"] = strprintf("No %s chain height yet", ci_from->coinTicker());
        return 1;
    }
    if (!ci_to) {
        jr["error"] = "Unknown coin to";
        return 1;
    }
    if (options.m_amount_from <= 0 || options.m_min_amount_to <= 0) {
        jr["error"] = "Invalid amounts";
        return 1;
    }
    if (options.m_amount_from <= ci_from->dustThreshold()) {
        jr["error"] = "amount_from is too small to spend";
        return 1;
    }
    std::string floor_error;
    if (0 != checkViewKeyFloor(floor_error, options.m_coin_from, options.m_amount_from,
                               "amount_from") ||
        0 != checkViewKeyFloor(floor_error, options.m_coin_to, options.m_min_amount_to,
                               "min_amount_to")) {
        jr["error"] = floor_error;
        return 1;
    }
    std::vector<unsigned char> script_to;
    if (const char *error = refundAddressError(*ci_from, options.m_refund_address)) {
        jr["error"] = error;
        return 1;
    }
    if (0 != ci_to->getScriptForAddress(script_to, options.m_address_to)) {
        jr["error"] = "Invalid address_to";
        return 1;
    }

    int64_t amount_due{0};
    {
        BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
        std::map<int64_t, uint32_t> pending;
        if (0 == depositScanPending(pending, options.m_coin_from)) {
            jr["error"] = "The deposit chain is still being scanned";
            return 1;
        }
        if (0 != openDB()) {
            jr["error"] = "Could not open the database";
            return 1;
        }
        std::string str_error;
        if (0 != checkFeeCap(options.m_coin_from, options.m_coin_to, str_error) ||
            0 != checkFundingDust(options.m_coin_from, options.m_coin_to, options.m_amount_from,
                                  str_error) ||
            0 != checkReceiveDust(options.m_coin_from, options.m_coin_to, options.m_min_amount_to,
                                  str_error)) {
            closeDB();
            jr["error"] = str_error;
            return 1;
        }
        const int rv = depositAmountDue(amount_due, options.m_coin_from, options.m_coin_to,
                                        options.m_amount_from);
        closeDB();
        if (rv == 2) {
            jr["error"] = "No fee estimate yet";
            return 1;
        }
        if (rv != 0) {
            jr["error"] = "Could not price the deposit";
            return 1;
        }
    }

    DepositInfo deposit;
    std::vector<unsigned char> pubkey;
    std::string deposit_address;
    deposit.m_coin_type = options.m_coin_from;
    if (view_key) {
        BSX_SCOPED_LOCK lock(m_mtx_db);
        const int rv = 0 == openDB() ? newViewKeyDeposit(deposit) : 1;
        closeDB();
        if (rv != 0) {
            jr["error"] = "Could not derive a deposit key";
            return 1;
        }
    } else if (0 != native->getNewDepositKey(pubkey, deposit.m_deposit_id) ||
               0 != ci_from->getScriptForPubkeyHash(deposit.m_script, deposit.m_deposit_id) ||
               0 != ci_from->getAddressForScript(deposit_address, deposit.m_script)) {
        jr["error"] = "Could not derive a deposit key";
        return 1;
    }
    deposit.m_coin_type = options.m_coin_from;
    deposit.m_created_at = getTime();
    deposit.m_expire_at = deposit.m_created_at + DEPOSIT_VALID_SECONDS;
    deposit.m_state = DepositStates::WAITING;
    deposit.m_amount_due = amount_due;
    deposit.m_refund_address = options.m_refund_address;
    deposit.m_coin_to = options.m_coin_to;
    deposit.m_min_amount_to = options.m_min_amount_to;
    deposit.m_address_to = options.m_address_to;
    deposit.m_referrer = options.m_referrer;
    deposit.m_min_reputation = options.m_min_reputation;
    deposit.m_min_lock_time = options.m_min_lock_time;
    deposit.m_created_height =
        view_key ? (int)std::max<int64_t>(viewKeyChainHeight(options.m_coin_from), 0)
                 : std::max(ci_from->getChainHeight(), 0);
    {
        BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
        if (0 != openDB()) {
            jr["error"] = "Could not open the database";
            return 1;
        }
        Savepoint step(*this, "create_deposit");
        if (!step.isOpen() || 0 != saveDeposit(deposit)) {
            step.rollback();
            closeDB();
            jr["error"] = "Could not store the deposit";
            return 1;
        }
        if (0 != addDepositWatch(deposit)) {
            step.rollback();
            closeDB();
            jr["error"] = "Could not watch the deposit";
            return 1;
        }
        if (0 != step.release()) {
            int64_t watched_id;
            if (0 == depositWatchId(watched_id, deposit.m_deposit_id)) {
                dropDepositWatch(watched_id);
            }
            closeDB();
            jr["error"] = "Could not store the deposit";
            return 1;
        }
        closeDB();
        if (!view_key) {
            ci_from->keepBlockIndexFrom(depositLowestHeight(deposit.m_created_height));
        }
    }
    LOGI("Deposit %s created, %s due", hex_str(deposit.m_deposit_id).c_str(),
         formatAmount(deposit.m_coin_type, amount_due).c_str());
    return depositJson(jr, deposit, 0, {}, true, false);
}

int BSXModule::listDeposits(nlohmann::json &jr)
{
    std::vector<DepositInfo> deposits;
    std::vector<int64_t> unconfirmed;
    std::vector<std::vector<DepositUtxo>> payments;
    std::vector<bool> watched;
    std::vector<bool> request_active;
    std::vector<nlohmann::json> pending;
    {
        BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
        if (0 != openDB()) {
            return 1;
        }
        int rv = loadDeposits(deposits);
        for (size_t i = 0; rv == 0 && i < deposits.size(); ++i) {
            bool active{false};
            if (deposits[i].m_state == DepositStates::SPENT && !deposits[i].m_request_id.empty()) {
                rv = requestHasActiveSwaps(active, deposits[i].m_request_id);
            }
            request_active.push_back(active);
        }
        closeDB();
        if (rv != 0) {
            return 1;
        }
        for (const auto &deposit : deposits) {
            unconfirmed.push_back(depositUnconfirmed(deposit.m_deposit_id));
            payments.push_back(depositPayments(deposit.m_deposit_id));
            watched.push_back(depositHasWatch(deposit.m_deposit_id));
            uint64_t confirms{0}, needed{0};
            pending.push_back(
                depositConfirms(confirms, needed, deposit)
                    ? nlohmann::json{{"confirms", confirms}, {"confirms_needed", needed}}
                    : nlohmann::json::object());
        }
    }
    nlohmann::json list = nlohmann::json::array();
    for (size_t i = 0; i < deposits.size(); ++i) {
        nlohmann::json jd;
        if (0 == depositJson(jd, deposits[i], unconfirmed[i], payments[i], watched[i],
                             request_active[i])) {
            jd.update(pending[i]);
            list.push_back(std::move(jd));
        }
    }
    jr["deposits"] = std::move(list);
    return 0;
}

int BSXModule::requestOffersEstimate(nlohmann::json &jr, const DepositOptions &options)
{
    auto ci_from = ci(options.m_coin_from);
    if (!ci_from || !ci(options.m_coin_to) || options.m_coin_from == options.m_coin_to) {
        jr["error"] = "Unknown coin";
        return 1;
    }
    if (options.m_amount_from <= 0 || options.m_min_amount_to <= 0) {
        jr["error"] = "Invalid amounts";
        return 1;
    }
    if (!validOfferLimits(options.m_min_reputation, options.m_min_lock_time)) {
        jr["error"] = "Invalid min_reputation or min_lock_time";
        return 1;
    }
    npb::OffersEstimateRequest request;
    request.coin_type_from = options.m_coin_from;
    request.coin_type_to = options.m_coin_to;
    request.amount_from = options.m_amount_from;
    request.min_amount_to = options.m_min_amount_to;
    request.spend_all = 1;
    request.wait_seconds =
        (std::max(ci_from->m_blocks_confirmed, 1) + 1) * ci_from->targetSpacing();
    if (connectionProtocolVersion() >= npb::PROTOCOL_OFFER_LIMITS) {
        request.min_reputation = options.m_min_reputation;
        request.min_lock_time = options.m_min_lock_time;
    }
    std::vector<unsigned char> request_bytes;
    if (0 != request.to_bytes(request_bytes)) {
        jr["error"] = "Could not encode the estimate request";
        return 1;
    }

    const int64_t now = getTime();
    BSX_SCOPED_LOCK lock(m_mtx_db);
    auto last = m_offers_estimates.find(m_last_offers_estimate_id);
    if (last != m_offers_estimates.end() &&
        now - last->second.m_sent_at < OFFERS_ESTIMATE_INTERVAL) {
        if (request_bytes == m_last_offers_estimate_request) {
            jr["message_id"] = hex_str(last->first.data(), last->first.size());
            return 0;
        }
        jr["error"] = "Asked too soon";
        jr["retry_in"] = last->second.m_sent_at + OFFERS_ESTIMATE_INTERVAL - now;
        return 1;
    }
    std::vector<unsigned char> message_id;
    if (0 != sendMessage(request, &message_id)) {
        jr["error"] = "Not connected to the swap server";
        return 1;
    }
    for (auto it = m_offers_estimates.begin(); it != m_offers_estimates.end();) {
        if (now - it->second.m_sent_at > OFFERS_ESTIMATE_KEEP_SECONDS) {
            it = m_offers_estimates.erase(it);
        } else {
            ++it;
        }
    }
    m_offers_estimates[message_id].m_sent_at = now;
    m_last_offers_estimate_id = message_id;
    m_last_offers_estimate_request = std::move(request_bytes);
    jr["message_id"] = hex_str(message_id.data(), message_id.size());
    return 0;
}

int BSXModule::getOffersEstimate(nlohmann::json &jr, const std::vector<unsigned char> &message_id)
{
    const int64_t now = getTime();
    BSX_SCOPED_LOCK lock(m_mtx_db);
    auto it = m_offers_estimates.find(message_id);
    if (it == m_offers_estimates.end()) {
        jr["error"] = "Unknown estimate";
        return 1;
    }
    if (it->second.m_answered) {
        const auto &answer = it->second.m_answer;
        jr["state"] = "answered";
        jr["num_private"] = answer.num_private;
        jr["num_providers"] = answer.num_providers;
        jr["num_bridged"] = answer.num_bridged;
        jr["num_below_minimum"] = answer.num_below_minimum;
    } else if (now - it->second.m_sent_at >= OFFERS_ESTIMATE_TIMEOUT) {
        jr["state"] = "none";
    } else {
        jr["state"] = "waiting";
    }
    return 0;
}

int BSXModule::activateDeposits()
{
    BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
    std::vector<DepositInfo> deposits;
    if (0 != openDB()) {
        return 1;
    }
    if (0 != loadDeposits(deposits)) {
        closeDB();
        return 1;
    }
    const int64_t now = getTime();
    for (const auto &deposit : deposits) {
        if (depositWatched(deposit, now)) {
            addDepositWatch(deposit);
            auto c_i = ci(deposit.m_coin_type);
            if (c_i && !c_i->viewKeyChain()) {
                c_i->keepBlockIndexFrom(depositLowestHeight(deposit.m_created_height));
            }
        }
    }
    closeDB();
    return 0;
}

int BSXModule::addDepositWatch(const DepositInfo &deposit)
{
    for (const auto &watch : m_deposit_watches) {
        if (watch.m_deposit_id == deposit.m_deposit_id) {
            return 0;
        }
    }
    DepositWatch watch;
    watch.m_watched_id = m_watched_count++;
    watch.m_coin_type = deposit.m_coin_type;
    watch.m_deposit_id = deposit.m_deposit_id;
    watch.m_script = deposit.m_script;
    watch.m_since = deposit.m_created_at;
    watch.m_created_height = deposit.m_created_height;
    auto c_i = ci(deposit.m_coin_type);
    if (c_i && c_i->viewKeyChain()) {
        secure_bytes spend_key;
        ViewKeyLock lock;
        if (0 != viewKeyDepositKeys(spend_key, lock.m_view_key, deposit) ||
            0 != c_i->getPubkey(lock.m_spend_pubkey, spend_key)) {
            LOGE("addDepositWatch: no keys for deposit %s", hex_str(deposit.m_deposit_id).c_str());
            return 1;
        }
        lock.m_start_height = (uint64_t)depositLowestHeight(deposit.m_created_height);
        if (deposit.m_scan_height > 0 && (uint64_t)deposit.m_scan_height > lock.m_start_height) {
            lock.m_start_height = (uint64_t)deposit.m_scan_height;
            watch.m_saved_resume = deposit.m_scan_height;
        }
        watch.m_view_key_id = m_next_view_key_id++;
        if (0 != withViewKeyChain(deposit.m_coin_type, [&](ViewKeyChain &chain) {
                chain.watchLock(watch.m_view_key_id, lock);
                return 0;
            })) {
            LOGW("addDepositWatch: no %s chain for deposit %s", c_i->coinTicker(),
                 hex_str(deposit.m_deposit_id).c_str());
            return 1;
        }
    }
    m_deposit_watches.push_back(std::move(watch));
    return 0;
}

bool BSXModule::depositWatched(const DepositInfo &deposit, int64_t now) const
{
    return DepositStates::watched(deposit.m_state) ||
           now < deposit.m_expire_at + DEPOSIT_LATE_SECONDS;
}

int BSXModule::depositWatchId(int64_t &watched_id,
                              const std::vector<unsigned char> &deposit_id) const
{
    for (const auto &watch : m_deposit_watches) {
        if (watch.m_deposit_id == deposit_id) {
            watched_id = watch.m_watched_id;
            return 0;
        }
    }
    return 2;
}

int BSXModule::depositViewKeyId(int64_t &view_key_id,
                                const std::vector<unsigned char> &deposit_id) const
{
    for (const auto &watch : m_deposit_watches) {
        if (watch.m_deposit_id == deposit_id && watch.m_view_key_id != 0) {
            view_key_id = watch.m_view_key_id;
            return 0;
        }
    }
    return 2;
}

bool BSXModule::depositConfirms(uint64_t &confirms, uint64_t &needed, const DepositInfo &deposit)
{
    int64_t view_key_id{0};
    if (0 != depositViewKeyId(view_key_id, deposit.m_deposit_id)) {
        return false;
    }
    std::vector<ViewKeyOutput> found;
    int64_t tip{-1};
    withViewKeyChain(deposit.m_coin_type, [&](ViewKeyChain &chain) {
        found = chain.outputs(view_key_id);
        tip = chain.chainHeight();
        needed = chain.spendableDepth();
        return 0;
    });
    uint64_t height{0};
    for (const auto &output : found) {
        if (!output.m_spendable && output.m_height > height &&
            !hasSpentOutpoint(deposit.m_spent_outpoints, output.m_txid, output.m_index)) {
            height = output.m_height;
        }
    }
    if (height == 0 || tip < 0) {
        return false;
    }
    confirms = (uint64_t)tip >= height ? (uint64_t)tip - height + 1 : 0;
    return true;
}

int64_t BSXModule::depositUnconfirmed(const std::vector<unsigned char> &deposit_id) const
{
    for (const auto &watch : m_deposit_watches) {
        if (watch.m_deposit_id == deposit_id) {
            return watch.m_unconfirmed;
        }
    }
    return 0;
}

std::vector<DepositUtxo>
BSXModule::depositPayments(const std::vector<unsigned char> &deposit_id) const
{
    for (const auto &watch : m_deposit_watches) {
        if (watch.m_deposit_id == deposit_id) {
            return watch.m_utxos;
        }
    }
    return {};
}

bool BSXModule::depositHasWatch(const std::vector<unsigned char> &deposit_id) const
{
    int64_t watched_id;
    return 0 == depositWatchId(watched_id, deposit_id);
}

int BSXModule::checkDepositWatches(int64_t now)
{
    std::vector<int64_t> closed;
    for (auto &watch : m_deposit_watches) {
        auto c_i = ci(watch.m_coin_type);
        if (c_i && c_i->viewKeyChain()) {
            int64_t scanned{-1};
            bool found{false};
            withViewKeyChain(watch.m_coin_type, [&](ViewKeyChain &chain) {
                scanned = chain.scannedHeight();
                for (const auto &output : chain.outputs(watch.m_view_key_id)) {
                    found |=
                        !hasSpentOutpoint(watch.m_swept_outpoints, output.m_txid, output.m_index);
                }
                return 0;
            });
            // Found outputs live only in the scan, so a restart has to scan their blocks again
            const int64_t resume = scanned - VIEW_KEY_SCAN_RESUME_MARGIN;
            if (!found && resume > watch.m_saved_resume && 0 == openDB()) {
                if (0 == updateTableData("deposits", {FieldData("scan_height", resume)},
                                         {FilterData("deposit_id", watch.m_deposit_id)})) {
                    watch.m_saved_resume = resume;
                }
                closeDB();
            }
            bool remove{false};
            settleDeposit(remove, watch);
            if (remove) {
                closed.push_back(watch.m_watched_id);
            }
            continue;
        }
        auto ec = getElectrumClient(watch.m_coin_type);
        if (!ec || ec->waitingForResponse(watch.m_watched_id, ElectrumMessageTypes::LIST_UNSPENT)) {
            continue;
        }
        ec->watchSince(watch.m_script, watch.m_since);
        ec->listUnspent(watch.m_watched_id, watch.m_script);
    }
    for (const int64_t watched_id : closed) {
        dropDepositWatch(watched_id);
    }
    return 0;
}

static void appendOutpoint(std::vector<unsigned char> &out, const unsigned char *txid, int vout)
{
    out.insert(out.end(), txid, txid + 32);
    out.resize(out.size() + 4);
    WriteLE32(out.data() + out.size() - 4, vout);
}

static bool hasOutpoint(const std::vector<unsigned char> &outpoints, const OutPoint &outpoint)
{
    for (size_t o = 0; o + 36 <= outpoints.size(); o += 36) {
        if (0 == memcmp(outpoints.data() + o, outpoint.txid(), 32) &&
            ReadLE32(outpoints.data() + o + 32) == uint32_t(outpoint.vout())) {
            return true;
        }
    }
    return false;
}

static std::shared_ptr<OutPoint> depositOutpoint(const CoinInterface &c_i, const DepositUtxo &utxo)
{
    std::vector<unsigned char> bytes(utxo.m_txid.rbegin(), utxo.m_txid.rend());
    for (int i = 0; i < 4; i++) {
        bytes.push_back((utxo.m_vout >> (8 * i)) & 0xff);
    }
    auto outpoint = c_i.getOutpoint();
    if (outpoint->from_bytes(bytes.data(), bytes.size()) <= 0) {
        return nullptr;
    }
    return outpoint;
}

int BSXModule::broadcastSweep(const DepositInfo &deposit)
{
    auto ec = getElectrumClient(deposit.m_coin_type);
    if (!ec) {
        return 1;
    }
    return broadcastTx(deposit.m_coin_type, -(++m_deposit_broadcasts), deposit.m_sweep_tx);
}

int BSXModule::processDepositUnspent(bool &remove, DepositWatch &watch,
                                     const nlohmann::json &unspent)
{
    std::vector<DepositUtxo> listed;
    for (const auto &entry : unspent) {
        DepositUtxo utxo;
        if (0 != decode_hex(utxo.m_txid, entry.value("tx_hash", "")) || utxo.m_txid.size() != 32) {
            LOGW("processDepositUnspent: malformed tx_hash");
            return 1;
        }
        utxo.m_vout = entry.value("tx_pos", 0);
        utxo.m_height = entry.value("height", 0);
        const bool repeated = std::any_of(listed.begin(), listed.end(), [&](const auto &other) {
            return other.m_txid == utxo.m_txid && other.m_vout == utxo.m_vout;
        });
        if (!repeated) {
            listed.push_back(std::move(utxo));
        }
    }
    if (!listed.empty()) {
        auto unlisted = [&](const std::vector<unsigned char> &txid) {
            return std::none_of(listed.begin(), listed.end(),
                                [&](const auto &utxo) { return utxo.m_txid == txid; });
        };
        std::erase_if(watch.m_txs, [&](const auto &entry) { return unlisted(entry.first); });
        std::erase_if(watch.m_proofs, [&](const auto &entry) {
            return entry.first != watch.m_sweep_txid && unlisted(entry.first);
        });
    }
    watch.m_listed = std::move(listed);
    watch.m_listed_any = true;
    return settleDeposit(remove, watch);
}

static const size_t SWEEP_INPUT_SIZE = 44;
// Core's incremental relay fee before v29.1, in sat/kvB: what a replacement must add per vbyte
static const int64_t SWEEP_REPLACEMENT_FEE_RATE = 1000;

static void appendSweepInput(std::vector<unsigned char> &inputs, const DepositUtxo &utxo)
{
    unsigned char vout_value[12];
    WriteLE32(vout_value, utxo.m_vout);
    WriteLE64(vout_value + 4, (uint64_t)utxo.m_value);
    inputs.insert(inputs.end(), utxo.m_txid.begin(), utxo.m_txid.end());
    inputs.insert(inputs.end(), vout_value, vout_value + 12);
}

static int readSweepInputs(std::vector<DepositUtxo> &utxos,
                           const std::vector<unsigned char> &inputs)
{
    if (inputs.size() % SWEEP_INPUT_SIZE != 0) {
        return 1;
    }
    for (size_t o = 0; o < inputs.size(); o += SWEEP_INPUT_SIZE) {
        DepositUtxo utxo;
        utxo.m_txid.assign(inputs.begin() + o, inputs.begin() + o + 32);
        utxo.m_vout = ReadLE32(inputs.data() + o + 32);
        utxo.m_value = (int64_t)ReadLE64(inputs.data() + o + 36);
        utxos.push_back(std::move(utxo));
    }
    return 0;
}

static void appendReplacedSweep(std::vector<unsigned char> &replaced,
                                const std::vector<unsigned char> &tx_data)
{
    unsigned char size[4];
    WriteLE32(size, (uint32_t)tx_data.size());
    replaced.insert(replaced.end(), size, size + 4);
    replaced.insert(replaced.end(), tx_data.begin(), tx_data.end());
}

static int readReplacedSweeps(std::vector<std::vector<unsigned char>> &versions,
                              const std::vector<unsigned char> &replaced)
{
    for (size_t o = 0; o < replaced.size();) {
        if (replaced.size() - o < 4) {
            return 1;
        }
        const uint32_t size = ReadLE32(replaced.data() + o);
        if (size > replaced.size() - o - 4) {
            return 1;
        }
        versions.emplace_back(replaced.begin() + o + 4, replaced.begin() + o + 4 + size);
        o += 4 + size;
    }
    return 0;
}

static std::vector<std::vector<unsigned char>> replacedSweepTxids(CoinInterface &c_i,
                                                                  const DepositInfo &deposit)
{
    std::vector<std::vector<unsigned char>> versions, txids;
    if (0 != readReplacedSweeps(versions, deposit.m_replaced_sweeps)) {
        LOGE("Deposit %s: the stored earlier sweeps do not decode",
             hex_str(deposit.m_deposit_id).c_str());
        return txids;
    }
    for (auto &version : versions) {
        std::vector<unsigned char> txid;
        if (0 == c_i.getTxid(txid, version)) {
            txids.push_back(std::move(txid));
        }
    }
    return txids;
}

// The mined earlier version becomes the deposit's sweep, and the one it replaced goes to the list
static bool takeReplacedSweep(DepositInfo &deposit, CoinInterface &c_i,
                              const std::vector<unsigned char> &txid)
{
    std::vector<std::vector<unsigned char>> versions;
    if (0 != readReplacedSweeps(versions, deposit.m_replaced_sweeps)) {
        return false;
    }
    for (size_t i = 0; i < versions.size(); i++) {
        std::vector<unsigned char> version_txid;
        if (0 != c_i.getTxid(version_txid, versions[i]) || version_txid != txid) {
            continue;
        }
        std::vector<unsigned char> replaced;
        for (size_t k = 0; k < versions.size(); k++) {
            if (k != i) {
                appendReplacedSweep(replaced, versions[k]);
            }
        }
        appendReplacedSweep(replaced, deposit.m_sweep_tx);
        deposit.m_sweep_tx = versions[i];
        deposit.m_sweep_txid = txid;
        deposit.m_replaced_sweeps = replaced;
        return true;
    }
    return false;
}

int BSXModule::settleDeposit(bool &remove, DepositWatch &watch)
{
    auto c_i = ci(watch.m_coin_type);
    if (!c_i) {
        return 1;
    }
    if (0 != openDB()) {
        return 1;
    }
    std::vector<DepositInfo> deposits;
    if (0 != loadDeposits(deposits, {FilterData("deposit_id", watch.m_deposit_id)}) ||
        deposits.size() != 1) {
        closeDB();
        LOGE("settleDeposit: no deposit %s", hex_str(watch.m_deposit_id).c_str());
        return 1;
    }
    DepositInfo deposit = deposits[0];
    const int64_t now = getTime();
    if (!depositWatched(deposit, now)) {
        closeDB();
        remove = true;
        return 0;
    }
    bool sweep_changed{false};
    if (watch.m_sweep_txid != deposit.m_sweep_txid) {
        if (watch.m_sweep_height > 0 && takeReplacedSweep(deposit, *c_i, watch.m_sweep_txid)) {
            LOGI("Deposit %s: its earlier sweep %s is in a block",
                 hex_str(deposit.m_deposit_id).c_str(), hex_str(deposit.m_sweep_txid).c_str());
            sweep_changed = true;
        } else {
            watch.m_sweep_txid = deposit.m_sweep_txid;
            watch.m_sweep_height = 0;
        }
        watch.m_replaced_sweep_txids = replacedSweepTxids(*c_i, deposit);
    }
    const int old_state = deposit.m_state;
    const int64_t old_received = deposit.m_received;
    const bool view_key = c_i->viewKeyChain();
    if (deposit.m_state == DepositStates::SWEEPING && view_key) {
        settleViewKeySweep(deposit, watch, now);
    } else if (deposit.m_state == DepositStates::SWEEPING) {
        watch.m_unconfirmed = 0;
        int proven{0};
        checkDepositProof(proven, watch, *c_i, watch.m_sweep_txid, watch.m_sweep_height);
        if (proven > 0) {
            c_i->assertDbLockHeld();
            const int tip = c_i->verifiesStake() ? c_i->verifiedHeight() : c_i->getChainHeight();
            if (tip - proven + 1 >= c_i->m_blocks_confirmed) {
                deposit.m_state = DepositStates::SWEPT;
            }
        } else if (now - watch.m_sweep_sent_at >= 60) {
            watch.m_sweep_sent_at = now;
            broadcastSweep(deposit);
        }
        auto ec = getElectrumClient(watch.m_coin_type);
        if (ec &&
            !ec->waitingForResponse(watch.m_watched_id, ElectrumMessageTypes::DEPOSIT_HISTORY)) {
            ec->watchSince(watch.m_script, watch.m_since);
            ec->getHistory(watch.m_watched_id, watch.m_script,
                           ElectrumMessageTypes::DEPOSIT_HISTORY);
        }
    } else if (view_key || watch.m_listed_any) {
        std::vector<DepositUtxo> utxos;
        if (view_key) {
            viewKeyDepositUtxos(utxos, watch, deposit);
        } else if (!checkDepositUtxos(utxos, watch, *c_i, deposit)) {
            closeDB();
            return 0;
        }
        int64_t confirmed{0}, unconfirmed{0};
        for (const auto &utxo : utxos) {
            (utxo.m_height > 0 ? confirmed : unconfirmed) += utxo.m_value;
        }
        // An empty reply proves nothing (server hiccup, reconnect), so funds once
        // seen are never taken back by one.
        const bool trusted = !utxos.empty() || deposit.m_state == DepositStates::WAITING;
        switch (deposit.m_state) {
            case DepositStates::WAITING:
            case DepositStates::SEEN:
            case DepositStates::SHORT:
            case DepositStates::RECEIVED:
                if (confirmed >= deposit.m_amount_due) {
                    deposit.m_state = DepositStates::RECEIVED;
                } else if (unconfirmed > 0) {
                    deposit.m_state = DepositStates::SEEN;
                } else if (confirmed > 0) {
                    deposit.m_state = DepositStates::SHORT;
                } else if (!trusted) {
                    break;
                } else if (now >= deposit.m_expire_at) {
                    deposit.m_state = DepositStates::EXPIRED;
                } else {
                    deposit.m_state = DepositStates::WAITING;
                }
                if (trusted) {
                    deposit.m_received = confirmed;
                }
                break;
            case DepositStates::REQUESTED:
            case DepositStates::NO_OFFER:
            case DepositStates::RECOVERED:
            case DepositStates::EXPIRED:
            case DepositStates::CANCELLED:
                if (trusted) {
                    deposit.m_received = confirmed;
                }
                break;
            default:
                break;
        }
        if (trusted) {
            watch.m_utxos = utxos;
            watch.m_unconfirmed = unconfirmed;
            watch.m_polled = true;
            watch.m_polled_state = deposit.m_state;
        }
    }
    int rv{0};
    if (deposit.m_state != old_state || deposit.m_received != old_received || sweep_changed) {
        rv = updateDeposit(deposit);
        if (rv == 0 && deposit.m_state != old_state) {
            LOGI("Deposit %s - State changed %s.", hex_str(deposit.m_deposit_id).c_str(),
                 DepositStates::to_str(deposit.m_state));
        }
    }
    if (rv == 0 && deposit.m_state == DepositStates::SWEPT) {
        watch.m_swept_outpoints = deposit.m_spent_outpoints;
    } else {
        watch.m_swept_outpoints.clear();
    }
    closeDB();
    remove = rv == 0 && !depositWatched(deposit, now);
    return rv;
}

bool BSXModule::checkDepositUtxos(std::vector<DepositUtxo> &utxos, DepositWatch &watch,
                                  CoinInterface &c_i, const DepositInfo &deposit)
{
    auto sweep = c_i.getTransaction();
    const bool swept_before =
        !deposit.m_sweep_tx.empty() &&
        sweep->from_bytes(deposit.m_sweep_tx.data(), deposit.m_sweep_tx.size()) > 0;
    // A closed deposit's request inputs went into its swap lock or a sweep, and
    // a listing can't prove a coin unspent
    std::vector<SwapInput> request_inputs;
    if (!DepositStates::watched(deposit.m_state) && !deposit.m_request_id.empty() &&
        0 != loadSwapRequestOutputs(request_inputs, deposit.m_request_id)) {
        return false;
    }
    const int64_t now = getTime();
    bool complete{true};
    for (const auto &listed : watch.m_listed) {
        auto outpoint = depositOutpoint(c_i, listed);
        if (!outpoint) {
            continue;
        }
        if (swept_before && std::any_of(sweep->m_vin.begin(), sweep->m_vin.end(), [&](auto &txin) {
                return txin->matchPrevout(outpoint.get());
            })) {
            continue;
        }
        if (hasOutpoint(deposit.m_spent_outpoints, *outpoint)) {
            continue;
        }
        if (std::any_of(request_inputs.begin(), request_inputs.end(), [&](const SwapInput &input) {
                return input.m_outpoint && input.m_outpoint->vout() == outpoint->vout() &&
                       0 == memcmp(input.m_outpoint->txid(), outpoint->txid(), 32);
            })) {
            continue;
        }
        auto it = watch.m_txs.find(listed.m_txid);
        if (it == watch.m_txs.end() ||
            (!it->second.m_fetched && now - it->second.m_checked_at >= DEPOSIT_RECHECK_SECONDS)) {
            auto ec = getElectrumClient(watch.m_coin_type);
            if (ec &&
                !ec->waitingForResponse(watch.m_watched_id, ElectrumMessageTypes::DEPOSIT_TX)) {
                ec->getTransaction(watch.m_watched_id, listed.m_txid,
                                   ElectrumMessageTypes::DEPOSIT_TX);
            }
            complete = false;
            continue;
        }
        auto output = it->second.m_outputs.find(listed.m_vout);
        if (output == it->second.m_outputs.end()) {
            continue;
        }
        int proven{0};
        if (!checkDepositProof(proven, watch, c_i, listed.m_txid, listed.m_height)) {
            complete = false;
            continue;
        }
        DepositUtxo utxo = listed;
        utxo.m_value = output->second;
        utxo.m_height = proven;
        utxos.push_back(std::move(utxo));
    }
    return complete;
}

bool BSXModule::checkDepositProof(int &proven, DepositWatch &watch, CoinInterface &c_i,
                                  const std::vector<unsigned char> &txid, int height)
{
    proven = 0;
    auto it = watch.m_proofs.find(txid);
    if (it != watch.m_proofs.end() && it->second.m_proven) {
        BlockIndex *pblockindex = c_i.getBestChainBlockIndex(it->second.m_block_hash);
        if (pblockindex && pblockindex->m_height == it->second.m_height) {
            proven = it->second.m_height;
            return true;
        }
        watch.m_proofs.erase(it);
        it = watch.m_proofs.end();
    }
    if (height > 0 && height < depositLowestHeight(watch.m_created_height)) {
        return true;
    }
    if (height > 0 && height < c_i.anchorHeight() &&
        ReturnTypes::RETRY == recoveryBackfill(c_i.coinType(), height)) {
        return false;
    }
    BlockIndex *pblockindex = height > 0 ? c_i.getBlockIndexAtHeight(height) : nullptr;
    if (c_i.nodeClient() && pblockindex && pblockindex->m_pblock_hash) {
        watch.m_proofs[txid] = DepositProof{.m_height = height,
                                            .m_proven = true,
                                            .m_block_hash = *pblockindex->m_pblock_hash,
                                            .m_checked_at = getTime()};
        proven = height;
        return true;
    }
    if (!pblockindex || !pblockindex->m_pblock_hash ||
        (it != watch.m_proofs.end() && it->second.m_height == height &&
         getTime() - it->second.m_checked_at < DEPOSIT_RECHECK_SECONDS)) {
        return true;
    }
    auto ec = getElectrumClient(watch.m_coin_type);
    if (ec && !ec->waitingForResponse(watch.m_watched_id, ElectrumMessageTypes::DEPOSIT_PROOF)) {
        ec->getMerklePath(watch.m_watched_id, txid, height, ElectrumMessageTypes::DEPOSIT_PROOF);
    }
    return false;
}

DepositWatch *BSXModule::findDepositWatch(int64_t watched_id)
{
    for (auto &watch : m_deposit_watches) {
        if (watch.m_watched_id == watched_id) {
            return &watch;
        }
    }
    return nullptr;
}

void BSXModule::dropDepositWatch(int64_t watched_id)
{
    for (const auto &watch : m_deposit_watches) {
        auto c_i = ci(watch.m_coin_type);
        if (watch.m_watched_id == watched_id && c_i && c_i->viewKeyChain()) {
            withViewKeyChain(watch.m_coin_type, [&](ViewKeyChain &chain) {
                chain.forget(watch.m_view_key_id);
                return 0;
            });
        }
    }
    std::erase_if(m_deposit_watches,
                  [&](const DepositWatch &watch) { return watch.m_watched_id == watched_id; });
}

// The tx in a get-transaction reply, or null unless it hashes to txid
static std::shared_ptr<Transaction> replyTx(const nlohmann::json &jdata,
                                            const std::vector<unsigned char> &txid,
                                            const CoinInterface &c_i)
{
    std::string tx_hex;
    if (jdata.contains("result") && jdata["result"].is_string()) {
        tx_hex = jdata["result"].get<std::string>();
    } else if (jdata.contains("result") && jdata["result"].is_object()) {
        tx_hex = jdata["result"].value("hex", "");
    }
    std::vector<unsigned char> tx_data, fetched_txid(32);
    auto tx = c_i.getTransaction();
    if (0 != decode_hex(tx_data, tx_hex) || tx->from_bytes(tx_data.data(), tx_data.size()) <= 0 ||
        0 != tx->getTxid(fetched_txid.data()) || fetched_txid != txid) {
        return nullptr;
    }
    return tx;
}

int BSXModule::processDepositTx(std::shared_ptr<ElectrumResponse> response)
{
    DepositWatch *watch = findDepositWatch(response->m_request.m_watched_id);
    auto c_i = watch ? ci(watch->m_coin_type) : nullptr;
    if (!c_i) {
        return 0;
    }
    const std::vector<unsigned char> &txid = response->m_request.m_txid;
    DepositTxCheck check;
    check.m_checked_at = getTime();
    if (auto tx = replyTx(response->m_jdata, txid, *c_i)) {
        check.m_fetched = true;
        for (size_t n = 0; n < tx->m_vout.size(); n++) {
            const auto *script = tx->m_vout[n]->script();
            if (script && *script == watch->m_script) {
                check.m_outputs[n] = tx->m_vout[n]->value();
            }
        }
    } else {
        LOGW("Deposit %s: electrum server sent no tx %s", hex_str(watch->m_deposit_id).c_str(),
             hex_str(txid).c_str());
    }
    watch->m_txs[txid] = std::move(check);
    bool remove{false};
    const int64_t watched_id = watch->m_watched_id;
    const int rv = settleDeposit(remove, *watch);
    if (remove) {
        dropDepositWatch(watched_id);
    }
    return rv;
}

static int replyMerkleRoot(uint256 &merkle_root, const nlohmann::json &jdata,
                           const std::vector<unsigned char> &txid, const CoinInterface &c_i)
{
    if (txid.size() != 32 || !jdata.contains("result") || !jdata["result"].is_object()) {
        return 1;
    }
    const auto &jresult = jdata["result"];
    const int tx_index = jresult.value("pos", -1);
    if (tx_index < 0 || !jresult.contains("merkle") || !jresult["merkle"].is_array()) {
        return 1;
    }
    std::vector<uint256> hashes;
    for (const auto &jstr : jresult["merkle"]) {
        const std::string merkle_hex = jstr.get<std::string>();
        uint256 node;
        if (merkle_hex.size() != 64 || 0 != node.FromStr(merkle_hex.c_str())) {
            return 1;
        }
        hashes.push_back(std::move(node));
    }
    uint256 txid_int;
    txid_int.SetReverse(txid.data());
    return hash_merkle_root(merkle_root, hashes, txid_int, tx_index,
                            [&c_i](const unsigned char *data, size_t data_len) {
                                return c_i.isValidTx(data, data_len);
                            });
}

int BSXModule::processDepositProof(std::shared_ptr<ElectrumResponse> response)
{
    DepositWatch *watch = findDepositWatch(response->m_request.m_watched_id);
    auto c_i = watch ? ci(watch->m_coin_type) : nullptr;
    if (!c_i) {
        return 0;
    }
    const std::vector<unsigned char> &txid = response->m_request.m_txid;
    DepositProof proof;
    proof.m_height = response->m_request.m_height;
    proof.m_checked_at = getTime();
    BlockIndex *pblockindex = c_i->getBlockIndexAtHeight(proof.m_height);
    uint256 merkle_root;
    if (pblockindex && pblockindex->m_pblock_hash && pblockindex->getMerkleRoot() &&
        0 == replyMerkleRoot(merkle_root, response->m_jdata, txid, *c_i) &&
        0 == memcmp(pblockindex->getMerkleRoot(), merkle_root.data(), 32)) {
        proof.m_proven = true;
        proof.m_block_hash = *pblockindex->m_pblock_hash;
    } else {
        LOGW("Deposit %s: tx %s is not proven in block %d", hex_str(watch->m_deposit_id).c_str(),
             hex_str(txid).c_str(), proof.m_height);
    }
    watch->m_proofs[txid] = proof;
    bool remove{false};
    const int64_t watched_id = watch->m_watched_id;
    const int rv = settleDeposit(remove, *watch);
    if (remove) {
        dropDepositWatch(watched_id);
    }
    return rv;
}

int BSXModule::processWalletStatus(std::shared_ptr<ElectrumResponse> response)
{
    auto account = std::dynamic_pointer_cast<AccountWallet>(wallet(response->m_coin_type));
    if (!account) {
        return 0;
    }
    const auto &jdata = response->m_jdata;
    if (jdata.contains("error")) {
        const auto &error = jdata["error"];
        const std::string reason =
            error.is_object() && error.contains("message") && error["message"].is_string()
                ? error["message"].get<std::string>()
                : error.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
        account->assertDbLockHeld();
        return account->processRefused(response->m_client_id, response->m_request.m_watched_id,
                                       reason.substr(0, 200), getTime());
    }
    std::string status;
    if (jdata.contains("result") && jdata["result"].is_string()) {
        status = jdata["result"].get<std::string>();
    } else if (!jdata.contains("result") || !jdata["result"].is_null()) {
        LOGW("processWalletStatus: Malformed json response.");
        return 1;
    }
    account->assertDbLockHeld();
    return account->processStatus(response->m_client_id, response->m_request.m_watched_id, status,
                                  getTime());
}

int BSXModule::processWalletHistory(std::shared_ptr<ElectrumResponse> response)
{
    auto account = std::dynamic_pointer_cast<AccountWallet>(wallet(response->m_coin_type));
    if (!account) {
        return 0;
    }
    const auto &jdata = response->m_jdata;
    if (!jdata.contains("result") || !jdata["result"].is_array()) {
        LOGW("processWalletHistory: Malformed json response.");
        return 1;
    }
    AccountWallet::History history;
    for (const auto &entry : jdata["result"]) {
        std::vector<unsigned char> txid;
        if (!entry.is_object() || 0 != decode_hex(txid, entry.value("tx_hash", "")) ||
            txid.size() != 32 || !entry.contains("height") ||
            !entry["height"].is_number_integer()) {
            LOGW("processWalletHistory: Malformed history entry.");
            return 1;
        }
        history.emplace_back(std::move(txid), entry["height"].get<int>());
    }
    account->assertDbLockHeld();
    return account->processHistory(response->m_client_id, response->m_request.m_watched_id, history,
                                   getTime());
}

int BSXModule::processWalletTx(std::shared_ptr<ElectrumResponse> response)
{
    auto account = std::dynamic_pointer_cast<AccountWallet>(wallet(response->m_coin_type));
    auto c_i = account ? ci(response->m_coin_type) : nullptr;
    if (!c_i) {
        return 0;
    }
    const std::vector<unsigned char> &txid = response->m_request.m_txid;
    auto tx = replyTx(response->m_jdata, txid, *c_i);
    account->assertDbLockHeld();
    return account->processTx(response->m_client_id, txid, tx.get(), getTime());
}

int BSXModule::processWalletProof(std::shared_ptr<ElectrumResponse> response)
{
    auto account = std::dynamic_pointer_cast<AccountWallet>(wallet(response->m_coin_type));
    auto c_i = account ? ci(response->m_coin_type) : nullptr;
    if (!c_i) {
        return 0;
    }
    const std::vector<unsigned char> &txid = response->m_request.m_txid;
    const int height = response->m_request.m_height;
    BlockIndex *pblockindex = c_i->getBlockIndexAtHeight(height);
    uint256 merkle_root;
    std::vector<unsigned char> block_hash;
    if (pblockindex && pblockindex->m_pblock_hash && pblockindex->getMerkleRoot() &&
        0 == replyMerkleRoot(merkle_root, response->m_jdata, txid, *c_i) &&
        0 == memcmp(pblockindex->getMerkleRoot(), merkle_root.data(), 32)) {
        block_hash.assign(pblockindex->m_pblock_hash->begin(), pblockindex->m_pblock_hash->end());
    } else {
        LOGW("%s wallet: tx %s is not proven in block %d", c_i->coinTicker(), hex_str(txid).c_str(),
             height);
    }
    account->assertDbLockHeld();
    return account->processProof(response->m_client_id, txid, height, block_hash, getTime());
}

static nlohmann::json balanceJson(const CoinInterface &c_i, const WalletBalance &balance,
                                  bool synced)
{
    return {{"confirmed", c_i.formatAmount(balance.m_confirmed)},
            {"unconfirmed_incoming", c_i.formatAmount(balance.m_unconfirmed_incoming)},
            {"unconfirmed_change", c_i.formatAmount(balance.m_unconfirmed_change)},
            {"synced", synced}};
}

int BSXModule::getBalances(nlohmann::json &j)
{
    j = nlohmann::json::object();
    BSX_SCOPED_LOCK lock(m_mtx_db);
    if (0 != openDB()) {
        j["error"] = "Unable to open the database";
        return 1;
    }
    int rv = 0;
    for (auto &w : wallets()) {
        auto account = std::dynamic_pointer_cast<AccountWallet>(w);
        auto c_i = account ? ci(account->coinType()) : nullptr;
        if (!c_i) {
            continue;
        }
        WalletBalance balance;
        if (0 != getWalletBalance(balance, c_i->coinType())) {
            j = {{"error", strprintf("Unable to read the %s balance", c_i->coinTicker())}};
            rv = 1;
            break;
        }
        account->assertDbLockHeld();
        j[c_i->coinTicker()] = balanceJson(*c_i, balance, account->synced());
    }
#if BSX_WALLET_XMR
    for (const auto &[coin_type, wallet] : m_xmr_wallets) {
        auto c_i = ci(coin_type);
        if (rv == 0 && wallet && c_i) {
            WalletBalance balance;
            wallet->balance(balance);
            j[c_i->coinTicker()] = balanceJson(*c_i, balance, wallet->synced());
        }
    }
#endif
    closeDB();
    return rv;
}

void BSXModule::notifyBalances()
{
    for (auto &w : wallets()) {
        auto account = std::dynamic_pointer_cast<AccountWallet>(w);
        auto c_i = account ? ci(account->coinType()) : nullptr;
        if (!c_i) {
            continue;
        }
        auto last = m_notified_balances.find(c_i->coinType());
        if (!account->takeBalanceChanged() && last != m_notified_balances.end()) {
            continue;
        }
        WalletBalance balance;
        bool synced{false};
        {
            BSX_SCOPED_LOCK lock(m_mtx_db);
            if (0 != openDB()) {
                continue;
            }
            const int rv = getWalletBalance(balance, c_i->coinType());
            account->assertDbLockHeld();
            synced = account->synced();
            closeDB();
            if (rv != 0) {
                continue;
            }
        }
        notifyBalance(*c_i, balance, synced);
    }
#if BSX_WALLET_XMR
    std::vector<std::tuple<int, WalletBalance, bool>> xmr_balances;
    {
        BSX_SCOPED_LOCK lock(m_mtx_db);
        for (auto &[coin_type, wallet] : m_xmr_wallets) {
            if (!wallet ||
                (!wallet->takeBalanceChanged() && m_notified_balances.count(coin_type))) {
                continue;
            }
            WalletBalance balance;
            wallet->balance(balance);
            xmr_balances.emplace_back(coin_type, balance, wallet->synced());
        }
    }
    for (const auto &[coin_type, balance, synced] : xmr_balances) {
        if (auto c_i = ci(coin_type)) {
            notifyBalance(*c_i, balance, synced);
        }
    }
#endif
}

void BSXModule::notifyBalance(const CoinInterface &c_i, const WalletBalance &balance, bool synced)
{
    const std::array<int64_t, 3> amounts{balance.m_confirmed, balance.m_unconfirmed_incoming,
                                         balance.m_unconfirmed_change};
    auto last = m_notified_balances.find(c_i.coinType());
    if (last == m_notified_balances.end()) {
        m_notified_balances[c_i.coinType()] = amounts;
        return;
    }
    if (last->second == amounts) {
        return;
    }
    last->second = amounts;
    nlohmann::json j = balanceJson(c_i, balance, synced);
    j["coin"] = c_i.coinTicker();
    notifyMessage("balance", j.dump());
}

static bool broadcastAlreadyKnown(const std::string &lowercase_error)
{
    return lowercase_error.find("txn-already-in-mempool") != std::string::npos ||
           lowercase_error.find("txn-already-known") != std::string::npos ||
           lowercase_error.find("already in block chain") != std::string::npos ||
           lowercase_error.find("already in utxo set") != std::string::npos;
}

int BSXModule::walletSentTo(bool &sent, int coin_type, const std::string &address)
{
    sent = std::any_of(m_pending_sends.begin(), m_pending_sends.end(), [&](const auto &entry) {
        return entry.second.m_coin_type == coin_type && entry.second.m_address == address;
    });
#if BSX_WALLET_XMR
    const auto it = m_xmr_wallets.find(coin_type);
    sent = sent || (it != m_xmr_wallets.end() && it->second && it->second->sendingTo(address));
#endif
    if (sent) {
        return 0;
    }
    std::vector<WalletSend> sends;
    if (0 != loadWalletSends(sends, coin_type)) {
        return 1;
    }
    sent = std::any_of(sends.begin(), sends.end(),
                       [&](const WalletSend &send) { return send.m_address == address; });
    return 0;
}

int BSXModule::sendFromWallet(nlohmann::json &jr, const WalletSendOptions &options)
{
    const auto fail = [&](const std::string &error) {
        jr = {{"error", error}};
        return 1;
    };
#if BSX_WALLET_XMR
    {
        BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
        const auto it = m_xmr_wallets.find(options.m_coin);
        if (it != m_xmr_wallets.end() && it->second) {
            if (0 != openDB()) {
                return fail("Unable to open the database");
            }
            auto &wallet = it->second;
            wallet->assertDbLockHeld();
            const int rv = withViewKeyChain(
                options.m_coin, [&](ViewKeyChain &chain) NO_THREAD_SAFETY_ANALYSIS {
                    return wallet->send(jr, chain, options.m_address, options.m_amount,
                                        options.m_subtract_fee, options.m_spend_all,
                                        options.m_priority, options.m_dry_run);
                });
            closeDB();
            if (rv != 0 && !jr.contains("error")) {
                return fail(strprintf("No %s chain", Coins::to_str(options.m_coin)));
            }
            return rv;
        }
    }
#endif
    auto account = std::dynamic_pointer_cast<AccountWallet>(wallet(options.m_coin));
    auto c_i = account ? ci(options.m_coin) : nullptr;
    if (!c_i) {
        return fail(strprintf("No account wallet for %s", Coins::to_str(options.m_coin)));
    }
    if (!c_i->sendAddressRefusal(options.m_address).empty()) {
        return fail("Invalid address");
    }
    const int64_t fee_rate = options.m_fee_rate > 0 ? options.m_fee_rate : c_i->m_est_fee_rate;
    if (fee_rate <= 0) {
        return fail(strprintf("No %s fee estimate yet", c_i->coinTicker()));
    }
    if (!options.m_spend_all && options.m_amount <= 0) {
        return fail("The amount must be above zero");
    }
    std::vector<WalletOutput> spendable;
    {
        BSX_SCOPED_LOCK lock(m_mtx_db);
        if (0 != openDB()) {
            return fail("Unable to open the database");
        }
        const int rv = loadSpendableWalletOutputs(spendable, options.m_coin);
        closeDB();
        if (rv != 0) {
            return fail("Unable to read the wallet's outputs");
        }
    }
    std::stable_sort(spendable.begin(), spendable.end(),
                     [](const WalletOutput &a, const WalletOutput &b) {
                         return a.m_txout_value > b.m_txout_value;
                     });

    const auto outpointOf = [&](const WalletOutput &output) {
        DepositUtxo utxo;
        utxo.m_txid = output.m_txid;
        utxo.m_vout = (uint32_t)output.m_txout_n;
        return depositOutpoint(*c_i, utxo);
    };
    // The change script is sized as the first input's: every wallet script is one type
    const auto feeFor = [&](int64_t &fee, size_t num_inputs, bool with_change) {
        auto tx = c_i->getTransaction();
        std::vector<std::vector<std::vector<unsigned char>>> witness_stacks(num_inputs);
        for (size_t i = 0; i < num_inputs; ++i) {
            auto txin = tx->makeInput();
            auto outpoint = outpointOf(spendable[i]);
            if (!outpoint || 0 != txin->setPrevout(outpoint.get()) ||
                0 != c_i->getP2WPKHDummyWitness(witness_stacks[i])) {
                return 1;
            }
            tx->m_vin.push_back(std::move(txin));
        }
        if (0 != c_i->addPaymentOutputs(*tx, options.m_address, 0)) {
            return 1;
        }
        if (with_change) {
            auto txout = tx->makeOutput();
            *txout->script() = spendable[0].m_txout_script;
            tx->m_vout.push_back(std::move(txout));
        }
        fee = CoinInterface::feeForVSize(
            fee_rate,
            c_i->getTxVSize(tx.get(), 0, c_i->getWitnessStackSerialisedLength(witness_stacks)));
        return 0;
    };

    const int64_t dust = c_i->dustThreshold();
    int64_t available{0};
    for (const auto &output : spendable) {
        available += output.m_txout_value;
    }
    size_t num_inputs{0};
    int64_t send_value{0}, change{0}, fee{0};
    int64_t total{0};
    for (size_t k = 1; k <= spendable.size() && num_inputs == 0; ++k) {
        total += spendable[k - 1].m_txout_value;
        if (options.m_spend_all && k < spendable.size()) {
            continue;
        }
        int64_t fee_change{0}, fee_no_change{0};
        if (0 != feeFor(fee_change, k, true) || 0 != feeFor(fee_no_change, k, false)) {
            return fail("Unable to size the transaction");
        }
        if (options.m_spend_all) {
            num_inputs = k;
            send_value = total - fee_no_change;
            fee = fee_no_change;
        } else if (options.m_subtract_fee) {
            if (total < options.m_amount) {
                continue;
            }
            num_inputs = k;
            const int64_t leftover = total - options.m_amount;
            if (leftover >= dust) {
                change = leftover;
                fee = fee_change;
            } else {
                fee = fee_no_change + leftover;
            }
            send_value = options.m_amount - (fee - (leftover >= dust ? 0 : leftover));
        } else if (total >= options.m_amount + fee_change + dust) {
            num_inputs = k;
            send_value = options.m_amount;
            change = total - options.m_amount - fee_change;
            fee = fee_change;
        } else if (total >= options.m_amount + fee_no_change) {
            num_inputs = k;
            send_value = options.m_amount;
            fee = total - options.m_amount;
        }
    }
    if (num_inputs == 0) {
        return fail(strprintf("Insufficient funds: %s %s spendable", c_i->formatAmount(available),
                              c_i->coinTicker()));
    }
    if (send_value < dust) {
        return fail("The amount sent would be below the dust threshold");
    }
    if (options.m_dry_run) {
        jr = {{"fee", c_i->formatAmount(fee)},
              {"change", c_i->formatAmount(change)},
              {"amount", c_i->formatAmount(send_value)}};
        return 0;
    }

    std::vector<unsigned char> change_script;
    if (change > 0 && 0 != account->getChangeScript(change_script)) {
        return fail("Unable to derive a change address");
    }
    auto tx = c_i->getTransaction();
    std::map<int, SwapInput> prevouts;
    for (size_t i = 0; i < num_inputs; ++i) {
        SwapInput input;
        input.m_outpoint = outpointOf(spendable[i]);
        input.m_output = c_i->getOutput();
        auto txin = tx->makeInput();
        if (!input.m_outpoint || 0 != txin->setPrevout(input.m_outpoint.get())) {
            return fail("Unable to build the transaction");
        }
        input.m_output->setValue(spendable[i].m_txout_value);
        *input.m_output->script() = spendable[i].m_txout_script;
        tx->m_vin.push_back(std::move(txin));
        prevouts[(int)i] = std::move(input);
    }
    if (0 != c_i->addPaymentOutputs(*tx, options.m_address, send_value)) {
        return fail("Unable to build the transaction");
    }
    if (change > 0) {
        int position{0};
        if (0 != get_strong_random_int(position, 0, 1)) {
            return fail("No strong random position");
        }
        position *= (int)tx->m_vout.size();
        auto change_out = tx->makeOutput();
        *change_out->script() = change_script;
        change_out->setValue(change);
        tx->m_vout.insert(tx->m_vout.begin() + position, std::move(change_out));
    }
    std::vector<unsigned char> tx_data, txid;
    std::string str_error;
    if (tx->to_bytes(tx_data, false, /* with_witness */ true) <= 0 ||
        0 != account->signTx(tx_data, prevouts, str_error) || 0 != c_i->getTxid(txid, tx_data)) {
        return fail("Unable to sign the transaction: " + str_error);
    }

    const int64_t now = getTime();
    std::vector<WalletHold> holds;
    for (size_t i = 0; i < num_inputs; ++i) {
        holds.push_back({options.m_coin, spendable[i].m_txid, spendable[i].m_txout_n, txid, now,
                         WalletHoldTypes::SEND});
    }
    {
        BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
        if (0 != openDB()) {
            return fail("Unable to open the database");
        }
        const int rv_hold = saveWalletHolds(holds);
        std::vector<WalletOutput> unspent;
        bool still_unspent = rv_hold == 0 && 0 == loadUnspentWalletOutputs(unspent, options.m_coin);
        for (size_t i = 0; still_unspent && i < num_inputs; ++i) {
            still_unspent = std::any_of(unspent.begin(), unspent.end(), [&](const auto &output) {
                return output.m_txid == spendable[i].m_txid &&
                       output.m_txout_n == spendable[i].m_txout_n;
            });
        }
        int released{0};
        const bool broadcast =
            still_unspent && 0 == broadcastTx(options.m_coin, -(++m_deposit_broadcasts), tx_data);
        if (rv_hold == 0 && !broadcast) {
            releaseWalletHolds(released, options.m_coin, txid);
        }
        closeDB();
        if (rv_hold == 2) {
            return fail("An output is held by another send, try again");
        }
        if (!still_unspent) {
            return fail("The wallet's outputs changed, try again");
        }
        if (!broadcast) {
            return fail(strprintf("No %s server to send it to", c_i->coinTicker()));
        }
        m_pending_sends[-m_deposit_broadcasts] = {options.m_coin, txid, options.m_address,
                                                  send_value,     fee,  0};
    }
    LOGI("%s wallet: sending %s to %s in %s", c_i->coinTicker(),
         c_i->formatAmount(send_value).c_str(), options.m_address.c_str(), hex_str(txid).c_str());
    jr = {{"txid", hex_str(txid)},
          {"fee", c_i->formatAmount(fee)},
          {"amount", c_i->formatAmount(send_value)}};
    return 0;
}

int BSXModule::getReceiveAddress(nlohmann::json &jr, int coin_type, bool new_address)
{
#if BSX_WALLET_XMR
    {
        BSX_SCOPED_LOCK lock(m_mtx_db);
        const auto it = m_xmr_wallets.find(coin_type);
        if (it != m_xmr_wallets.end() && it->second) {
            std::string address;
            if (0 != openDB()) {
                jr = {{"error", "Unable to open the database"}};
                return 1;
            }
            it->second->assertDbLockHeld();
            const int rv = it->second->receiveAddress(address, new_address);
            closeDB();
            if (rv != 0) {
                jr = {{"error", "Unable to derive a receive address"}};
                return 1;
            }
            jr = {{"address", address}};
            return 0;
        }
    }
#endif
    auto account = std::dynamic_pointer_cast<AccountWallet>(wallet(coin_type));
    if (!account) {
        jr = {{"error", strprintf("No account wallet for %s", Coins::to_str(coin_type))}};
        return 1;
    }
    std::string address;
    if (0 != account->receiveAddress(address, new_address)) {
        jr = {{"error", "Unable to derive a receive address"}};
        return 1;
    }
    jr = {{"address", address}};
    return 0;
}

int BSXModule::getWalletHistory(nlohmann::json &jr, int coin_type)
{
#if BSX_WALLET_XMR
    {
        BSX_SCOPED_LOCK lock(m_mtx_db);
        const auto it = m_xmr_wallets.find(coin_type);
        if (it != m_xmr_wallets.end() && it->second) {
            nlohmann::json transactions;
            it->second->history(transactions);
            jr = {{"transactions", transactions}};
            return 0;
        }
    }
#endif
    auto account = std::dynamic_pointer_cast<AccountWallet>(wallet(coin_type));
    auto c_i = account ? ci(coin_type) : nullptr;
    if (!c_i) {
        jr = {{"error", strprintf("No account wallet for %s", Coins::to_str(coin_type))}};
        return 1;
    }
    struct TxEntry {
        int64_t m_received{0};
        int64_t m_spent{0};
        int m_height{0};
    };
    std::map<std::vector<unsigned char>, TxEntry> txs;
    std::map<std::vector<unsigned char>, WalletSend> sent;
    {
        BSX_SCOPED_LOCK lock(m_mtx_db);
        if (0 != openDB()) {
            jr = {{"error", "Unable to open the database"}};
            return 1;
        }
        std::vector<WalletOutput> outputs;
        std::vector<WalletSend> sends;
        const int rv =
            0 != loadWalletOutputs(outputs, coin_type) || 0 != loadWalletSends(sends, coin_type);
        closeDB();
        if (rv != 0) {
            jr = {{"error", "Unable to read the wallet's history"}};
            return 1;
        }
        for (const auto &output : outputs) {
            TxEntry &entry = txs[output.m_txid];
            entry.m_received += output.m_txout_value;
            if (output.m_state == WalletOutputStates::CONFIRMED) {
                entry.m_height = output.m_block_height;
            }
            if (!output.m_spend_txid.empty()) {
                txs[output.m_spend_txid].m_spent += output.m_txout_value;
            }
        }
        for (auto &send : sends) {
            txs.try_emplace(send.m_txid);
            sent[send.m_txid] = std::move(send);
        }
        account->assertDbLockHeld();
        for (auto &[txid, entry] : txs) {
            // A tx none of our outputs came from is only proven as far as the server's history
            if (entry.m_height <= 0 && entry.m_received == 0) {
                entry.m_height = std::max(0, account->historyHeight(txid));
            }
        }
    }
    std::vector<std::pair<const std::vector<unsigned char> *, const TxEntry *>> order;
    for (const auto &[txid, entry] : txs) {
        order.emplace_back(&txid, &entry);
    }
    std::stable_sort(order.begin(), order.end(), [](const auto &a, const auto &b) {
        const int height_a = a.second->m_height, height_b = b.second->m_height;
        if ((height_a <= 0) != (height_b <= 0)) {
            return height_a <= 0;
        }
        return height_a > height_b;
    });
    nlohmann::json transactions = nlohmann::json::array();
    for (const auto &[txid, entry] : order) {
        nlohmann::json j = {{"txid", hex_str(*txid)},
                            {"amount", c_i->formatAmount(entry->m_received - entry->m_spent)},
                            {"height", entry->m_height}};
        auto send = sent.find(*txid);
        if (send != sent.end()) {
            j["address"] = send->second.m_address;
            j["fee"] = c_i->formatAmount(send->second.m_fee);
            j["sent_at"] = send->second.m_sent_at;
        }
        transactions.push_back(std::move(j));
    }
    jr = {{"transactions", transactions}};
    return 0;
}

int BSXModule::releaseHolds(nlohmann::json &jr, int coin_type,
                            const std::vector<unsigned char> &held_for)
{
    BSX_SCOPED_LOCK lock(m_mtx_db);
    if (0 != openDB()) {
        jr = {{"error", "Unable to open the database"}};
        return 1;
    }
    int released{0};
    const int rv = releaseWalletHolds(released, coin_type, held_for);
    closeDB();
    if (rv != 0) {
        jr = {{"error", "Unable to release the holds"}};
        return 1;
    }
    jr = {{"released", released}};
    return 0;
}

int BSXModule::processSendBroadcast(std::shared_ptr<ElectrumResponse> response)
{
    const int64_t broadcast_id = response->m_request.m_watched_id;
    auto pending = m_pending_sends.find(broadcast_id);
    auto round = m_broadcasts.find(broadcast_id);
    auto c_i = ci(pending->second.m_coin_type);
    if (!c_i || round == m_broadcasts.end() || round->second.m_settled) {
        return 0;
    }
    const WalletSend &send = pending->second;
    const auto &jdata = response->m_jdata;
    std::string error;
    std::vector<unsigned char> replied_txid;
    if (jdata.contains("error")) {
        error = jdata["error"].is_object() ? jdata["error"].value("message", "Unknown")
                                           : jdata["error"].dump();
    } else if (!jdata.contains("result") || !jdata["result"].is_string() ||
               0 != decode_hex(replied_txid, jdata["result"].get<std::string>()) ||
               replied_txid != send.m_txid) {
        error = "Reply names another txid";
    }
    std::string lowercase = error;
    std::transform(lowercase.begin(), lowercase.end(), lowercase.begin(),
                   [](unsigned char c) { return std::tolower(c); });
    if (!error.empty() && !broadcastAlreadyKnown(lowercase)) {
        LOGE("%s send %s refused by %s: %s", c_i->coinTicker(), hex_str(send.m_txid).c_str(),
             serverUrl(*c_i, response->m_client_id).c_str(), error.c_str());
        if (!lastBroadcastRefusal(*c_i, broadcast_id, response->m_client_id, getTime())) {
            return 0;
        }
        round->second.m_settled = true;
        int released{0};
        if (0 == openDB()) {
            releaseWalletHolds(released, send.m_coin_type, send.m_txid);
            closeDB();
        }
        notifyMessage("error", strprintf("The %s send %s was refused: %s", c_i->coinTicker(),
                                         hex_str(send.m_txid).c_str(), error.c_str()));
        return 1;
    }
    round->second.m_settled = true;
    WalletSend accepted = send;
    accepted.m_sent_at = getTime();
    int rv = 1;
    if (0 == openDB()) {
        rv = saveWalletSend(accepted);
        closeDB();
    }
    LOGI("%s send %s accepted", c_i->coinTicker(), hex_str(send.m_txid).c_str());
    return rv;
}

int BSXModule::checkXmrWallets(int64_t now)
{
#if BSX_WALLET_XMR
    int rv = 0;
    for (const auto &[coin_type, gap_limit] : m_xmr_wallet_gaps) {
        auto &wallet = m_xmr_wallets[coin_type];
        auto c_i = std::dynamic_pointer_cast<xmr::Interface>(ci(coin_type));
        if (!c_i) {
            continue;
        }
        if (!wallet) {
            secure_bytes spend_key, view_key;
            std::vector<unsigned char> script;
            if (!m_have_main_key ||
                0 != viewKeyWalletKeys(spend_key, view_key, script, coin_type, 0)) {
                continue;
            }
            int64_t restore_time{0};
            if (0 != openDB()) {
                return 1;
            }
            if (0 != getKVInt(RESTORE_BIRTHDAY_KEY, restore_time)) {
                restore_time = 0;
            }
            closeDB();
            restore_time = scanFromTime(coin_type, restore_time);
            const int64_t watch_id = m_next_view_key_id++;
            const int64_t search_id = m_next_view_key_id++;
            wallet = std::make_shared<xmr::AccountWallet>(
                std::make_unique<xmr::BSXDBWalletStore>(*this, coin_type), *c_i, watch_id,
                search_id, view_key, spend_key, restore_time,
                [this]() NO_THREAD_SAFETY_ANALYSIS { return m_next_view_key_id++; });
            wallet->setGapLimit(gap_limit);
        }
        if (0 != openDB()) {
            return 1;
        }
        wallet->assertDbLockHeld();
        if (0 != withViewKeyChain(coin_type, [&](ViewKeyChain &chain) NO_THREAD_SAFETY_ANALYSIS {
                return wallet->update(chain, now);
            })) {
            rv = 1;
        }
        std::vector<nlohmann::json> events = wallet->takeSendEvents();
        closeDB();
        for (auto &event : events) {
            event["coin"] = c_i->coinTicker();
            notifyMessage("wallet_send", event.dump());
        }
    }
    return rv;
#else
    return 0;
#endif
}

int BSXModule::releaseFinishedRequestHolds(int coin_type)
{
    std::vector<WalletHold> holds;
    if (0 != loadWalletHolds(holds, coin_type)) {
        return 1;
    }
    std::set<std::vector<unsigned char>> held_for;
    for (const auto &hold : holds) {
        if (hold.m_held_for_type == WalletHoldTypes::REQUEST) {
            held_for.insert(hold.m_held_for);
        }
    }
    int rv = 0;
    for (const auto &id : held_for) {
        std::vector<SwapRequestInfo> requests;
        if (0 != getSwapRequestList(requests, &id) || requests.empty()) {
            continue;
        }
        const int state = requests.front().m_state;
        if (state == SwapRequestStates::SENT || state == SwapRequestStates::OFFER_RECEIVED) {
            continue;
        }
        bool swaps_active{false};
        std::vector<std::vector<unsigned char>> swap_ids;
        if (0 != requestHasActiveSwaps(swaps_active, id, /* unaccepted */ true) ||
            0 != loadSwapRequestSwaps(swap_ids, id)) {
            rv = 1;
            continue;
        }
        const bool ended = state == SwapRequestStates::EXPIRED ||
                           state == SwapRequestStates::REVOKED || state == SwapRequestStates::ERROR;
        if (swaps_active || (swap_ids.empty() && !ended)) {
            continue;
        }
        int released{0};
        if (0 != releaseWalletHolds(released, coin_type, id)) {
            rv = 1;
        } else if (released > 0) {
            LOGI("Released %d %s output(s) held for request %s", released, Coins::to_str(coin_type),
                 hex_str(id).c_str());
        }
    }
    return rv;
}

int BSXModule::checkAccountWallets(int64_t now)
{
    int rv = 0;
    for (auto &w : wallets()) {
        auto account = std::dynamic_pointer_cast<AccountWallet>(w);
        auto c_i = account ? ci(account->coinType()) : nullptr;
        if (!c_i) {
            continue;
        }
        account->assertDbLockHeld();
        if (0 != account->update(now)) {
            rv = 1;
        }
        if (0 == openDB()) {
            if (0 != releaseFinishedRequestHolds(account->coinType())) {
                rv = 1;
            }
            closeDB();
        }
        for (int height : account->headersWanted()) {
            if (height > 0 && height < c_i->anchorHeight()) {
                recoveryBackfill(c_i->coinType(), height);
            }
        }
    }
    return rv;
}

int BSXModule::processDepositHistory(std::shared_ptr<ElectrumResponse> response)
{
    DepositWatch *watch = findDepositWatch(response->m_request.m_watched_id);
    if (!watch) {
        return 0;
    }
    const auto &jdata = response->m_jdata;
    if (!jdata.contains("result") || !jdata["result"].is_array()) {
        LOGW("processDepositHistory: Malformed json response.");
        return 1;
    }
    watch->m_sweep_height = 0;
    std::vector<unsigned char> mined_replaced;
    int mined_replaced_height{0};
    for (const auto &entry : jdata["result"]) {
        std::vector<unsigned char> txid;
        if (0 != decode_hex(txid, entry.value("tx_hash", ""))) {
            continue;
        }
        const int height = entry.value("height", 0);
        if (!watch->m_sweep_txid.empty() && txid == watch->m_sweep_txid) {
            watch->m_sweep_height = height;
        } else if (height > 0 && std::find(watch->m_replaced_sweep_txids.begin(),
                                           watch->m_replaced_sweep_txids.end(),
                                           txid) != watch->m_replaced_sweep_txids.end()) {
            mined_replaced = txid;
            mined_replaced_height = height;
        }
    }
    if (!mined_replaced.empty() && watch->m_sweep_height <= 0) {
        watch->m_sweep_txid = mined_replaced;
        watch->m_sweep_height = mined_replaced_height;
    }
    bool remove{false};
    const int64_t watched_id = watch->m_watched_id;
    const int rv = settleDeposit(remove, *watch);
    if (remove) {
        dropDepositWatch(watched_id);
    }
    return rv;
}

int BSXModule::depositSwapInputs(std::vector<SwapInput> &inputs, const DepositInfo &deposit,
                                 const std::vector<DepositUtxo> &utxos)
{
    auto c_i = ci(deposit.m_coin_type);
    if (!c_i) {
        return 1;
    }
    for (const auto &utxo : utxos) {
        SwapInput input;
        input.m_outpoint = depositOutpoint(*c_i, utxo);
        input.m_output = c_i->getOutput();
        if (!input.m_outpoint) {
            return 1;
        }
        input.m_output->setValue(utxo.m_value);
        *input.m_output->script() = deposit.m_script;
        inputs.push_back(std::move(input));
    }
    return 0;
}

static std::vector<DepositUtxo> confirmedUtxos(const std::vector<DepositUtxo> &utxos)
{
    std::vector<DepositUtxo> confirmed;
    for (const auto &utxo : utxos) {
        if (utxo.m_height > 0) {
            confirmed.push_back(utxo);
        }
    }
    return confirmed;
}

// A stale copy's changes go onto the row as it is now, and only while it keeps the copy's state
int BSXModule::updateDepositFrom(const DepositInfo &copy,
                                 const std::function<void(DepositInfo &)> &change)
{
    std::vector<DepositInfo> rows;
    if (0 != loadDeposits(rows, {FilterData("deposit_id", copy.m_deposit_id)}) ||
        rows.size() != 1) {
        return 1;
    }
    DepositInfo &row = rows[0];
    if (row.m_state != copy.m_state) {
        LOGI("Deposit %s is %s now, not %s, so it is left alone",
             hex_str(copy.m_deposit_id).c_str(), DepositStates::to_str(row.m_state),
             DepositStates::to_str(copy.m_state));
        return 2;
    }
    change(row);
    return updateDeposit(row);
}

int BSXModule::requestFromDeposit(const DepositInfo &deposit, const std::vector<DepositUtxo> &utxos)
{
    auto c_i = ci(deposit.m_coin_type);
    const std::vector<DepositUtxo> confirmed = confirmedUtxos(utxos);
    if (!c_i || confirmed.empty()) {
        return 1;
    }
    if (c_i->viewKeyChain()) {
        return requestFromViewKeyDeposit(deposit, confirmed);
    }
    int64_t total{0};
    for (const auto &utxo : confirmed) {
        total += utxo.m_value;
    }
    const int64_t fee_rate = c_i->m_est_fee_rate;
    int64_t amount{0};
    const int rv = depositRequestAmount(amount, deposit, total, confirmed.size(), fee_rate);
    if (rv != 0) {
        return rv;
    }
    if (amount <= c_i->dustThreshold()) {
        LOGE("Deposit %s is too small to swap", hex_str(deposit.m_deposit_id).c_str());
        return 1;
    }

    SwapOptions options;
    options.m_coin_from = deposit.m_coin_type;
    options.m_coin_to = deposit.m_coin_to;
    options.m_amount_from = amount;
    options.m_amount_to = deposit.m_min_amount_to;
    options.m_address_to = deposit.m_address_to;
    options.m_change_address = deposit.m_refund_address;
    options.m_spend_all = true;
    options.m_fee_rate_from = fee_rate;
    if (0 != depositSwapInputs(options.m_outputs_from, deposit, confirmed)) {
        return 1;
    }
    return sendDepositRequest(deposit, options, total);
}

int BSXModule::depositRequestAmount(int64_t &amount, const DepositInfo &deposit, int64_t total,
                                    size_t n_inputs, int64_t fee_rate)
{
    amount = 0;
    std::vector<SwapFeeOutput> fee_outputs;
    int64_t lock_fee{0};
    int rv{1};
    {
        BSX_SCOPED_LOCK lock(m_mtx_db);
        if (0 == openDB()) {
            std::vector<DepositInfo> rows;
            if (0 != loadDeposits(rows, {FilterData("deposit_id", deposit.m_deposit_id)}) ||
                rows.size() != 1 || rows[0].m_state != deposit.m_state ||
                getTime() >= rows[0].m_expire_at) {
                LOGI("Deposit %s changed while it was checked, so no request",
                     hex_str(deposit.m_deposit_id).c_str());
                closeDB();
                return 2;
            }
            rv = getSwapFeeOutputs(fee_outputs, deposit.m_coin_type, deposit.m_coin_to, total);
            if (rv == 0) {
                rv = depositLockFee(lock_fee, deposit.m_coin_type, fee_outputs, n_inputs, fee_rate);
            }
            if (rv == 0) {
                amount = spendAllAmount(total, lock_fee, fee_outputs);
            }
            // The fee outputs are priced at amount_from, where a raised output keeps its floor
            while (rv == 0 && amount > 0) {
                std::vector<SwapFeeOutput> amount_fee_outputs;
                int64_t amount_lock_fee{0};
                rv = getSwapFeeOutputs(amount_fee_outputs, deposit.m_coin_type, deposit.m_coin_to,
                                       amount);
                if (rv == 0) {
                    rv = depositLockFee(amount_lock_fee, deposit.m_coin_type, amount_fee_outputs,
                                        n_inputs, fee_rate);
                }
                int64_t spent = amount + amount_lock_fee;
                for (const auto &fee_output : amount_fee_outputs) {
                    spent += fee_output.m_value;
                }
                if (rv != 0 || spent <= total) {
                    break;
                }
                amount -= spent - total;
            }
            closeDB();
        }
    }
    if (rv != 0) {
        LOGW("Deposit %s: could not price the request", hex_str(deposit.m_deposit_id).c_str());
    }
    return rv;
}

int BSXModule::requestFromViewKeyDeposit(const DepositInfo &deposit,
                                         const std::vector<DepositUtxo> &confirmed)
{
    SwapOptions options;
    int64_t total{0};
    const int rv = viewKeyDepositRequest(options, total, deposit, confirmed);
    return rv != 0 ? rv : sendDepositRequest(deposit, options, total);
}

int BSXModule::viewKeyDepositRequest(SwapOptions &options, int64_t &total,
                                     const DepositInfo &deposit,
                                     const std::vector<DepositUtxo> &confirmed)
{
    auto c_i = ci(deposit.m_coin_type);
    total = 0;
    for (const auto &utxo : confirmed) {
        total += utxo.m_value;
    }
    if (!c_i) {
        return 1;
    }
    int64_t amount{0};
    const int rv = depositRequestAmount(amount, deposit, total, confirmed.size(), 0);
    if (rv != 0) {
        return rv;
    }
    uint64_t fee_rate{0};
    if (0 != withViewKeyChain(deposit.m_coin_type,
                              [&](ViewKeyChain &chain) { return chain.feePerKb(fee_rate); })) {
        LOGW("Deposit %s: no fee estimate yet", hex_str(deposit.m_deposit_id).c_str());
        return 2;
    }
    if (amount <= c_i->dustThreshold()) {
        LOGE("Deposit %s is too small to swap", hex_str(deposit.m_deposit_id).c_str());
        return 1;
    }

    options = SwapOptions();
    options.m_coin_from = deposit.m_coin_type;
    options.m_coin_to = deposit.m_coin_to;
    options.m_amount_from = amount;
    options.m_amount_to = deposit.m_min_amount_to;
    options.m_address_to = deposit.m_address_to;
    options.m_spend_all = true;
    options.m_fee_rate_from = (int64_t)fee_rate;
    options.m_deposit_id = deposit.m_deposit_id;
    for (const auto &utxo : confirmed) {
        options.m_deposit_outputs.emplace_back(utxo.m_txid, utxo.m_vout);
    }
    return 0;
}

int BSXModule::sendDepositRequest(const DepositInfo &deposit, SwapOptions &options, int64_t total)
{
    options.m_referrer = deposit.m_referrer;
    options.m_min_reputation = deposit.m_min_reputation;
    options.m_min_lock_time = deposit.m_min_lock_time;
    SwapRequestReturn srr;
    int rv = requestSwap(options, srr);
    if (rv != 0) {
        LOGW("Deposit %s request not sent: %s", hex_str(deposit.m_deposit_id).c_str(),
             srr.m_str_error.c_str());
        return rv;
    }
    const RequestId request_id(srr.m_request_id, srr.m_request_id + 28);
    {
        BSX_SCOPED_LOCK lock(m_mtx_db);
        if (0 != openDB()) {
            return 1;
        }
        rv = updateDepositFrom(deposit, [&](DepositInfo &row) {
            row.m_state = DepositStates::REQUESTED;
            row.m_received = total;
            row.m_request_id = request_id;
        });
        closeDB();
    }
    if (rv == 2) {
        revokeSwapRequest(request_id);
        return rv;
    }
    LOGI("Deposit %s requested %s as request %s", hex_str(deposit.m_deposit_id).c_str(),
         formatAmount(deposit.m_coin_type, options.m_amount_from).c_str(),
         hex_str(request_id).c_str());
    return rv;
}

int BSXModule::proveViewKeyRequest(npb::SwapRequest &sr, const SwapOptions &options,
                                   std::string &str_error)
{
    sr.address_from.clear();
    sr.ownership_proof.clear();
    if (!viewKeyReserveProof(options.m_coin_from)) {
        return 0;
    }
    auto c_i = ci(options.m_coin_from);
    DepositInfo deposit;
    secure_bytes spend_key, view_key;
    int64_t view_key_id{0};
    {
        BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
        if (!c_i || 0 != openDB()) {
            str_error = "no database";
            return 1;
        }
        std::vector<DepositInfo> rows;
        int rv = loadDeposits(rows, {FilterData("deposit_id", options.m_deposit_id)});
        if (rv == 0 && rows.size() == 1) {
            deposit = rows[0];
            rv = viewKeyDepositKeys(spend_key, view_key, deposit);
        } else {
            rv = 1;
        }
        closeDB();
        if (rv != 0 || 0 != depositViewKeyId(view_key_id, deposit.m_deposit_id)) {
            str_error = "no deposit for the request";
            return 1;
        }
    }
    std::string address;
    if (0 != c_i->getAddressForScript(address, deposit.m_script)) {
        str_error = "no address for the deposit";
        return 1;
    }
    sr.address_from.assign(address.begin(), address.end());
    unsigned char commitment[32];
    std::vector<unsigned char> app_pkh;
    if (0 != getIdentityPkh(app_pkh) ||
        0 != sr.ownershipCommitment(commitment, m_settings.m_bridge_pubkey, app_pkh)) {
        str_error = "no commitment";
        return 1;
    }
    std::string proof;
    if (0 != withViewKeyChain(options.m_coin_from, [&](ViewKeyChain &chain) {
            return chain.reserveProof(proof, view_key_id, options.m_deposit_outputs, spend_key,
                                      view_key, hex_str(commitment, 32));
        })) {
        str_error = "the proof didn't build";
        return 1;
    }
    sr.ownership_proof.assign(proof.begin(), proof.end());
    return 0;
}

int BSXModule::signDepositSweep(DepositInfo &updated, int64_t &swept, const DepositInfo &deposit,
                                const std::vector<DepositUtxo> &utxos, int64_t replaced_fee)
{
    auto c_i = ci(deposit.m_coin_type);
    auto native = std::dynamic_pointer_cast<NativeWallet>(wallet(deposit.m_coin_type));
    if (!c_i || !native || utxos.empty()) {
        return 1;
    }
    if (c_i->m_est_fee_rate <= 0) {
        return 2;
    }
    std::vector<unsigned char> refund_script;
    std::vector<SwapInput> inputs;
    if (0 != c_i->getScriptForAddress(refund_script, deposit.m_refund_address) ||
        0 != depositSwapInputs(inputs, deposit, utxos)) {
        return 1;
    }
    auto tx = c_i->getTransaction();
    std::map<int, SwapInput> prevouts;
    std::vector<std::vector<std::vector<unsigned char>>> witness_stacks(inputs.size());
    int64_t total{0};
    for (size_t i = 0; i < inputs.size(); i++) {
        auto txin = tx->makeInput();
        if (0 != txin->setPrevout(inputs[i].m_outpoint.get()) ||
            0 != c_i->getP2WPKHDummyWitness(witness_stacks[i])) {
            return 1;
        }
        tx->m_vin.push_back(std::move(txin));
        total += inputs[i].m_output->value();
        prevouts[i] = inputs[i];
    }
    auto txout = tx->makeOutput();
    *txout->script() = refund_script;
    tx->m_vout.push_back(std::move(txout));
    const int64_t vsize =
        c_i->getTxVSize(tx.get(), 0, c_i->getWitnessStackSerialisedLength(witness_stacks));
    int64_t fee = CoinInterface::feeForVSize(c_i->m_est_fee_rate, vsize);
    if (replaced_fee > 0) {
        fee = std::max(fee, replaced_fee +
                                CoinInterface::feeForVSize(SWEEP_REPLACEMENT_FEE_RATE, vsize));
    }
    if (total - fee < c_i->dustThreshold()) {
        LOGE("Deposit %s is too small to sweep", hex_str(deposit.m_deposit_id).c_str());
        return 1;
    }
    tx->m_vout[0]->setValue(total - fee);
    std::string str_error;
    // After signing: a legacy input's signature is part of the txid
    if (tx->to_bytes(updated.m_sweep_tx, false, /* with_witness */ true) <= 0 ||
        0 != native->signTx(updated.m_sweep_tx, prevouts, str_error) ||
        0 != c_i->getTxid(updated.m_sweep_txid, updated.m_sweep_tx)) {
        LOGE("Deposit %s sweep not signed: %s", hex_str(deposit.m_deposit_id).c_str(),
             str_error.c_str());
        return 1;
    }
    updated.m_sweep_inputs.clear();
    for (const auto &utxo : utxos) {
        appendSweepInput(updated.m_sweep_inputs, utxo);
    }
    swept = total - fee;
    return 0;
}

int BSXModule::sweepDeposit(const DepositInfo &deposit, const std::vector<DepositUtxo> &utxos)
{
    auto c_i = ci(deposit.m_coin_type);
    if (c_i && c_i->viewKeyChain()) {
        return sweepViewKeyDeposit(deposit, utxos);
    }
    DepositInfo updated = deposit;
    int64_t swept{0};
    int rv = signDepositSweep(updated, swept, deposit, confirmedUtxos(utxos), 0);
    if (rv != 0) {
        return rv;
    }
    if (!deposit.m_sweep_tx.empty()) {
        auto previous = c_i->getTransaction();
        if (previous->from_bytes(deposit.m_sweep_tx.data(), deposit.m_sweep_tx.size()) <= 0) {
            LOGE("Deposit %s: the stored sweep does not decode",
                 hex_str(deposit.m_deposit_id).c_str());
            return 1;
        }
        for (const auto &txin : previous->m_vin) {
            appendOutpoint(updated.m_spent_outpoints, txin->txid(), txin->vout());
        }
    }
    updated.m_state = DepositStates::SWEEPING;
    rv = 1;
    {
        BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
        if (0 == openDB()) {
            rv = updateDepositFrom(deposit, [&](DepositInfo &row) {
                row.m_state = updated.m_state;
                row.m_spent_outpoints = updated.m_spent_outpoints;
                row.m_sweep_tx = updated.m_sweep_tx;
                row.m_sweep_txid = updated.m_sweep_txid;
                row.m_sweep_inputs = updated.m_sweep_inputs;
                row.m_sweep_signed_at = getTime();
                row.m_replaced_sweeps.clear();
            });
            closeDB();
        }
        if (rv == 0) {
            for (auto &watch : m_deposit_watches) {
                if (watch.m_deposit_id == deposit.m_deposit_id) {
                    watch.m_sweep_sent_at = getTime();
                    watch.m_polled = false;
                    watch.m_utxos.clear();
                }
            }
            broadcastSweep(updated);
        }
    }
    if (rv != 0) {
        return rv;
    }
    LOGI("Deposit %s sweeping %s to %s in %s", hex_str(deposit.m_deposit_id).c_str(),
         formatAmount(deposit.m_coin_type, swept).c_str(), deposit.m_refund_address.c_str(),
         hex_str(updated.m_sweep_txid).c_str());
    return rv;
}

int BSXModule::resignSweep(const DepositInfo &deposit, int64_t now)
{
    auto c_i = ci(deposit.m_coin_type);
    if (!c_i || c_i->viewKeyChain() || deposit.m_sweep_inputs.empty() ||
        now - deposit.m_sweep_signed_at < m_settings.m_deposit_sweep_resign_seconds ||
        c_i->m_est_fee_rate <= 0) {
        return 0;
    }
    {
        BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
        const auto it = std::find_if(
            m_deposit_watches.begin(), m_deposit_watches.end(),
            [&](const DepositWatch &watch) { return watch.m_deposit_id == deposit.m_deposit_id; });
        if (it == m_deposit_watches.end() || it->m_sweep_txid != deposit.m_sweep_txid ||
            it->m_sweep_height > 0) {
            return 0;
        }
    }
    std::vector<DepositUtxo> utxos;
    auto previous = c_i->getTransaction();
    if (0 != readSweepInputs(utxos, deposit.m_sweep_inputs) ||
        previous->from_bytes(deposit.m_sweep_tx.data(), deposit.m_sweep_tx.size()) <= 0) {
        LOGE("Deposit %s: the stored sweep does not decode", hex_str(deposit.m_deposit_id).c_str());
        return 1;
    }
    int64_t total{0};
    for (const auto &utxo : utxos) {
        total += utxo.m_value;
    }
    int64_t fee = total;
    for (const auto &txout : previous->m_vout) {
        fee -= txout->value();
    }
    if (CoinInterface::feeForVSize(c_i->m_est_fee_rate, c_i->getTxVSize(previous.get(), 0, 0)) <=
        fee) {
        return 0;
    }
    DepositInfo updated = deposit;
    int64_t swept{0};
    int rv = signDepositSweep(updated, swept, deposit, utxos, fee);
    if (rv != 0) {
        return rv;
    }
    appendReplacedSweep(updated.m_replaced_sweeps, deposit.m_sweep_tx);
    bool written{false};
    {
        BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
        if (0 != openDB()) {
            return 1;
        }
        std::vector<DepositInfo> rows;
        if (0 == loadDeposits(rows, {FilterData("deposit_id", deposit.m_deposit_id)}) &&
            rows.size() == 1 && rows[0].m_state == DepositStates::SWEEPING &&
            rows[0].m_sweep_txid == deposit.m_sweep_txid) {
            DepositInfo &row = rows[0];
            row.m_sweep_tx = updated.m_sweep_tx;
            row.m_sweep_txid = updated.m_sweep_txid;
            row.m_sweep_signed_at = now;
            row.m_replaced_sweeps = updated.m_replaced_sweeps;
            rv = updateDeposit(row);
            written = rv == 0;
        }
        closeDB();
        if (written) {
            for (auto &watch : m_deposit_watches) {
                if (watch.m_deposit_id == deposit.m_deposit_id) {
                    watch.m_sweep_sent_at = now;
                }
            }
            broadcastSweep(updated);
        }
    }
    if (written) {
        LOGI("Deposit %s sweep signed again with a fee of %s in %s",
             hex_str(deposit.m_deposit_id).c_str(),
             formatAmount(deposit.m_coin_type, total - swept).c_str(),
             hex_str(updated.m_sweep_txid).c_str());
    }
    return rv;
}

static bool hasSpentOutpoint(const std::vector<unsigned char> &outpoints,
                             const std::vector<unsigned char> &txid, uint32_t vout)
{
    for (size_t o = 0; txid.size() == 32 && o + 36 <= outpoints.size(); o += 36) {
        if (0 == memcmp(outpoints.data() + o, txid.data(), 32) &&
            ReadLE32(outpoints.data() + o + 32) == vout) {
            return true;
        }
    }
    return false;
}

int BSXModule::viewKeyDepositWallet(secure_bytes &spend_key, secure_bytes &view_key,
                                    std::vector<unsigned char> &script, int coin_type,
                                    uint32_t index)
{
    auto c_i = ci(coin_type);
    ExtKey child(*this);
    if (!c_i || !m_have_main_key ||
        0 != m_main_key->derivePath(child, strprintf("44h/%uh/0h", c_i->slip44())) ||
        0 != child.derive(child, NativeWallet::DEPOSIT_KEY_PATH_MARKER) ||
        0 != child.derive(child, index)) {
        LOGE("viewKeyDepositWallet: no account for coin %d", coin_type);
        return 1;
    }
    return c_i->viewKeyWallet(spend_key, view_key, script, std::span(child.key(), 32));
}

static std::string viewKeyWalletPath(const CoinInterface &c_i, uint32_t wallet_index)
{
    return strprintf("44h/%uh/0h/%uh/%uh", c_i.slip44(), BSXModule::VIEW_KEY_WALLET_PATH_MARKER,
                     wallet_index);
}

int BSXModule::viewKeyWalletKeys(secure_bytes &spend_key, secure_bytes &view_key,
                                 std::vector<unsigned char> &script, int coin_type,
                                 uint32_t wallet_index)
{
    auto c_i = ci(coin_type);
    ExtKey child(*this);
    if (!c_i || !c_i->viewKeyChain() || !m_have_main_key ||
        0 != m_main_key->derivePath(child, viewKeyWalletPath(*c_i, wallet_index))) {
        LOGE("viewKeyWalletKeys: no wallet %u for coin %d", wallet_index, coin_type);
        return 1;
    }
    return c_i->viewKeyWallet(spend_key, view_key, script, std::span(child.key(), 32));
}

int BSXModule::getWalletKeys(nlohmann::json &jr, int coin_type, const SecureString &password)
{
    std::vector<unsigned char> envelope;
    int rv;
    {
        BSX_SCOPED_LOCK lock(m_mtx_db);
        if (0 != openDB()) {
            jr = {{"error", "Unable to open the database"}};
            return 1;
        }
        rv = loadMainExtkey(envelope);
        closeDB();
    }
    if (rv == 2) {
        jr = {{"error", "The main key is not stored"}};
        return 2;
    }
    secure_bytes serialised;
    if (rv != 0) {
        jr = {{"error", "Unable to read the main key"}};
        return 1;
    }
    if (0 != encrypted_seed::decrypt(serialised, envelope, password)) {
        jr = {{"error", "Wrong password"}};
        return 3;
    }
    auto c_i = ci(coin_type);
    secure_bytes spend_key, view_key;
    std::vector<unsigned char> script;
    std::string address;
    if (!c_i || 0 != viewKeyWalletKeys(spend_key, view_key, script, coin_type, 0) ||
        0 != c_i->getAddressForScript(address, script)) {
        jr = {{"error", strprintf("No wallet keys for %s", Coins::to_str(coin_type))}};
        return 1;
    }
    ExtKey stored(*this), child(*this);
    secure_bytes stored_spend, stored_view;
    std::vector<unsigned char> stored_script;
    if (serialised.size() != ExtKey::SERIALISED_SIZE || 0 != stored.decode(serialised.data()) ||
        0 != stored.derivePath(child, viewKeyWalletPath(*c_i, 0)) ||
        0 != c_i->viewKeyWallet(stored_spend, stored_view, stored_script,
                                std::span(child.key(), 32)) ||
        stored_spend != spend_key) {
        jr = {{"error", "The main key in use is not the stored one"}};
        return 2;
    }
    // The module keeps them reversed; Monero's wallets read the scalar's own bytes
    std::reverse(spend_key.begin(), spend_key.end());
    std::reverse(view_key.begin(), view_key.end());
    jr = {{"address", address},
          {"view_key", hex_str(view_key.data(), view_key.size())},
          {"spend_key", hex_str(spend_key.data(), spend_key.size())}};
#if BSX_WALLET_XMR
    BSX_SCOPED_LOCK lock(m_mtx_db);
    const auto it = m_xmr_wallets.find(coin_type);
    if (it != m_xmr_wallets.end() && it->second && it->second->startHeight() >= 0) {
        jr["restore_height"] = it->second->startHeight();
    }
#endif
    return 0;
}

int BSXModule::viewKeyDepositKey(std::vector<unsigned char> &key_id,
                                 std::vector<unsigned char> &spend_pubkey,
                                 std::vector<unsigned char> &script, int coin_type, uint32_t index)
{
    auto c_i = ci(coin_type);
    secure_bytes spend_key, view_key;
    unsigned char hashed[32];
    key_id.resize(20);
    if (!c_i || 0 != viewKeyDepositWallet(spend_key, view_key, script, coin_type, index) ||
        0 != c_i->getPubkey(spend_pubkey, spend_key) ||
        0 != sha256(hashed, spend_pubkey.data(), spend_pubkey.size()) ||
        0 != ripemd160(key_id.data(), hashed, sizeof(hashed))) {
        return 1;
    }
    return 0;
}

int BSXModule::newViewKeyDeposit(DepositInfo &deposit)
{
    int index{0};
    std::vector<unsigned char> spend_pubkey;
    if (0 != getNextWalletKeyIndex(index, deposit.m_coin_type,
                                   NativeWallet::DEPOSIT_KEY_PATH_MARKER,
                                   BaseWallet::BIP44_PURPOSE) ||
        0 != viewKeyDepositKey(deposit.m_deposit_id, spend_pubkey, deposit.m_script,
                               deposit.m_coin_type, (uint32_t)index)) {
        return 1;
    }
    return saveWalletKey(deposit.m_coin_type, deposit.m_deposit_id,
                         {NativeWallet::DEPOSIT_KEY_PATH_MARKER, (uint32_t)index}, spend_pubkey,
                         BaseWallet::BIP44_PURPOSE);
}

int BSXModule::recordViewKeyDepositKey(int coin_type, uint32_t index)
{
    std::vector<unsigned char> key_id, spend_pubkey, script;
    std::vector<uint32_t> path;
    const std::vector<uint32_t> expected = {NativeWallet::DEPOSIT_KEY_PATH_MARKER, index};
    if (0 != viewKeyDepositKey(key_id, spend_pubkey, script, coin_type, index)) {
        return 1;
    }
    int purpose{0};
    const int rv = loadWalletKey(path, purpose, coin_type, key_id);
    if (rv == 2) {
        return saveWalletKey(coin_type, key_id, expected, spend_pubkey, BaseWallet::BIP44_PURPOSE);
    }
    return rv == 0 && path == expected && purpose == BaseWallet::BIP44_PURPOSE ? 0 : 1;
}

void BSXModule::checkViewKeyDepositScan(bool &done, DepositScan &scan, int64_t now)
{
    stepViewKeyDepositScan(done, scan, now);
    if (done) {
        forgetDepositScan(scan);
    }
    withViewKeyChain(scan.m_coin_type, [&](ViewKeyChain &chain) {
        chain.releaseHold();
        return 0;
    });
}

void BSXModule::forgetDepositScan(const DepositScan &scan)
{
    for (const auto &watches : {scan.m_watching, scan.m_checking}) {
        for (const auto &[id, index] : watches) {
            withViewKeyChain(scan.m_coin_type, [&](ViewKeyChain &chain) {
                chain.forget(id);
                return 0;
            });
        }
    }
    if (scan.m_search_id >= 0) {
        withViewKeyChain(scan.m_coin_type, [&](ViewKeyChain &chain) {
            chain.forget(scan.m_search_id);
            return 0;
        });
    }
}

void BSXModule::stepViewKeyDepositScan(bool &done, DepositScan &scan, int64_t now)
{
    auto c_i = ci(scan.m_coin_type);
    int64_t tip{-1}, scanned{-1};
    withViewKeyChain(scan.m_coin_type, [&](ViewKeyChain &chain) {
        tip = chain.chainHeight();
        scanned = chain.scannedHeight();
        return 0;
    });
    if (!c_i || tip < 0) {
        return;
    }
    if (scan.m_from_height < 0) {
        ViewKeyHeightSearch search;
        const bool start = scan.m_search_id < 0;
        if (start) {
            scan.m_search_id = m_next_view_key_id++;
        }
        withViewKeyChain(scan.m_coin_type, [&](ViewKeyChain &chain) {
            if (start) {
                chain.startHeightSearch(scan.m_search_id, (uint64_t)scan.m_from_time);
            }
            search = chain.heightSearch(scan.m_search_id);
            if (search.m_state != ViewKeySearchStates::SEARCHING) {
                chain.forget(scan.m_search_id);
            }
            return 0;
        });
        if (search.m_state == ViewKeySearchStates::SEARCHING) {
            return;
        }
        scan.m_search_id = -1;
        if (search.m_state != ViewKeySearchStates::FOUND) {
            LOGE("checkDepositScans: no %s height for %s: %s", c_i->coinTicker(),
                 unix_to_iso_date(scan.m_from_time).c_str(), search.m_error.c_str());
            done = true;
            return;
        }
        scan.m_from_height = (int64_t)search.m_height;
        LOGI("Deposit scan: %s from height %" PRId64 " for %s", c_i->coinTicker(),
             scan.m_from_height, unix_to_iso_date(scan.m_from_time).c_str());
    }
    if (!scan.m_restore.empty()) {
        const std::vector<SavedDepositWatch> restore = std::move(scan.m_restore);
        scan.m_restore.clear();
        for (const auto &saved : restore) {
            const uint64_t start = std::max<uint64_t>(
                saved.m_start, (uint64_t)std::max<int64_t>(scan.m_saved_resume, 0));
            if (0 != watchViewKeyDepositIndex(scan, saved.m_index, start, saved.m_outputs,
                                              saved.m_start, saved.m_caught_up)) {
                done = true;
                return;
            }
        }
        LOGI("Deposit scan: %s resumes at height %" PRId64 ", %zu indices watched",
             c_i->coinTicker(), scan.m_saved_resume, restore.size());
        return;
    }
    const int64_t scan_end = scan.m_highest_used + 1 + DEPOSIT_SCAN_GAP_LIMIT;
    checkViewKeyRecoveries(scan);
    if (scan.m_watching.empty()) {
        if (scan.m_next_index >= scan_end && !scan.m_checking.empty()) {
            saveViewKeyDepositScan(scan, scanned);
            return;
        }
        if (scan.m_next_index >= scan_end && scan.m_unproven) {
            LOGW("Scanned the %s deposit chain, but a used index's spends weren't checked, so it "
                 "scans again at start",
                 c_i->coinTicker());
            if (scan.m_rescan) {
                DepositScan again;
                again.m_coin_type = scan.m_coin_type;
                again.m_from_height = scan.m_from_height;
                again.m_from_time = scan.m_from_time;
                again.m_rescan = true;
                again.m_save_due = true;
                saveViewKeyDepositScan(again, -1);
            } else {
                openDB();
                deleteKVString(depositScanStateKey(scan.m_coin_type));
                closeDB();
            }
            done = true;
            return;
        }
        if (scan.m_next_index >= scan_end) {
            openDB();
            const int rv = setKVInt(depositScanKey(scan.m_coin_type), now);
            if (rv == 0) {
                deleteKVString(depositScanStateKey(scan.m_coin_type));
            }
            closeDB();
            if (rv != 0) {
                LOGE("checkDepositScans: recording the %s scan failed", c_i->coinTicker());
                return;
            }
            LOGI("Scanned the %s deposit chain from height %" PRId64
                 ", highest used index %" PRId64,
                 c_i->coinTicker(), scan.m_from_height, scan.m_highest_used);
            done = true;
            return;
        }
        const int64_t from = scan.m_pass_from >= 0 ? scan.m_pass_from : scan.m_from_height;
        while (scan.m_next_index < scan_end) {
            const uint32_t index = scan.m_next_index++;
            if (0 !=
                watchViewKeyDepositIndex(scan, index, (uint64_t)from, "", (uint64_t)from, false)) {
                done = true;
                return;
            }
        }
        scan.m_pass_to = tip;
        scan.m_save_due = true;
        return;
    }
    for (const auto &[id, index] : scan.m_watching) {
        bool used{false};
        withViewKeyChain(scan.m_coin_type, [&](ViewKeyChain &chain) {
            used = !chain.outputs(id).empty();
            return 0;
        });
        if (used) {
            scan.m_highest_used = std::max<int64_t>(scan.m_highest_used, index);
        }
    }
    // The scan holds after a block paying a watch, so an index added here starts at the next block
    while ((int64_t)scan.m_next_index < scan.m_highest_used + 1 + DEPOSIT_SCAN_GAP_LIMIT) {
        const uint32_t index = scan.m_next_index++;
        const int64_t from = std::max<int64_t>(scanned + 1, scan.m_from_height);
        if (0 != watchViewKeyDepositIndex(scan, index, (uint64_t)from, "", (uint64_t)from, false)) {
            done = true;
            return;
        }
        scan.m_save_due = true;
    }
    if (scanned < scan.m_pass_to) {
        saveViewKeyDepositScan(scan, scanned);
        return;
    }
    if (!scan.m_catching.empty()) {
        int state{ViewKeyCatchUpStates::NONE};
        withViewKeyChain(scan.m_coin_type, [&](ViewKeyChain &chain) {
            state = chain.catchUpState();
            if (state == ViewKeyCatchUpStates::DONE) {
                chain.finishCatchUp();
            }
            return 0;
        });
        if (state == ViewKeyCatchUpStates::RUNNING) {
            saveViewKeyDepositScan(scan, scanned);
            return;
        }
        if (state == ViewKeyCatchUpStates::DONE) {
            LOGI("Deposit scan: %s caught up %zu indices", c_i->coinTicker(),
                 scan.m_catching.size());
            scan.m_caught_up.insert(scan.m_catching.begin(), scan.m_catching.end());
            scan.m_save_due = true;
        }
        scan.m_catching.clear();
        // What the catch-up found widens the window on the next update, before the pass ends
        saveViewKeyDepositScan(scan, scanned);
        return;
    }
    // An index added mid-pass is scanned again from the birthday's height up to where it started
    std::map<int64_t, uint64_t> behind;
    uint64_t behind_to{0};
    for (const auto &[id, index] : scan.m_watching) {
        const uint64_t start = scan.m_starts[id];
        if (start > (uint64_t)scan.m_from_height && !scan.m_caught_up.count(id)) {
            behind[id] = start;
            behind_to = std::max(behind_to, start - 1);
            scan.m_catching.insert(id);
        }
    }
    if (!behind.empty()) {
        withViewKeyChain(scan.m_coin_type, [&](ViewKeyChain &chain) {
            chain.startCatchUp((uint64_t)scan.m_from_height, behind_to, behind);
            return 0;
        });
        LOGI("Deposit scan: %s catches up %zu indices from height %" PRId64 " to %llu",
             c_i->coinTicker(), behind.size(), scan.m_from_height, (unsigned long long)behind_to);
        saveViewKeyDepositScan(scan, scanned);
        return;
    }
    openDB();
    for (const auto &[id, index] : scan.m_watching) {
        bool used{false};
        withViewKeyChain(scan.m_coin_type, [&](ViewKeyChain &chain) {
            used = !chain.outputs(id).empty();
            return 0;
        });
        bool check = used;
        if (used && 0 != recordViewKeyDepositKey(scan.m_coin_type, index)) {
            LOGE("checkDepositScans: recording %s deposit index %u failed", c_i->coinTicker(),
                 index);
            check = false;
            scan.m_unproven = true;
        } else if (used) {
            scan.m_highest_used = std::max<int64_t>(scan.m_highest_used, index);
            LOGI("Deposit scan: %s index %u has outputs", c_i->coinTicker(), index);
        }
        secure_bytes spend_key, view_key;
        std::vector<unsigned char> deposit_id, spend_pubkey, script;
        std::vector<DepositInfo> rows;
        check = check &&
                0 == viewKeyDepositKey(deposit_id, spend_pubkey, script, scan.m_coin_type, index) &&
                0 == loadDeposits(rows, {FilterData("deposit_id", deposit_id)}) && rows.empty() &&
                0 == viewKeyDepositWallet(spend_key, view_key, script, scan.m_coin_type, index);
        withViewKeyChain(scan.m_coin_type, [&](ViewKeyChain &chain) {
            if (check) {
                chain.startSpentCheck(id, spend_key);
            } else {
                chain.forget(id);
            }
            return 0;
        });
        if (check) {
            scan.m_checking[id] = index;
        }
    }
    closeDB();
    scan.m_watching.clear();
    std::erase_if(scan.m_starts, [&](const auto &s) { return !scan.m_checking.count(s.first); });
    scan.m_pass_from = scanned + 1;
    scan.m_save_due = true;
    saveViewKeyDepositScan(scan, scanned);
}

int BSXModule::watchViewKeyDepositIndex(DepositScan &scan, uint32_t index, uint64_t start,
                                        const std::string &outputs, uint64_t recorded_start,
                                        bool caught_up)
{
    auto c_i = ci(scan.m_coin_type);
    secure_bytes spend_key;
    std::vector<unsigned char> script;
    ViewKeyLock lock;
    if (!c_i ||
        0 != viewKeyDepositWallet(spend_key, lock.m_view_key, script, scan.m_coin_type, index) ||
        0 != c_i->getPubkey(lock.m_spend_pubkey, spend_key)) {
        LOGE("checkDepositScans: no keys for %s deposit index %u", Coins::to_str(scan.m_coin_type),
             index);
        return 1;
    }
    lock.m_start_height = start;
    lock.m_hold = true;
    const int64_t id = m_next_view_key_id++;
    int rv{0};
    withViewKeyChain(scan.m_coin_type, [&](ViewKeyChain &chain) {
        chain.watchLock(id, lock);
        if (!outputs.empty()) {
            rv = chain.restoreOutputs(id, outputs, recorded_start);
        }
        return 0;
    });
    if (rv != 0) {
        LOGW("Deposit scan: %s index %u's saved outputs don't read",
             Coins::to_str(scan.m_coin_type), index);
        scan.m_unproven = true;
    }
    scan.m_watching[id] = index;
    scan.m_starts[id] = recorded_start;
    if (caught_up) {
        scan.m_caught_up.insert(id);
    }
    return 0;
}

void BSXModule::saveViewKeyDepositScan(DepositScan &scan, int64_t scanned)
{
    const int64_t resume =
        std::max<int64_t>(scan.m_from_height, scanned - VIEW_KEY_SCAN_RESUME_MARGIN);
    if (!scan.m_save_due && resume < scan.m_saved_resume + DEPOSIT_SCAN_SAVE_BLOCKS) {
        return;
    }
    std::vector<std::pair<int64_t, uint32_t>> watched(scan.m_watching.begin(),
                                                      scan.m_watching.end());
    watched.insert(watched.end(), scan.m_checking.begin(), scan.m_checking.end());
    nlohmann::json watches = nlohmann::json::array();
    for (const auto &[id, index] : watched) {
        std::string outputs;
        withViewKeyChain(scan.m_coin_type, [&](ViewKeyChain &chain) {
            outputs = chain.savedOutputs(id, (uint64_t)resume);
            return 0;
        });
        watches.push_back({{"index", index},
                           {"start", scan.m_starts[id]},
                           {"outputs", outputs},
                           {"caught_up", scan.m_caught_up.count(id) > 0}});
    }
    const nlohmann::json state = {{"from_time", scan.m_from_time},
                                  {"from_height", scan.m_from_height},
                                  {"pass_from", scan.m_pass_from},
                                  {"pass_to", scan.m_pass_to},
                                  {"next_index", scan.m_next_index},
                                  {"highest_used", scan.m_highest_used},
                                  {"resume", resume},
                                  {"rescan", scan.m_rescan},
                                  {"watches", watches}};
    openDB();
    const int rv = setKVString(depositScanStateKey(scan.m_coin_type), state.dump());
    closeDB();
    if (rv != 0) {
        LOGE("Deposit scan: saving the %s scan's progress failed", Coins::to_str(scan.m_coin_type));
        return;
    }
    scan.m_saved_resume = resume;
    scan.m_save_due = false;
}

void BSXModule::saveUtxoDepositScan(DepositScan &scan)
{
    // Every index below the lowest still being asked about is settled in the db
    int64_t settled = scan.m_next_index;
    for (const auto &[id, index] : scan.m_pending) {
        settled = std::min<int64_t>(settled, index);
    }
    for (const auto &[id, fetch] : scan.m_fetching) {
        settled = std::min<int64_t>(settled, fetch.m_index);
    }
    for (const auto &[id, index] : scan.m_unspent) {
        settled = std::min<int64_t>(settled, index);
    }
    const std::string state = nlohmann::json({{"from_time", scan.m_from_time},
                                              {"rescan", scan.m_rescan},
                                              {"next_index", settled},
                                              {"highest_used", scan.m_highest_used},
                                              {"unproven", scan.m_unproven}})
                                  .dump();
    if (state == scan.m_saved_state) {
        return;
    }
    openDB();
    const int rv = setKVString(depositScanStateKey(scan.m_coin_type), state);
    closeDB();
    if (rv != 0) {
        LOGE("Deposit scan: saving the %s scan's progress failed", Coins::to_str(scan.m_coin_type));
        return;
    }
    scan.m_saved_state = state;
}

int BSXModule::loadUtxoDepositScan(DepositScan &scan)
{
    std::string text;
    if (0 != getKVString(depositScanStateKey(scan.m_coin_type), text)) {
        return 2;
    }
    const nlohmann::json state = nlohmann::json::parse(text, nullptr, false);
    const bool readable = state.is_object() &&
                          state.value("from_time", nlohmann::json()).is_number_integer() &&
                          state.value("rescan", nlohmann::json()).is_boolean() &&
                          state.value("next_index", nlohmann::json()).is_number_unsigned() &&
                          state.value("highest_used", nlohmann::json()).is_number_integer() &&
                          state.value("unproven", nlohmann::json()).is_boolean();
    if (!readable ||
        (!state["rescan"].get<bool>() && state["from_time"].get<int64_t>() != scan.m_from_time)) {
        LOGW("Deposit scan: %s's saved progress doesn't apply, it scans from the start",
             Coins::to_str(scan.m_coin_type));
        deleteKVString(depositScanStateKey(scan.m_coin_type));
        return 1;
    }
    scan.m_rescan = state["rescan"].get<bool>();
    scan.m_from_time = state["from_time"].get<int64_t>();
    scan.m_next_index = state["next_index"].get<uint32_t>();
    scan.m_highest_used = state["highest_used"].get<int64_t>();
    scan.m_unproven = state["unproven"].get<bool>();
    scan.m_saved_state = text;
    LOGI("Deposit scan: %s's saved progress resumes at index %u", Coins::to_str(scan.m_coin_type),
         scan.m_next_index);
    return 0;
}

int BSXModule::loadViewKeyDepositScan(DepositScan &scan)
{
    std::string text;
    if (0 != getKVString(depositScanStateKey(scan.m_coin_type), text)) {
        return 2;
    }
    const nlohmann::json state = nlohmann::json::parse(text, nullptr, false);
    const char *fields[] = {"from_time",  "pass_from", "pass_to",     "from_height",
                            "next_index", "resume",    "highest_used"};
    bool readable = state.is_object() && state.contains("watches") && state["watches"].is_array() &&
                    state.contains("rescan") && state["rescan"].is_boolean();
    for (const char *field : fields) {
        readable = readable && state.contains(field) && state[field].is_number_integer();
    }
    std::vector<SavedDepositWatch> restore;
    for (const auto &w : readable ? state["watches"] : nlohmann::json::array()) {
        if (!w.is_object() || !w.value("index", nlohmann::json()).is_number_unsigned() ||
            !w.value("start", nlohmann::json()).is_number_unsigned() ||
            !w.value("outputs", nlohmann::json()).is_string() ||
            !w.value("caught_up", nlohmann::json()).is_boolean()) {
            readable = false;
            break;
        }
        restore.push_back({w["index"].get<uint32_t>(), w["start"].get<uint64_t>(),
                           w["outputs"].get<std::string>(), w["caught_up"].get<bool>()});
    }
    if (!readable ||
        (!state["rescan"].get<bool>() && state["from_time"].get<int64_t>() != scan.m_from_time)) {
        LOGW("Deposit scan: %s's saved progress doesn't apply, it scans from the start",
             Coins::to_str(scan.m_coin_type));
        deleteKVString(depositScanStateKey(scan.m_coin_type));
        return 1;
    }
    scan.m_rescan = state["rescan"].get<bool>();
    scan.m_from_time = state["from_time"].get<int64_t>();
    scan.m_from_height = state["from_height"].get<int64_t>();
    scan.m_pass_from = state["pass_from"].get<int64_t>();
    scan.m_pass_to = state["pass_to"].get<int64_t>();
    scan.m_next_index = (uint32_t)state["next_index"].get<int64_t>();
    scan.m_highest_used = state["highest_used"].get<int64_t>();
    scan.m_saved_resume = state["resume"].get<int64_t>();
    scan.m_restore = std::move(restore);
    LOGI("Deposit scan: %s's saved progress resumes at height %" PRId64,
         Coins::to_str(scan.m_coin_type), scan.m_saved_resume);
    return 0;
}

void BSXModule::checkViewKeyRecoveries(DepositScan &scan)
{
    for (auto it = scan.m_checking.begin(); it != scan.m_checking.end();) {
        const auto [id, index] = *it;
        ViewKeySpentCheck check;
        withViewKeyChain(scan.m_coin_type, [&](ViewKeyChain &chain) {
            check = chain.spentCheck(id);
            if (check.m_state != ViewKeySearchStates::SEARCHING) {
                chain.forget(id);
            }
            return 0;
        });
        if (check.m_state == ViewKeySearchStates::SEARCHING) {
            ++it;
            continue;
        }
        scan.m_starts.erase(id);
        scan.m_save_due = true;
        it = scan.m_checking.erase(it);
        if (check.m_state != ViewKeySearchStates::FOUND) {
            LOGW("Deposit scan: %s index %u's spends weren't checked: %s",
                 Coins::to_str(scan.m_coin_type), index, check.m_error.c_str());
            scan.m_unproven = true;
            continue;
        }
        std::vector<unsigned char> spent;
        for (const auto &output : check.m_spent) {
            appendOutpoint(spent, output.m_txid.data(), (int)output.m_index);
        }
        int64_t created_height{-1};
        for (const auto &output : check.m_unspent) {
            if (created_height < 0 || (int64_t)output.m_height < created_height) {
                created_height = (int64_t)output.m_height;
            }
        }
        if (created_height < 0) {
            LOGI("Deposit scan: %s index %u's outputs are all spent",
                 Coins::to_str(scan.m_coin_type), index);
            openDB();
            const int rv = recordSpentDeposit(scan.m_coin_type, index, spent);
            closeDB();
            if (rv != 0) {
                LOGE("Deposit scan: recording spent %s index %u failed",
                     Coins::to_str(scan.m_coin_type), index);
                scan.m_unproven = true;
            }
            continue;
        }
        openDB();
        const int rv = recoverDeposit(scan.m_coin_type, index, (int)created_height, spent);
        closeDB();
        if (rv != 0) {
            LOGE("Deposit scan: recovering %s index %u failed", Coins::to_str(scan.m_coin_type),
                 index);
            scan.m_unproven = true;
        }
    }
}

int BSXModule::viewKeyDepositKeys(secure_bytes &spend_key, secure_bytes &view_key,
                                  const DepositInfo &deposit)
{
    std::vector<uint32_t> path;
    std::vector<unsigned char> script;
    int purpose{0};
    if (0 != loadWalletKey(path, purpose, deposit.m_coin_type, deposit.m_deposit_id) ||
        purpose != BaseWallet::BIP44_PURPOSE || path.size() != 2 ||
        path[0] != NativeWallet::DEPOSIT_KEY_PATH_MARKER ||
        0 != viewKeyDepositWallet(spend_key, view_key, script, deposit.m_coin_type, path[1]) ||
        script != deposit.m_script) {
        LOGE("viewKeyDepositKeys: deposit %s has no key", hex_str(deposit.m_deposit_id).c_str());
        return 1;
    }
    return 0;
}

void BSXModule::viewKeyDepositUtxos(std::vector<DepositUtxo> &utxos, const DepositWatch &watch,
                                    const DepositInfo &deposit)
{
    std::vector<ViewKeyOutput> found;
    withViewKeyChain(deposit.m_coin_type, [&](ViewKeyChain &chain) {
        found = chain.outputs(watch.m_view_key_id);
        return 0;
    });
    for (const auto &output : found) {
        if (hasSpentOutpoint(deposit.m_spent_outpoints, output.m_txid, output.m_index)) {
            continue;
        }
        DepositUtxo utxo;
        utxo.m_txid = output.m_txid;
        utxo.m_vout = output.m_index;
        utxo.m_value = (int64_t)output.m_amount;
        // Confirmed means spendable here: lock tx b can't spend an output any sooner
        utxo.m_height = output.m_spendable ? (int)output.m_height : 0;
        utxos.push_back(std::move(utxo));
    }
}

// A view-key chain's fee estimate saturates at half of int64 (xmr::MAX_FEE);
// an estimate there, or at zero, is a daemon that cannot be used, and twice
// it would not fit the module's signed amounts.
static constexpr uint64_t MAX_VIEW_KEY_FEE = uint64_t(INT64_MAX) / 2;

int BSXModule::viewKeyLockFee(uint64_t &fee, int coin_type, size_t n_inputs, size_t n_fee_outputs)
{
    // The built tx runs a few bytes over the estimate and the rate can rise before lock tx b
    // goes out, so twice the estimate is kept back; what isn't spent is change to the deposit
    uint64_t estimate{0};
    if (0 != withViewKeyChain(coin_type, [&](ViewKeyChain &chain) {
            return chain.estimateFee(estimate, n_inputs, n_fee_outputs + 2);
        })) {
        return 1;
    }
    // An estimate at the saturation point is a daemon that cannot be used
    if (estimate == 0 || estimate >= MAX_VIEW_KEY_FEE) {
        LOGE("viewKeyLockFee: fee estimate out of range");
        return 1;
    }
    fee = 2 * estimate;
    return 0;
}

int BSXModule::swapAmountFloor(int64_t &floor, int coin_type)
{
    auto c_i = ci(coin_type);
    if (!c_i) {
        return 1;
    }
    floor = c_i->dustThreshold();
    if (!c_i->viewKeyChain()) {
        return 0;
    }
    // Lock B is claimed or refunded by sweeping it, and the rate can rise before then
    uint64_t fee{0};
    {
        BSX_SCOPED_LOCK lock(m_mtx_view_key_info);
        const auto it = m_view_key_sweep_fees.find(coin_type);
        if (it == m_view_key_sweep_fees.end()) {
            return 2;
        }
        fee = it->second;
    }
    // 2 * MAX_FEE is INT64_MAX; an estimate at the saturation point means a
    // daemon out of range, and no floor can be set from it.
    if (fee == 0 || fee >= MAX_VIEW_KEY_FEE) {
        LOGE("swapAmountFloor: fee estimate out of range");
        return 2;
    }
    floor = std::max<int64_t>(floor, (int64_t)(2 * fee));
    return 0;
}

int BSXModule::checkViewKeyFloor(std::string &str_error, int coin_type, int64_t amount,
                                 const char *name)
{
    auto c_i = ci(coin_type);
    if (!c_i || !c_i->viewKeyChain()) {
        return 0;
    }
    int64_t floor{0};
    const int rv = swapAmountFloor(floor, coin_type);
    if (rv != 0) {
        str_error = strprintf("No %s fee estimate yet", c_i->coinTicker());
        return rv;
    }
    if (amount < floor) {
        str_error = strprintf("%s is too small to spend: at least %s %s", name,
                              formatAmount(coin_type, floor), c_i->coinTicker());
        return 1;
    }
    return 0;
}

void BSXModule::settleViewKeySweep(DepositInfo &deposit, DepositWatch &watch, int64_t now)
{
    auto c_i = ci(deposit.m_coin_type);
    watch.m_unconfirmed = 0;
    ViewKeyTxStatus status;
    if (!c_i || 0 != withViewKeyChain(deposit.m_coin_type, [&](ViewKeyChain &chain) {
                    status = chain.txStatus(watch.m_view_key_id);
                    return 0;
                })) {
        return;
    }
    if (status.m_depth >= (uint64_t)std::max(c_i->m_blocks_confirmed, 1)) {
        deposit.m_state = DepositStates::SWEPT;
        return;
    }
    if (!status.m_accepted && !status.m_error.empty() && status.m_error != watch.m_sweep_error) {
        watch.m_sweep_error = status.m_error;
        LOGW("Deposit %s: sweep refused: %s", hex_str(deposit.m_deposit_id).c_str(),
             status.m_error.c_str());
    }
    if (now - watch.m_sweep_sent_at >= (status.m_accepted ? m_settings.m_retry_submit_delay : 60)) {
        watch.m_sweep_sent_at = now;
        withViewKeyChain(deposit.m_coin_type, [&](ViewKeyChain &chain) {
            chain.sendTx(watch.m_view_key_id, deposit.m_sweep_txid, deposit.m_sweep_tx);
            return 0;
        });
    }
}

int BSXModule::sweepViewKeyDeposit(const DepositInfo &deposit,
                                   const std::vector<DepositUtxo> &utxos)
{
    auto c_i = ci(deposit.m_coin_type);
    const std::vector<DepositUtxo> confirmed = confirmedUtxos(utxos);
    if (!c_i || confirmed.empty()) {
        return 1;
    }
    ViewKeySpend spend;
    uint64_t total{0}, fee{0};
    for (const auto &utxo : confirmed) {
        spend.m_inputs.emplace_back(utxo.m_txid, utxo.m_vout);
        total += (uint64_t)utxo.m_value;
    }
    if (0 != withViewKeyChain(deposit.m_coin_type,
                              [&](ViewKeyChain &chain) {
                                  return chain.estimateFee(fee, confirmed.size(), 2);
                              }) ||
        total <= fee || 0 != c_i->getScriptForAddress(spend.m_dest, deposit.m_refund_address)) {
        return 1;
    }
    const int64_t now = getTime();
    BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
    DepositWatch *watch = nullptr;
    for (auto &w : m_deposit_watches) {
        if (w.m_deposit_id == deposit.m_deposit_id) {
            watch = &w;
        }
    }
    if (!watch || 0 != openDB()) {
        return 1;
    }
    secure_bytes view_key;
    spend.m_source = watch->m_view_key_id;
    int rv = viewKeyDepositKeys(spend.m_spend_key, view_key, deposit);
    ViewKeySweep built;
    if (rv == 0) {
        rv = withViewKeyChain(deposit.m_coin_type, [&](ViewKeyChain &chain) {
            const ViewKeySweep current = chain.sweep(spend.m_source);
            if (current.m_state == ViewKeySweepStates::FAILED) {
                if (current.m_error != watch->m_sweep_error) {
                    watch->m_sweep_error = current.m_error;
                    LOGW("Deposit %s: sweep: %s", hex_str(deposit.m_deposit_id).c_str(),
                         current.m_error.c_str());
                }
                if (now - watch->m_sweep_started_at < 60) {
                    return 0;
                }
            }
            if (current.m_state != ViewKeySweepStates::BUILDING &&
                current.m_state != ViewKeySweepStates::BUILT) {
                watch->m_sweep_started_at = now;
            }
            if (0 != chain.startSpend(spend.m_source, spend)) {
                return 1;
            }
            built = chain.sweep(spend.m_source);
            return 0;
        });
    }
    if (rv != 0 || built.m_state != ViewKeySweepStates::BUILT) {
        closeDB();
        return rv;
    }
    rv = updateDepositFrom(deposit, [&](DepositInfo &row) {
        row.m_state = DepositStates::SWEEPING;
        for (const auto &[txid, vout] : spend.m_inputs) {
            appendOutpoint(row.m_spent_outpoints, txid.data(), (int)vout);
        }
        row.m_sweep_tx = built.m_tx_data;
        row.m_sweep_txid = built.m_txid;
    });
    closeDB();
    if (rv != 0) {
        return rv;
    }
    watch->m_sweep_sent_at = now;
    watch->m_polled = false;
    watch->m_utxos.clear();
    withViewKeyChain(deposit.m_coin_type, [&](ViewKeyChain &chain) {
        chain.sendTx(spend.m_source, built.m_txid, built.m_tx_data);
        return 0;
    });
    LOGI("Deposit %s sweeping %zu outputs to %s in %s", hex_str(deposit.m_deposit_id).c_str(),
         spend.m_inputs.size(), deposit.m_refund_address.c_str(), hex_str(built.m_txid).c_str());
    return 0;
}

void BSXModule::forgetViewKeyWatches()
{
    for (const auto &watch : m_deposit_watches) {
        auto c_i = ci(watch.m_coin_type);
        if (c_i && c_i->viewKeyChain()) {
            withViewKeyChain(watch.m_coin_type, [&](ViewKeyChain &chain) {
                chain.forget(watch.m_view_key_id);
                return 0;
            });
        }
    }
    for (const auto &[id, swap] : m_view_key_swaps) {
        withViewKeyChain(swap.m_coin_type, [&](ViewKeyChain &chain) {
            chain.forget(id);
            return 0;
        });
    }
    m_view_key_swaps.clear();
    for (const auto &scan : m_deposit_scans) {
        forgetDepositScan(scan);
    }
}

int BSXModule::setDepositState(DepositInfo &deposit, int state)
{
    int rv{1};
    {
        BSX_SCOPED_LOCK lock(m_mtx_db);
        if (0 == openDB()) {
            rv = updateDepositFrom(deposit, [&](DepositInfo &row) { row.m_state = state; });
            closeDB();
        }
    }
    if (rv == 0) {
        deposit.m_state = state;
        LOGI("Deposit %s - State changed %s.", hex_str(deposit.m_deposit_id).c_str(),
             DepositStates::to_str(deposit.m_state));
    }
    return rv;
}

int BSXModule::depositSwapProgress(bool &lock_mined, bool &swap_ended, SwapTx &lock_tx,
                                   const RequestId &request_id)
{
    std::vector<OfferData> offers;
    std::vector<SwapInfo> swaps;
    if (0 != loadOffers(offers, request_id, /* chosen_only */ true) || 0 != getSwapList(swaps)) {
        return 1;
    }
    for (const auto &swap : swaps) {
        if (offers.size() != 1 || swap.m_request_id != request_id ||
            swap.m_offer_id != offers[0].m_offer_id) {
            continue;
        }
        const int lock_type = swap.m_initiating ? TxTypes::A_LOCK : TxTypes::B_LOCK;
        lock_mined = 0 == loadSwapTx(lock_tx, {FilterData("swap_id", swap.m_swap_id),
                                               FilterData("tx_type", lock_type)}) &&
                     lock_tx.m_state >= TxStates::IN_CHAIN;
        StateData state_info;
        if (0 != getStateInfo(state_info, swap.m_state)) {
            return 1;
        }
        swap_ended = state_info.m_swap_ended;
        break;
    }
    return 0;
}

int BSXModule::checkDepositRequest(DepositInfo &deposit, const std::vector<DepositUtxo> *utxos,
                                   bool expired)
{
    std::vector<SwapRequestInfo> requests;
    bool lock_mined{false}, swap_ended{false};
    SwapTx lock_tx;
    {
        BSX_SCOPED_LOCK lock(m_mtx_db);
        if (0 != openDB()) {
            return 1;
        }
        int rv = getSwapRequestList(requests, &deposit.m_request_id);
        if (rv == 0 && requests.size() == 1 &&
            requests[0].m_state == SwapRequestStates::ACCEPT_SENT) {
            rv = depositSwapProgress(lock_mined, swap_ended, lock_tx, deposit.m_request_id);
        }
        closeDB();
        if (rv != 0 || requests.size() > 1) {
            return 1;
        }
    }
    if (requests.empty()) {
        return setDepositState(deposit, DepositStates::NO_OFFER);
    }
    const int request_state = requests[0].m_state;
    if (request_state == SwapRequestStates::EXPIRED ||
        request_state == SwapRequestStates::REVOKED || request_state == SwapRequestStates::ERROR) {
        return setDepositState(deposit, DepositStates::NO_OFFER);
    }
    if (expired && (request_state == SwapRequestStates::SENT ||
                    request_state == SwapRequestStates::OFFER_RECEIVED)) {
        return revokeSwapRequest(deposit.m_request_id);
    }
    if (lock_mined) {
        return setDepositState(deposit, DepositStates::SPENT);
    }
    // Its lock tx never left this node, so nothing spent the deposit: it can be requested again
    if (swap_ended && lock_tx.m_state < TxStates::PUBLISHING && deposit.m_spent_outpoints.empty()) {
        return setDepositState(deposit, DepositStates::NO_OFFER);
    }
    // Only lock tx b spends a requested view-key deposit's outputs: the daemons' check of it decides
    auto c_i = ci(deposit.m_coin_type);
    if (swap_ended && c_i && c_i->viewKeyChain() && !deposit.m_spent_outpoints.empty()) {
        ViewKeyTxStatus status;
        status.m_missing = lock_tx.m_txid.size() != 32;
        int rv{0};
        {
            BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
            int64_t view_key_id{0};
            if (!status.m_missing) {
                if (0 != depositViewKeyId(view_key_id, deposit.m_deposit_id)) {
                    return 0;
                }
                withViewKeyChain(deposit.m_coin_type, [&](ViewKeyChain &chain) {
                    chain.trackTx(view_key_id, lock_tx.m_txid);
                    status = chain.txStatus(view_key_id);
                    return 0;
                });
            }
            if (status.m_depth == 0 && !status.m_missing) {
                return 0;
            }
            if (0 != openDB()) {
                return 1;
            }
            int tx_state{0};
            rv = status.m_depth > 0
                     ? recordSentLockB(tx_state, lock_tx, status, c_i->m_blocks_confirmed)
                     : updateDepositFrom(deposit,
                                         [](DepositInfo &row) { row.m_spent_outpoints.clear(); });
            closeDB();
        }
        if (rv == 0 && status.m_depth > 0) {
            return setDepositState(deposit, DepositStates::SPENT);
        }
        return rv;
    }
    if (swap_ended && utxos) {
        return sweepDeposit(deposit, *utxos);
    }
    return 0;
}

int BSXModule::checkDeposits(int64_t now)
{
    std::vector<DepositInfo> deposits, sweeping;
    std::map<std::vector<unsigned char>, std::pair<int, std::vector<DepositUtxo>>> polled;
    {
        BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
        if (m_deposit_watches.empty()) {
            return 0;
        }
        if (0 != openDB()) {
            return 1;
        }
        int rv = loadDeposits(deposits, {FilterData("state", DepositStates::REQUESTED)});
        for (const auto &watch : m_deposit_watches) {
            if (rv != 0 || !watch.m_polled) {
                continue;
            }
            polled[watch.m_deposit_id] = {watch.m_polled_state, watch.m_utxos};
            if (std::any_of(deposits.begin(), deposits.end(), [&](const DepositInfo &loaded) {
                    return loaded.m_deposit_id == watch.m_deposit_id;
                })) {
                continue;
            }
            std::vector<DepositInfo> rows;
            rv = loadDeposits(rows, {FilterData("deposit_id", watch.m_deposit_id)});
            deposits.insert(deposits.end(), rows.begin(), rows.end());
        }
        if (rv == 0) {
            rv = loadDeposits(sweeping, {FilterData("state", DepositStates::SWEEPING)});
        }
        closeDB();
        if (rv != 0) {
            return 1;
        }
    }
    for (const auto &deposit : sweeping) {
        resignSweep(deposit, now);
    }
    for (auto &deposit : deposits) {
        const bool expired = now >= deposit.m_expire_at;
        auto it = polled.find(deposit.m_deposit_id);
        if (it == polled.end()) {
            if (deposit.m_state == DepositStates::REQUESTED) {
                checkDepositRequest(deposit, nullptr, expired);
            }
            continue;
        }
        const auto &[polled_state, utxos] = it->second;
        switch (deposit.m_state) {
            case DepositStates::RECEIVED:
                if (expired) {
                    sweepDeposit(deposit, utxos);
                } else {
                    requestFromDeposit(deposit, utxos);
                }
                break;
            // Only confirmed outputs go: one confirming later is swept from SWEPT
            case DepositStates::SEEN:
            case DepositStates::SHORT:
            case DepositStates::NO_OFFER:
                if (expired) {
                    sweepDeposit(deposit, utxos);
                }
                break;
            case DepositStates::RECOVERED:
                if (expired && !deposit.m_refund_address.empty()) {
                    sweepDeposit(deposit, utxos);
                }
                break;
            case DepositStates::REQUESTED:
                checkDepositRequest(deposit, &utxos, expired);
                break;
            case DepositStates::SWEPT:
            case DepositStates::SPENT:
            case DepositStates::EXPIRED:
            case DepositStates::CANCELLED:
                // Utxos listed before it closed went into the swap or the sweep
                if (polled_state == deposit.m_state) {
                    sweepDeposit(deposit, utxos);
                }
                break;
            default:
                break;
        }
    }
    return 0;
}

static int loadDeposit(BSXModule &module, DepositInfo &deposit,
                       const std::vector<unsigned char> &deposit_id,
                       std::string &str_error) NO_THREAD_SAFETY_ANALYSIS
{
    std::vector<DepositInfo> deposits;
    if (0 != module.loadDeposits(deposits, {FilterData("deposit_id", deposit_id)}) ||
        deposits.size() != 1) {
        str_error = "Unknown deposit";
        return 1;
    }
    deposit = deposits[0];
    return 0;
}

static int loadOpenDeposit(BSXModule &module, DepositInfo &deposit,
                           const std::vector<unsigned char> &deposit_id,
                           std::string &str_error) NO_THREAD_SAFETY_ANALYSIS
{
    if (0 != loadDeposit(module, deposit, deposit_id, str_error)) {
        return 1;
    }
    if (!DepositStates::watched(deposit.m_state)) {
        str_error = "The deposit is closed";
        return 1;
    }
    return 0;
}

int BSXModule::requestDepositAgain(nlohmann::json &jr, const std::vector<unsigned char> &deposit_id,
                                   int64_t min_amount_to, int coin_to,
                                   const std::string &address_to)
{
    if (min_amount_to <= 0) {
        jr["error"] = "Invalid min_amount_to";
        return 1;
    }
    std::string floor_error;
    if (coin_to != 0 &&
        0 != checkViewKeyFloor(floor_error, coin_to, min_amount_to, "min_amount_to")) {
        jr["error"] = floor_error;
        return 1;
    }
    BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
    if (0 != openDB()) {
        jr["error"] = "Could not open the database";
        return 1;
    }
    DepositInfo deposit;
    std::string str_error;
    int rv = loadOpenDeposit(*this, deposit, deposit_id, str_error);
    const bool recovered = rv == 0 && deposit.m_state == DepositStates::RECOVERED;
    if (rv == 0 && !recovered && deposit.m_state != DepositStates::SHORT &&
        deposit.m_state != DepositStates::NO_OFFER) {
        str_error = "The deposit is not paused";
        rv = 1;
    } else if (rv == 0 && getTime() >= deposit.m_expire_at) {
        str_error = "The deposit has expired";
        rv = 1;
    } else if (rv == 0 && !recovered && (coin_to != 0 || !address_to.empty())) {
        str_error = "Only a recovered deposit takes a coin and address to";
        rv = 1;
    } else if (recovered) {
        auto ci_to = ci(coin_to);
        std::vector<unsigned char> script_to;
        if (deposit.m_refund_address.empty()) {
            str_error = "Set a refund address first";
        } else if (deposit.m_received <= 0) {
            str_error = "Nothing has been received";
        } else if (!ci_to) {
            str_error = "Unknown coin to";
        } else if (0 != ci_to->getScriptForAddress(script_to, address_to)) {
            str_error = "Invalid address_to";
        } else if (0 == checkFeeCap(deposit.m_coin_type, coin_to, str_error)) {
            checkFundingDust(deposit.m_coin_type, coin_to, deposit.m_received, str_error);
        }
        rv = str_error.empty() ? 0 : 1;
    }
    if (rv == 0 &&
        0 != checkReceiveDust(deposit.m_coin_type, recovered ? coin_to : deposit.m_coin_to,
                              min_amount_to, str_error)) {
        rv = 1;
    }
    if (rv == 0) {
        if (recovered) {
            deposit.m_coin_to = coin_to;
            deposit.m_address_to = address_to;
        }
        deposit.m_min_amount_to = min_amount_to;
        deposit.m_amount_due = deposit.m_received;
        deposit.m_state = DepositStates::RECEIVED;
        rv = updateDeposit(deposit);
    }
    closeDB();
    if (rv != 0) {
        jr["error"] = str_error.empty() ? "Could not store the deposit" : str_error;
        return 1;
    }
    LOGI("Deposit %s requested again for %s", hex_str(deposit_id).c_str(),
         formatAmount(deposit.m_coin_to, min_amount_to).c_str());
    return depositJson(jr, deposit, depositUnconfirmed(deposit_id), depositPayments(deposit_id),
                       depositHasWatch(deposit_id), false);
}

int BSXModule::payDepositFromWallet(nlohmann::json &jr,
                                    const std::vector<unsigned char> &deposit_id, bool dry_run)
{
    const auto fail = [&](const std::string &error) {
        jr = {{"error", error}};
        return 1;
    };
    WalletSendOptions options;
    {
        BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
        if (0 != openDB()) {
            return fail("Unable to open the database");
        }
        DepositInfo deposit;
        std::string str_error;
        nlohmann::json jd;
        bool sent{false};
        int rv = loadOpenDeposit(*this, deposit, deposit_id, str_error);
        if (rv == 0) {
            rv = depositJson(jd, deposit, depositUnconfirmed(deposit_id),
                             depositPayments(deposit_id), depositHasWatch(deposit_id), false);
        }
        if (rv == 0) {
            options.m_coin = deposit.m_coin_type;
            options.m_address = jd["address"].get<std::string>();
            options.m_amount = std::max<int64_t>(0, deposit.m_amount_due - deposit.m_received -
                                                        depositUnconfirmed(deposit_id));
            rv = walletSentTo(sent, options.m_coin, options.m_address);
        }
        closeDB();
        if (rv != 0) {
            return fail(str_error.empty() ? "Unable to read the pay-in" : str_error);
        }
        if (jd["payable"] != true) {
            return fail("The pay-in is not taking payments");
        }
        // The pay-in's watch may not see a payment until it is mined; the wallet's record does
        if (sent) {
            return fail("The wallet has already paid this pay-in");
        }
    }
    options.m_dry_run = true;
    nlohmann::json planned;
    if (0 != sendFromWallet(planned, options)) {
        jr = planned;
        return 1;
    }
    if (planned.value("parts", 1) > 1) {
        return fail("Paying this from the wallet takes more than one transaction, and a pay-in "
                    "takes one payment");
    }
    if (dry_run) {
        jr = planned;
        jr["amount"] = formatAmount(options.m_coin, options.m_amount);
        jr["address"] = options.m_address;
        return 0;
    }
    options.m_dry_run = false;
    const int rv = sendFromWallet(jr, options);
    if (rv == 0) {
        LOGI("Deposit %s paid from the %s wallet", hex_str(deposit_id).c_str(),
             Coins::to_str(options.m_coin));
    }
    return rv;
}

int BSXModule::depositWalletPaid(bool &paid, const std::vector<unsigned char> &deposit_id)
{
    paid = false;
    BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
    if (0 != openDB()) {
        return 1;
    }
    std::vector<DepositInfo> deposits;
    std::string address;
    int rv = loadDeposits(deposits, {FilterData("deposit_id", deposit_id)});
    auto c_i = rv == 0 && deposits.size() == 1 ? ci(deposits[0].m_coin_type) : nullptr;
    if (!c_i || 0 != c_i->getAddressForScript(address, deposits[0].m_script)) {
        rv = 1;
    }
    if (rv == 0) {
        rv = walletSentTo(paid, deposits[0].m_coin_type, address);
    }
    closeDB();
    return rv;
}

int BSXModule::cancelDeposit(nlohmann::json &jr, const std::vector<unsigned char> &deposit_id)
{
    BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
    if (0 != openDB()) {
        jr["error"] = "Could not open the database";
        return 1;
    }
    DepositInfo deposit;
    std::string str_error;
    int rv = loadOpenDeposit(*this, deposit, deposit_id, str_error);
    if (rv == 0 && deposit.m_state == DepositStates::SWEEPING) {
        str_error = "The deposit is already being swept";
        rv = 1;
    } else if (rv == 0 && deposit.m_refund_address.empty()) {
        str_error = "Set a refund address first";
        rv = 1;
    }
    if (rv == 0 && deposit.m_state == DepositStates::REQUESTED) {
        std::vector<SwapRequestInfo> requests;
        if (0 != getSwapRequestList(requests, &deposit.m_request_id) || requests.size() > 1 ||
            (requests.size() == 1 && requests[0].m_state == SwapRequestStates::ACCEPT_SENT)) {
            str_error = "A swap is under way";
            rv = 1;
        }
    }
    if (rv == 0) {
        if (deposit.m_state == DepositStates::WAITING) {
            deposit.m_state = DepositStates::CANCELLED;
        }
        deposit.m_expire_at = std::min(deposit.m_expire_at, getTime());
        Savepoint step(*this, "cancel_deposit");
        rv = updateDeposit(deposit);
        if (rv == 0 && !deposit.m_cancelled) {
            rv = logEvent(std::vector<unsigned char>(), Concepts::DEPOSIT, deposit_id,
                          EventLogTypes::DEPOSIT_CANCELLED, 0);
        }
        if (rv == 0) {
            rv = step.release();
        }
    }
    closeDB();
    if (rv != 0) {
        jr["error"] = str_error.empty() ? "Could not store the deposit" : str_error;
        return 1;
    }
    deposit.m_cancelled = true;
    LOGI("Deposit %s cancelled", hex_str(deposit_id).c_str());
    return depositJson(jr, deposit, depositUnconfirmed(deposit_id), depositPayments(deposit_id),
                       depositHasWatch(deposit_id), false);
}

int BSXModule::setDepositRefundAddress(nlohmann::json &jr,
                                       const std::vector<unsigned char> &deposit_id,
                                       const std::string &address)
{
    BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
    if (0 != openDB()) {
        jr["error"] = "Could not open the database";
        return 1;
    }
    DepositInfo deposit;
    std::string str_error;
    bool request_active{false};
    int rv = loadDeposit(*this, deposit, deposit_id, str_error);
    if (rv == 0 && deposit.m_state == DepositStates::SPENT && !deposit.m_request_id.empty()) {
        rv = requestHasActiveSwaps(request_active, deposit.m_request_id);
    }
    auto c_i = rv == 0 ? ci(deposit.m_coin_type) : nullptr;
    if (rv == 0 && !deposit.m_refund_address.empty()) {
        str_error = "The deposit already has a refund address";
        rv = 1;
    } else if (rv == 0 && !refundAddressOpen(deposit, request_active)) {
        str_error = "The deposit is closed";
        rv = 1;
    } else if (rv == 0 && !c_i) {
        str_error = "Unknown coin";
        rv = 1;
    } else if (rv == 0) {
        if (const char *error = refundAddressError(*c_i, address)) {
            str_error = error;
            rv = 1;
        }
    }
    if (rv == 0) {
        deposit.m_refund_address = address;
        rv = updateDeposit(deposit);
    }
    closeDB();
    if (rv != 0) {
        jr["error"] = str_error.empty() ? "Could not store the deposit" : str_error;
        return 1;
    }
    LOGI("Deposit %s refunds to %s", hex_str(deposit_id).c_str(), address.c_str());
    return depositJson(jr, deposit, depositUnconfirmed(deposit_id), depositPayments(deposit_id),
                       depositHasWatch(deposit_id), request_active);
}

int BSXModule::rescueDeposit(nlohmann::json &jr, const std::vector<unsigned char> &deposit_id)
{
    DepositInfo deposit;
    std::vector<DepositUtxo> utxos;
    std::string str_error;
    int request_state{-1};
    {
        BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
        if (0 != openDB()) {
            jr["error"] = "Could not open the database";
            return 1;
        }
        std::vector<DepositInfo> deposits;
        std::vector<SwapRequestInfo> requests;
        if (0 != loadDeposits(deposits, {FilterData("deposit_id", deposit_id)}) ||
            deposits.size() != 1) {
            str_error = "Unknown deposit";
        } else {
            deposit = deposits[0];
            auto ci_deposit = ci(deposit.m_coin_type);
            if (ci_deposit && ci_deposit->viewKeyChain()) {
                str_error = "Only an Electrum coin's deposit can be rescued";
            } else if (deposit.m_state == DepositStates::SWEEPING) {
                str_error = "The deposit is already being swept";
            } else if (deposit.m_refund_address.empty()) {
                str_error = "Set a refund address first";
            } else if (deposit.m_state == DepositStates::REQUESTED &&
                       (0 != getSwapRequestList(requests, &deposit.m_request_id) ||
                        requests.size() > 1 ||
                        (requests.size() == 1 &&
                         requests[0].m_state == SwapRequestStates::ACCEPT_SENT))) {
                str_error = "A swap is under way";
            } else if (requests.size() == 1) {
                request_state = requests[0].m_state;
            }
        }
        closeDB();
        auto c_i = ci(deposit.m_coin_type);
        const DepositWatch *watch = nullptr;
        for (const auto &w : m_deposit_watches) {
            if (w.m_deposit_id == deposit_id) {
                watch = &w;
            }
        }
        if (str_error.empty() && (!c_i || !watch)) {
            str_error = "The deposit is not watched";
        }
        if (str_error.empty()) {
            for (const auto &listed : watch->m_listed) {
                auto tx = watch->m_txs.find(listed.m_txid);
                auto outpoint = depositOutpoint(*c_i, listed);
                if (listed.m_height <= 0 || tx == watch->m_txs.end() || !outpoint ||
                    hasOutpoint(deposit.m_spent_outpoints, *outpoint)) {
                    continue;
                }
                auto output = tx->second.m_outputs.find(listed.m_vout);
                if (output != tx->second.m_outputs.end()) {
                    DepositUtxo utxo = listed;
                    utxo.m_value = output->second;
                    utxos.push_back(std::move(utxo));
                }
            }
        }
    }
    if (str_error.empty() && utxos.empty()) {
        str_error = "No listed coin with a height and a fetched tx";
    }
    if (!str_error.empty()) {
        jr["error"] = str_error;
        return 1;
    }
    if (deposit.m_state == DepositStates::REQUESTED) {
        // Closed first, or the request's offer could still be accepted onto the coins swept
        if ((request_state == SwapRequestStates::SENT ||
             request_state == SwapRequestStates::OFFER_RECEIVED) &&
            0 != revokeSwapRequest(deposit.m_request_id)) {
            jr["error"] = "The request changed while it was checked, try again";
            return 1;
        }
        int rv{1};
        {
            BSX_SCOPED_LOCK lock(m_mtx_db);
            if (0 == openDB()) {
                rv = updateDepositFrom(deposit, [](DepositInfo &row) {
                    row.m_state = DepositStates::NO_OFFER;
                    row.m_request_id.clear();
                });
                closeDB();
            }
        }
        if (rv != 0) {
            jr["error"] = "The deposit changed while it was checked, try again";
            return 1;
        }
        deposit.m_state = DepositStates::NO_OFFER;
        deposit.m_request_id.clear();
        LOGI("Deposit %s - State changed %s.", hex_str(deposit_id).c_str(),
             DepositStates::to_str(deposit.m_state));
    }
    LOGW("Deposit %s: rescue sweep of %zu coins at the electrum server's heights, unproven",
         hex_str(deposit_id).c_str(), utxos.size());
    if (0 != sweepDeposit(deposit, utxos)) {
        jr["error"] = "Could not sweep the deposit";
        return 1;
    }
    jr["swept"] = utxos.size();
    return 0;
}

int BSXModule::processDepositScanHistory(DepositScan &scan, int64_t watched_id,
                                         const nlohmann::json &history)
{
    const uint32_t index = scan.m_pending[watched_id];
    if (!history.empty()) {
        openDB();
        int rv = recordDepositKeyLocked(scan.m_coin_type, index);
        closeDB();
        if (rv != 0) {
            LOGE("processDepositScanHistory: recording %s deposit index %u failed",
                 Coins::to_str(scan.m_coin_type), index);
            return 1;
        }
        LOGI("Deposit scan: %s index %u has history", Coins::to_str(scan.m_coin_type), index);
        // In blockchain order the first tx funds the index, and no server can fake one paying it
        DepositScanFetch fetch;
        fetch.m_index = index;
        const std::string tx_hash = history[0].is_object() ? history[0].value("tx_hash", "") : "";
        if (0 == decode_hex(fetch.m_txid, tx_hash) && fetch.m_txid.size() == 32) {
            scan.m_fetching[m_watched_count++] = std::move(fetch);
        } else {
            scan.m_unproven = true;
        }
    }
    scan.m_pending.erase(watched_id);
    return 0;
}

int BSXModule::recordSpentDeposit(int coin_type, uint32_t index,
                                  const std::vector<unsigned char> &spent_outpoints)
{
    auto c_i = ci(coin_type);
    std::vector<unsigned char> key_id, spend_pubkey, script;
    std::string address, stored;
    bool have_script{false};
    if (c_i && c_i->viewKeyChain()) {
        have_script = 0 == viewKeyDepositKey(key_id, spend_pubkey, script, coin_type, index);
    } else if (auto native = std::dynamic_pointer_cast<NativeWallet>(wallet(coin_type))) {
        have_script = 0 == native->getDepositScript(script, index);
    }
    if (!c_i || !have_script || 0 != c_i->getAddressForScript(address, script)) {
        return 1;
    }
    nlohmann::json spent = nlohmann::json::object();
    if (0 == getKVString(depositSpentKey(coin_type), stored)) {
        spent = nlohmann::json::parse(stored, nullptr, false);
        if (!spent.is_object()) {
            return 1;
        }
    }
    spent[address] = {{"index", index}, {"spent", hex_str(spent_outpoints)}};
    return setKVString(depositSpentKey(coin_type), spent.dump());
}

int BSXModule::spentDepositIndex(bool &found, uint32_t &index,
                                 std::vector<unsigned char> &spent_outpoints, int coin_type,
                                 const std::string &address)
{
    found = false;
    spent_outpoints.clear();
    std::string stored;
    if (0 != getKVString(depositSpentKey(coin_type), stored)) {
        return 0;
    }
    const nlohmann::json spent = nlohmann::json::parse(stored, nullptr, false);
    if (!spent.is_object()) {
        return 1;
    }
    const auto it = spent.find(address);
    if (it == spent.end()) {
        return 0;
    }
    if (!it->is_object() || !it->value("index", nlohmann::json()).is_number_unsigned() ||
        !it->value("spent", nlohmann::json()).is_string() ||
        0 != decode_hex(spent_outpoints, (*it)["spent"].get<std::string>())) {
        return 1;
    }
    index = (*it)["index"].get<uint32_t>();
    found = true;
    return 0;
}

int BSXModule::recoverDeposit(int coin_type, uint32_t index, int created_height,
                              const std::vector<unsigned char> &spent_outpoints)
{
    auto c_i = ci(coin_type);
    if (!c_i) {
        return 1;
    }
    DepositInfo deposit;
    deposit.m_coin_type = coin_type;
    if (c_i->viewKeyChain()) {
        std::vector<unsigned char> spend_pubkey;
        if (0 != viewKeyDepositKey(deposit.m_deposit_id, spend_pubkey, deposit.m_script, coin_type,
                                   index)) {
            return 1;
        }
    } else {
        auto native = std::dynamic_pointer_cast<NativeWallet>(wallet(coin_type));
        if (!native || 0 != native->getDepositScript(deposit.m_script, index) ||
            0 != c_i->getPubkeyHashFromScript(deposit.m_deposit_id, deposit.m_script)) {
            return 1;
        }
    }
    std::vector<DepositInfo> rows;
    if (0 != loadDeposits(rows, {FilterData("deposit_id", deposit.m_deposit_id)})) {
        return 1;
    }
    if (!rows.empty()) {
        return 0;
    }
    if (0 != getKVString(restoreRefundKey(coin_type), deposit.m_refund_address)) {
        deposit.m_refund_address.clear();
    }
    deposit.m_created_at = getTime();
    deposit.m_expire_at = deposit.m_created_at + DEPOSIT_VALID_SECONDS;
    deposit.m_state = DepositStates::RECOVERED;
    deposit.m_created_height = created_height;
    deposit.m_spent_outpoints = spent_outpoints;
    if (0 != saveDeposit(deposit)) {
        return 1;
    }
    addDepositWatch(deposit);
    if (!c_i->viewKeyChain()) {
        c_i->keepBlockIndexFrom(depositLowestHeight(created_height));
    }
    LOGI("Deposit %s recovered from %s deposit index %u, refunding to %s",
         hex_str(deposit.m_deposit_id).c_str(), c_i->coinTicker(), index,
         deposit.m_refund_address.empty() ? "no address yet" : deposit.m_refund_address.c_str());
    return 0;
}

int BSXModule::processDepositScanTx(std::shared_ptr<ElectrumResponse> response)
{
    for (auto &scan : m_deposit_scans) {
        auto it = scan.m_fetching.find(response->m_request.m_watched_id);
        if (it == scan.m_fetching.end()) {
            continue;
        }
        const DepositScanFetch fetch = std::move(it->second);
        scan.m_fetching.erase(it);
        auto c_i = ci(scan.m_coin_type);
        auto native = std::dynamic_pointer_cast<NativeWallet>(wallet(scan.m_coin_type));
        std::vector<unsigned char> script;
        std::shared_ptr<Transaction> tx;
        if (c_i && native && 0 == native->getDepositScript(script, fetch.m_index)) {
            tx = replyTx(response->m_jdata, fetch.m_txid, *c_i);
        }
        const bool pays =
            tx && std::any_of(tx->m_vout.begin(), tx->m_vout.end(), [&](const auto &txout) {
                const auto *paid = txout->script();
                return paid && *paid == script;
            });
        if (!pays) {
            LOGW("Deposit scan: %s index %u's first tx %s shows no payment to it",
                 Coins::to_str(scan.m_coin_type), fetch.m_index, hex_str(fetch.m_txid).c_str());
            scan.m_unproven = true;
            return 0;
        }
        scan.m_highest_used = std::max<int64_t>(scan.m_highest_used, fetch.m_index);
        std::vector<unsigned char> deposit_id;
        std::vector<DepositInfo> rows;
        if (0 != openDB()) {
            scan.m_unproven = true;
            return 1;
        }
        const bool has_row = 0 != c_i->getPubkeyHashFromScript(deposit_id, script) ||
                             0 != loadDeposits(rows, {FilterData("deposit_id", deposit_id)}) ||
                             !rows.empty();
        closeDB();
        if (!has_row) {
            scan.m_unspent[m_watched_count++] = fetch.m_index;
        }
        return 0;
    }
    return 0;
}

int BSXModule::processDepositScanUnspent(std::shared_ptr<ElectrumResponse> response)
{
    for (auto &scan : m_deposit_scans) {
        auto it = scan.m_unspent.find(response->m_request.m_watched_id);
        if (it == scan.m_unspent.end()) {
            continue;
        }
        const uint32_t index = it->second;
        scan.m_unspent.erase(it);
        const auto &jdata = response->m_jdata;
        if (!jdata.contains("result") || !jdata["result"].is_array()) {
            LOGW("Deposit scan: %s index %u's unspent reply is malformed",
                 Coins::to_str(scan.m_coin_type), index);
            scan.m_unproven = true;
            return 1;
        }
        if (jdata["result"].empty()) {
            LOGI("Deposit scan: %s index %u's outputs are all spent",
                 Coins::to_str(scan.m_coin_type), index);
            if (0 != openDB()) {
                scan.m_unproven = true;
                return 1;
            }
            const int rv = recordSpentDeposit(scan.m_coin_type, index, {});
            closeDB();
            if (rv != 0) {
                LOGE("Deposit scan: recording spent %s index %u failed",
                     Coins::to_str(scan.m_coin_type), index);
                scan.m_unproven = true;
            }
            return rv;
        }
        int created_height{-1};
        for (const auto &entry : jdata["result"]) {
            const int height = entry.is_object() ? entry.value("height", 0) : 0;
            if (height > 0 && (created_height < 0 || height < created_height)) {
                created_height = height;
            }
        }
        if (created_height < 0) {
            auto c_i = ci(scan.m_coin_type);
            created_height = c_i ? std::max(c_i->getChainHeight(), 0) : 0;
        }
        if (0 != openDB()) {
            scan.m_unproven = true;
            return 1;
        }
        const int rv = recoverDeposit(scan.m_coin_type, index, created_height, {});
        closeDB();
        if (rv != 0) {
            LOGE("Deposit scan: recovering %s index %u failed", Coins::to_str(scan.m_coin_type),
                 index);
            scan.m_unproven = true;
        }
        return rv;
    }
    return 0;
}

int BSXModule::checkWatched(int64_t now)
{

    for (auto &watched_script : m_watched_scripts) {
        auto ec = watchClient(watched_script->m_coin_type, watched_script->m_turn);
        if (!ec) {
            LOGW("checkWatched: No server for coin %s", Coins::to_str(watched_script->m_coin_type));
            // TODO: setError?
            continue;
        }
        ec->watchSince(watched_script->m_script, watched_script->m_since);
        if (watched_script->m_tx_type == TxTypes::A_LOCK_REFUND_SWIPE ||
            watched_script->m_tx_type == TxTypes::MERCY) {
            // Watching for the output to be taken, not for it to appear, and
            // listunspent cannot say who took it.
            ec->getHistory(watched_script->m_watched_id, watched_script->m_script);
        } else {
            ec->listUnspent(watched_script->m_watched_id, watched_script->m_script);
        }
    }
    for (auto &watched_txn : m_watched_txns) {
        auto ec = watchClient(watched_txn->m_coin_type, watched_txn->m_turn);
        if (!ec) {
            LOGW("checkWatched: No server for coin %s", Coins::to_str(watched_txn->m_coin_type));
            // TODO: setError?
            continue;
        }
        std::vector<unsigned char> script;
        if (!ec->m_have_verbose_tx && watchedTxScript(script, *watched_txn)) {
            if (!ec->waitingForResponse(watched_txn->m_watched_id,
                                        ElectrumMessageTypes::GET_HISTORY)) {
                ec->watchSince(script, watched_txn->m_since);
                ec->getHistory(watched_txn->m_watched_id, script);
            }
            continue;
        }
        ec->getTransaction(watched_txn->m_watched_id, watched_txn->m_txid);
    }
    return 0;
}

bool BSXModule::watchedTxScript(std::vector<unsigned char> &script, const WatchedTxn &watched_tx)
{
    if (watched_tx.m_txid.empty()) {
        return false;
    }
    SwapTx swap_tx;
    std::vector<std::string> fields = {"state", "tx_data", "txout_script"};
    openDB();
    const int rv = loadSwapTx(swap_tx, {FilterData("txid", watched_tx.m_txid)}, &fields);
    closeDB();
    // Before IN_MEMPOOL the fetched tx still has first-seen work to do
    if (rv != 0 || swap_tx.m_state < TxStates::IN_MEMPOOL || swap_tx.m_tx_data.empty() ||
        swap_tx.m_txout_script.empty()) {
        return false;
    }
    script = swap_tx.m_txout_script;
    return true;
}

void BSXModule::clearCoinRegistries()
{
    {
        // Signalled together, the listeners' read timeouts overlap instead of adding up
        BSX_SCOPED_LOCK lock(m_mtx_registry);
        for (auto &ci : m_coin_interfaces) {
            for (auto &client : ci->chainClients()) {
                client->requestStop();
            }
        }
    }
    {
        BSX_SCOPED_LOCK lock(m_mtx_db);
        m_xmr_wallets.clear();
    }
    m_xmr_wallet_gaps.clear();
    {
        BSX_SCOPED_LOCK lock(m_mtx_view_key_chains);
        for (auto &[coin_type, chain] : m_view_key_chains) {
            chain->stop();
        }
        m_view_key_chains.clear();
    }
    {
        BSX_SCOPED_LOCK lock(m_mtx_view_key_info);
        m_view_key_info.clear();
        m_view_key_sweep_fees.clear();
    }
    BSX_SCOPED_LOCK lock(m_mtx_registry);
    m_wallets.clear();
    for (auto &ci : m_coin_interfaces) {
        ci->finalise();
    }
    m_coin_interfaces.clear();
}

int BSXModule::expireData(int64_t now)
{
    const int64_t expired_at = now - m_settings.m_expire_data_after;
    BSX_SCOPED_LOCK lock(m_mtx_db);
    if (0 != openDB()) {
        return 1;
    }
    for (auto &c_i : coinInterfaces()) {
        int below_height = c_i->anchorHeight();
        if (below_height < 0) {
            continue;
        }
        if (c_i->m_height_lowest_active >= 0) {
            // An active swap reloads from the highest anchor at or below its
            // start height, so that anchor and everything above it must stay.
            BlockIndexData bi_data;
            if (0 != getAnchorHeader(bi_data, c_i->coinType(), c_i->m_height_lowest_active)) {
                continue;
            }
            below_height = std::min(below_height, bi_data.m_block_height);
        }
        int num_removed{0};
        if (0 == expireBlockIndices(num_removed, c_i->coinType(), below_height - 1, expired_at) &&
            num_removed > 0) {
            LOGD("Removed %d expired %s block index rows", num_removed, c_i->coinTicker());
        }
    }
    closeDB();
    return 0;
}

int BSXModule::expireSwapData(int64_t now)
{
    if (0 != openDB()) {
        return 1;
    }
    std::vector<RequestId> request_ids;
    std::vector<std::vector<unsigned char>> swap_ids;
    int rv = getExpiredIds(request_ids, swap_ids, now);
    if (rv == 0) {
        for (const auto &request_id : request_ids) {
            setSwapRequestState(request_id, SwapRequestStates::EXPIRED);
        }
        for (const auto &swap_id : swap_ids) {
            setSwapState(swap_id, SwapStates::EXPIRED);
        }
        if (!request_ids.empty() || !swap_ids.empty()) {
            LOGI("Expired %zu swap requests and %zu offers", request_ids.size(), swap_ids.size());
        }
    }

    std::vector<std::vector<unsigned char>> timeout_ids;
    if (0 == getAcceptTimeoutIds(timeout_ids, now)) {
        for (const auto &swap_id : timeout_ids) {
            LOGI("Swap %s timed out waiting for lock tx a", hex_str(swap_id).c_str());
            if (0 != setSwapState(swap_id, SwapStates::TIMEDOUT)) {
                continue;
            }
            Action new_action = initSwapAction(swap_id, ActionTypes::DEACTIVATE_SWAP);
            int64_t rowid;
            if (0 != saveAction(rowid, new_action)) {
                LOGE("saveAction failed.");
            }
        }
    }
    closeDB();
    return rv;
}

int BSXModule::checkActions(int64_t now)
{
    LOGD("Checking actions");
    std::vector<Action> actions;
    std::vector<FilterData> filters = {FilterData("trigger_at", ComparisonTypes::LTE, now)};

    {
        BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
        if (0 != openDB()) {
            return 1;
        }
        int rv = getActions(actions, filters);
        if (rv != 0) {
            LOGE("checkActions: Failed to load actions");
        }
        closeDB();
        if (actions.size() < 1) {
            // nothing to do
            return 0;
        }
    }

    for (auto &action : actions) {
        LOGD("Process action %" PRId64, action.m_action_id);
        switch (action.m_action_type) {
            case ActionTypes::SEND_LOCK_TXA:
                action.m_try_result = sendSwapLockATx(action);
                break;
            case ActionTypes::SEND_LOCK_TXA_RELEASE:
                action.m_try_result = sendSwapLockARelease(action.m_linked_id);
                break;
            case ActionTypes::SEND_LOCK_TXA_SPEND_TX:
                action.m_try_result = sendSwapLockASpendTx(action);
                break;
            case ActionTypes::SEND_LOCK_TXA_REFUND_TX:
                action.m_try_result = sendSwapLockARefundTx(action);
                break;
            case ActionTypes::SEND_LOCK_TXA_REFUND_SPEND_TX:
                action.m_try_result = sendSwapLockARefundSpendTx(action);
                break;
            case ActionTypes::SEND_LOCK_TXA_REFUND_SWIPE_TX:
                action.m_try_result = sendSwapLockARefundSwipeTx(action);
                break;
            case ActionTypes::SEND_LOCK_TXB:
                action.m_try_result = sendSwapLockBTx(action);
                break;
            case ActionTypes::SIGN_LOCK_TXB:
                action.m_try_result = signSwapLockBTx(action);
                break;
            case ActionTypes::SEND_LOCK_TXB_SPEND_TX:
                action.m_try_result = sendSwapLockBSpendTx(action);
                break;
            case ActionTypes::SEND_LOCK_TXB_REFUND_TX:
                action.m_try_result = sendSwapLockBRefundTx(action);
                break;
            case ActionTypes::SEND_MERCY_TX:
                action.m_try_result = sendSwapMercyTx(action);
                break;
            case ActionTypes::SEND_SWIPE_SWEEP_TX:
                action.m_try_result = sendSwipeSweepTx(action);
                break;
            case ActionTypes::RESEND_SWAP_SIGN:
                action.m_try_result = resendSwapSign(action);
                break;
            case ActionTypes::RESEND_ACCEPT:
                action.m_try_result = resendAccept(action);
                break;
            case ActionTypes::SEND_SWAP_SIGN:
                action.m_try_result = sendSwapSign(action);
                break;
            case ActionTypes::APPLY_LOCK_SIGS:
                action.m_try_result = applyLockSigs(action);
                break;
            case ActionTypes::SEND_REQUEST_REVOKE:
                action.m_try_result = sendRequestRevoke(action);
                break;
            case ActionTypes::RECOVER_SWAP:
                action.m_try_result = recoverSwap(action);
                break;
            case ActionTypes::SEND_SWAP_ENDED:
                action.m_try_result = sendSwapEnded(action);
                break;
            case ActionTypes::SEND_REFUND_HANDOVER:
                action.m_try_result = sendRefundHandover(action);
                break;
            case ActionTypes::DEACTIVATE_SWAP:
                deactivateSwap(action.m_linked_id);
                action.m_try_result = ReturnTypes::REMOVE;
                break;
            default:
                LOGW("checkActions: Unknown action type %d", action.m_action_type);
                action.m_try_result = ReturnTypes::REMOVE;
                break;
        }
    }
    {
        BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
        if (0 != openDB()) {
            return 1;
        }
        for (auto &action : actions) {
            if (action.m_try_result == ReturnTypes::SUCCESS) {
                // Do nothing
            } else if (action.m_try_result == ReturnTypes::REMOVE) {
                LOGI("Removing action type %d for swap %s", action.m_action_type,
                     hex_str(action.m_linked_id).c_str());
                std::vector<FilterData> filters = {FilterData("action_id", action.m_action_id)};
                removeActions(filters);
            } else {
                if (action.m_try_result != ReturnTypes::RETRY) {
                    LOGE("Unmanaged return type: %d for action type %d for swap %s",
                         action.m_try_result, action.m_action_type,
                         hex_str(action.m_linked_id).c_str());
                }
                int64_t retry_in = getActionInterval(action.m_action_type);
                std::string log_message =
                    strprintf("Retrying action %s in %d seconds",
                              ActionTypes::to_str(action.m_action_type), retry_in);
                logEvent(action.m_linked_id, EventLogTypes::RETRY_ACTION, log_message,
                         action.m_action_type);
                action.m_num_tries++;
                action.m_trigger_at = now + retry_in;
                std::vector<std::string> fields = {"num_tries", "trigger_at"};
                updateAction(action, &fields);
            }
        }
        closeDB();
    }

    return 0;
}

int BSXModule::checkActiveSwaps(int64_t now)
{
    LOGD("Checking active swaps");

    if (0 != openDB()) {
        return 1;
    }
    std::vector<std::vector<unsigned char>> swap_ids;
    int rv = getSwapIdsForReleaseResend(swap_ids, now - m_settings.m_resend_msg_seconds);
    if (rv != 0) {
        LOGE("checkActiveSwaps: getSwapIdsForReleaseResend failed");
        closeDB();
        return 1;
    }
    for (const auto &swap_id : swap_ids) {
        std::vector<Action> actions;
        std::vector<FilterData> filters = {
            FilterData("linked_id", swap_id),
            FilterData("action_type", ActionTypes::SEND_LOCK_TXA_RELEASE)};
        rv = getActions(actions, filters);
        if (rv != 0) {
            LOGE("checkActiveSwaps: Failed to load actions");
            continue;
        }
        if (actions.size() > 0) {
            // A SEND_LOCK_TXA_RELEASE is already queued
            continue;
        }
        LOGI("Re-sending SwapRelease for swap %s", hex_str(swap_id).c_str());
        Action new_action = initSwapAction(swap_id, ActionTypes::SEND_LOCK_TXA_RELEASE);
        int64_t rowid;
        rv = saveAction(rowid, new_action);
        if (0 != rv) {
            LOGE("saveAction failed.");
            continue;
        }
        std::string log_message =
            strprintf("Re-sending %s", ActionTypes::to_str(ActionTypes::SEND_LOCK_TXA_RELEASE));
        logEvent(swap_id, EventLogTypes::RETRY_ACTION, log_message,
                 ActionTypes::SEND_LOCK_TXA_RELEASE);
    }

    swap_ids.clear();
    rv = getSwapIdsForSignResend(swap_ids, now, now - m_settings.m_resend_msg_seconds,
                                 1 + m_max_msg_resends);
    if (rv != 0) {
        LOGE("checkActiveSwaps: getSwapIdsForSignResend failed");
        closeDB();
        return 1;
    }
    for (const auto &swap_id : swap_ids) {
        LOGI("Re-sending SwapSign for swap %s", hex_str(swap_id).c_str());
        Action new_action = initSwapAction(swap_id, ActionTypes::RESEND_SWAP_SIGN);
        int64_t rowid;
        rv = saveAction(rowid, new_action);
        if (0 != rv) {
            LOGE("saveAction failed.");
            continue;
        }
        std::string log_message =
            strprintf("Re-sending %s", ActionTypes::to_str(ActionTypes::RESEND_SWAP_SIGN));
        logEvent(swap_id, EventLogTypes::RETRY_ACTION, log_message, ActionTypes::RESEND_SWAP_SIGN);
    }

    swap_ids.clear();
    rv = getSwapIdsForEndedResend(swap_ids, now - m_settings.m_resend_msg_seconds,
                                  1 + m_max_msg_resends);
    if (rv != 0) {
        LOGE("checkActiveSwaps: getSwapIdsForEndedResend failed");
        closeDB();
        return 1;
    }
    for (const auto &swap_id : swap_ids) {
        std::vector<Action> actions;
        std::vector<FilterData> filters = {FilterData("linked_id", swap_id),
                                           FilterData("action_type", ActionTypes::SEND_SWAP_ENDED)};
        rv = getActions(actions, filters);
        if (rv != 0) {
            LOGE("checkActiveSwaps: Failed to load actions");
            continue;
        }
        if (actions.size() > 0) {
            // A SEND_SWAP_ENDED is already queued
            continue;
        }
        LOGI("Re-sending SwapEnded for swap %s", hex_str(swap_id).c_str());
        Action new_action = initSwapAction(swap_id, ActionTypes::SEND_SWAP_ENDED);
        int64_t rowid;
        rv = saveAction(rowid, new_action);
        if (0 != rv) {
            LOGE("saveAction failed.");
            continue;
        }
        std::string log_message =
            strprintf("Re-sending %s", ActionTypes::to_str(ActionTypes::SEND_SWAP_ENDED));
        logEvent(swap_id, EventLogTypes::RETRY_ACTION, log_message, ActionTypes::SEND_SWAP_ENDED);
    }

    std::vector<std::vector<unsigned char>> offer_ids;
    rv = getOfferIdsForAcceptResend(offer_ids, now, now - m_settings.m_resend_msg_seconds,
                                    1 + m_max_msg_resends);
    if (rv != 0) {
        LOGE("checkActiveSwaps: getOfferIdsForAcceptResend failed");
        closeDB();
        return 1;
    }
    for (const auto &offer_id : offer_ids) {
        LOGI("Re-sending accept for offer %s", hex_str(offer_id).c_str());
        Action new_action = initAction(Concepts::OFFER, offer_id, ActionTypes::RESEND_ACCEPT);
        int64_t rowid;
        rv = saveAction(rowid, new_action);
        if (0 != rv) {
            LOGE("saveAction failed.");
            continue;
        }
        std::string log_message =
            strprintf("Re-sending %s", ActionTypes::to_str(ActionTypes::RESEND_ACCEPT));
        logEvent(offer_id, EventLogTypes::RETRY_ACTION, log_message, ActionTypes::RESEND_ACCEPT);
    }
    closeDB();

    return 0;
}

// Only our own headers take a tx's block away: one server's reply can't, by leaving it unmined or
// in a block we lack, nor by naming another of ours once a merkle proof bound it to this one
static bool blockHolds(CoinInterface &c_i, const SwapTx &swap_tx, bool reply_on_best_chain)
{
    if (swap_tx.m_block_hash.size() != 32) {
        return false;
    }
    uint256 stored;
    stored.SetReverse(swap_tx.m_block_hash.data());
    if (!c_i.getBestChainBlockIndex(stored)) {
        return false;
    }
    return !reply_on_best_chain || swap_tx.m_merkle_hash.size() == 32;
}

int BSXModule::updateWatchedScript(WatchedScript &watched_script, const nlohmann::json &jdata)
{
    LOGD("updateWatchedScript swap %s coin %s", hex_str(watched_script.m_swap_id).c_str(),
         Coins::to_str(watched_script.m_coin_type));
    int height = jdata.value("height", -1);
    std::string txid_str = jdata.value("tx_hash", "");
    int64_t value = jdata.value("value", int64_t{0});
    int tx_pos = jdata.value("tx_pos", -1);

    std::vector<unsigned char> txid;
    if (0 != decode_hex(txid, txid_str) || txid.size() != 32) {
        LOGW("updateWatchedScript Invalid txid");
        return 1;
    }

    if (!watched_script.m_txid.empty() && watched_script.m_txid != txid) {
        return 0; // Different tx paying the same script, keep watching
    }

    if (watched_script.m_expect_value != value) {
        LOGW("updateWatchedScript unexpected value %" PRId64 " for swap %s, txid %s", value,
             hex_str(watched_script.m_swap_id).c_str(), hex_str(txid).c_str());
        return 1;
    }

    auto tx_ci = ci(watched_script.m_coin_type);
    if (!tx_ci) {
        LOGE("updateWatchedScript: Unknown coin %s", Coins::to_str(watched_script.m_coin_type));
        return 1;
    }

    watched_script.m_txid = txid;
    watched_script.m_txout_n = tx_pos;

    // A height a merkle reply corrected outranks the one listunspent keeps
    // reporting, for as long as the pin holds.
    int use_height = watched_script.m_block_height > 0 ? watched_script.m_block_height : height;
    const bool on_best_chain = height > 0 && tx_ci->getBlockIndexAtHeight(use_height) != nullptr;

    std::vector<FilterData> filters;
    filters.emplace_back("txid", txid);
    SwapTx swap_tx;
    bool changed{false};
    openDB();

    if (0 != loadSwapTx(swap_tx, filters)) {
        LOGI("Adding %s TX: %s", TxTypes::to_str(watched_script.m_tx_type), hex_str(txid).c_str());
        swap_tx.m_swap_id = watched_script.m_swap_id;
        swap_tx.m_coin_type = watched_script.m_coin_type;
        swap_tx.m_tx_type = watched_script.m_tx_type;
        swap_tx.m_txid = txid;
        swap_tx.m_block_height = height;
        swap_tx.m_txout_value = value;
        swap_tx.m_txout_script = watched_script.m_script;
        swap_tx.m_txout_n = tx_pos;

        auto new_tx_state = on_best_chain ? TxStates::IN_CHAIN : TxStates::IN_MEMPOOL;
        logEvent(watched_script.m_swap_id, Concepts::SWAP_TX, txid, EventLogTypes::TX_STATE_CHANGED,
                 new_tx_state, watched_script.m_tx_type);
        swap_tx.m_state = new_tx_state;
        changed = true;
    } else {
        const bool hold = blockHolds(*tx_ci, swap_tx, on_best_chain);
        if (hold) {
            use_height = swap_tx.m_block_height;
            height = use_height;
        }
        changed = updateChainState(swap_tx, hold || on_best_chain);
    }
    int64_t rowid;
    if (changed && 0 != saveSwapTx(rowid, swap_tx)) {
        LOGE("Failed to save tx to db: %s", hex_str(txid).c_str());
    }

    // The utxo data comes from the server unverified; the raw tx is fetched
    // and checked against the locally derived script and value (see
    // processGetTransaction) before anything here is trusted.
    if (swap_tx.m_tx_data.empty()) {
        auto ec = watchClientFor(watched_script.m_coin_type, watched_script.m_watched_id,
                                 ElectrumMessageTypes::GET_TRANSACTION);
        if (ec && !ec->waitingForResponse(watched_script.m_watched_id,
                                          ElectrumMessageTypes::GET_TRANSACTION)) {
            ec->getTransaction(watched_script.m_watched_id, txid);
        }
        closeDB();
        return 0;
    }

    if (height <= 0) {
        closeDB();
        return 0;
    }

    // The block hash comes from the index via the height, so the script stays
    // watched until confirmed instead of handing off to a watched tx.
    WatchedTxn wtx;
    wtx.m_watched_id = watched_script.m_watched_id;
    wtx.m_coin_type = watched_script.m_coin_type;
    wtx.m_tx_type = watched_script.m_tx_type;
    wtx.m_swap_id = watched_script.m_swap_id;
    wtx.m_txid = txid;
    int return_type = confirmWatchedTxAtHeight(wtx, swap_tx, use_height, changed);
    closeDB();

    return return_type;
}

int BSXModule::confirmWatchedTxAtHeight(const WatchedTxn &watched_tx, SwapTx &swap_tx, int height,
                                        bool changed)
{
    auto tx_ci = ci(watched_tx.m_coin_type);
    if (!tx_ci) {
        LOGE("confirmWatchedTxAtHeight: Unknown coin %s", Coins::to_str(watched_tx.m_coin_type));
        return 0;
    }

    if (swap_tx.m_block_height != height) {
        // A new height is a new set of circumstances (reorg, or a height a
        // merkle reply corrected), so past mismatches don't count against it.
        // Recorded before the hash resolves so the header reply can recheck.
        m_merkle_mismatches.erase(swap_tx.m_txid);
        swap_tx.m_block_height = height;
        changed = true;
    }

    // The block hash is taken from the local index rather than from the server,
    // so it is only ever a hash the header chain already validated.
    BlockIndex *pblockindex = tx_ci->getBlockIndexAtHeight(height);
    if (!pblockindex || !pblockindex->m_pblock_hash) {
        auto ec = watchClientFor(watched_tx.m_coin_type, watched_tx.m_watched_id,
                                 ElectrumMessageTypes::GET_BLOCK_HEADER);
        if (ec && !ec->waitingForResponse(watched_tx.m_watched_id,
                                          ElectrumMessageTypes::GET_BLOCK_HEADER)) {
            ec->getBlockHeader(watched_tx.m_watched_id, height);
        }
        int64_t rowid;
        if (changed && 0 != saveSwapTx(rowid, swap_tx)) {
            LOGE("Failed to save tx to db: %s", hex_str(swap_tx.m_txid).c_str());
        }
        return 0;
    }

    std::vector<unsigned char> block_hash(32);
    std::reverse_copy(pblockindex->m_pblock_hash->begin(), pblockindex->m_pblock_hash->end(),
                      block_hash.begin());

    if (swap_tx.m_block_hash != block_hash) {
        LOGI("%s TX: %s new blockhash %s", TxTypes::to_str(watched_tx.m_tx_type),
             hex_str(swap_tx.m_txid).c_str(), hex_str(block_hash).c_str());
        if (swap_tx.m_block_hash.size()) {
            swap_tx.m_merkle_hash.clear();
        }
        swap_tx.m_block_hash = block_hash;
        swap_tx.m_block_time = pblockindex->getBlockTime();
        changed = true;
    }

    int return_type = confirmWatchedTx(watched_tx, swap_tx, changed);
    return return_type == ReturnTypes::REMOVE ? ReturnTypes::REMOVE : 0;
}

int BSXModule::updateWatchedTx(const WatchedTxn &watched_tx, const nlohmann::json &jdata)
{
    LOGD("updateWatchedTx swap %s, coin %s, tx type %s, watched_id %" PRId64,
         hex_str(watched_tx.m_swap_id).c_str(), Coins::to_str(watched_tx.m_coin_type),
         TxTypes::to_str(watched_tx.m_tx_type), watched_tx.m_watched_id);

    std::string txid_str = jdata.value("txid", "");
    LOGD("txid %s", txid_str.c_str());
    std::string txdata_str = jdata.value("hex", "");
    std::string blockhash_str;
    std::vector<unsigned char> txid;
    if (0 != decode_hex(txid, txid_str) || txid.size() != 32) {
        LOGW("updateWatchedTx Invalid txid");
        return 1;
    }
    if (txid != watched_tx.m_txid) {
        LOGW("updateWatchedTx: Fetched tx %s doesn't match watched txid %s", txid_str.c_str(),
             hex_str(watched_tx.m_txid).c_str());
        return 1;
    }

    auto tx_ci = ci(watched_tx.m_coin_type);

    BlockIndex *pblockindex{nullptr};
    std::vector<unsigned char> block_hash;
    if (jdata.contains("blockhash")) {
        blockhash_str = jdata.value("blockhash", "");
        if (0 != decode_hex(block_hash, blockhash_str) || block_hash.size() != 32) {
            LOGW("updateWatchedTx Invalid blockhash");
            return 1;
        }
        uint256 i_block_hash;
        i_block_hash.SetReverse(block_hash.data());
        pblockindex = tx_ci->getBestChainBlockIndex(i_block_hash);
    }

    if (!pblockindex && !block_hash.empty()) {
        // TODO get blockhash from electrum
        requestBlockHeader(watched_tx.m_coin_type, block_hash);
    }

    std::vector<FilterData> filters;
    filters.emplace_back("txid", txid);
    SwapTx swap_tx;
    bool changed{false};
    bool first_seen{false};

    openDB();
    if (0 != loadSwapTx(swap_tx, filters)) {
        LOGI("Adding %s TX: %s", TxTypes::to_str(watched_tx.m_tx_type), hex_str(txid).c_str());
        swap_tx.m_swap_id = watched_tx.m_swap_id;
        swap_tx.m_txid = txid;
        swap_tx.m_coin_type = watched_tx.m_coin_type;
        swap_tx.m_tx_type = watched_tx.m_tx_type;

        if (0 != decode_hex(swap_tx.m_tx_data, txdata_str)) {
            LOGW("updateWatchedTx Invalid tx hex");
            closeDB();
            return 1;
        }
        std::vector<unsigned char> hex_txid;
        if (0 != tx_ci->getTxid(hex_txid, swap_tx.m_tx_data) || hex_txid != txid) {
            LOGW("updateWatchedTx: tx hex doesn't hash to txid %s", txid_str.c_str());
            closeDB();
            return 1;
        }
        if (!acceptHistoryCandidate(watched_tx, swap_tx.m_tx_data)) {
            closeDB();
            return ReturnTypes::REMOVE;
        }
        first_seen = true;
    } else if (swap_tx.m_state < TxStates::IN_MEMPOOL) {
        first_seen = true;
    }

    if (first_seen) {
        closeDB();
        // Left unsaved, so the next fetch, maybe from another server, tries again
        if (ReturnTypes::RETRY == swapTxFirstSeen(watched_tx.m_tx_type, swap_tx)) {
            return ReturnTypes::RETRY;
        }
        openDB();
    }

    if (first_seen) {
        if (block_hash.size()) {
            swap_tx.m_block_hash = block_hash;
            if (pblockindex) {
                swap_tx.m_block_time = pblockindex->getBlockTime();
            }
        }
        auto new_tx_state = pblockindex ? TxStates::IN_CHAIN : TxStates::IN_MEMPOOL;
        logEvent(watched_tx.m_swap_id, Concepts::SWAP_TX, txid, EventLogTypes::TX_STATE_CHANGED,
                 new_tx_state, watched_tx.m_tx_type);
        swap_tx.m_state = new_tx_state;
        changed = true;
    }

    const bool hold = blockHolds(*tx_ci, swap_tx, pblockindex != nullptr);
    if (!hold && pblockindex) {
        if (swap_tx.m_block_height != pblockindex->m_height) {
            LOGD("%s TX: %s - block height changed: %d, %d", TxTypes::to_str(watched_tx.m_tx_type),
                 hex_str(txid).c_str(), swap_tx.m_block_height, pblockindex->m_height);
            swap_tx.m_block_height = pblockindex->m_height;
            changed = true;
        }
    }

    if (!hold && swap_tx.m_block_hash != block_hash) {
        LOGI("%s TX: %s new blockhash %s", TxTypes::to_str(watched_tx.m_tx_type),
             hex_str(txid).c_str(), hex_str(block_hash).c_str());
        if (swap_tx.m_block_hash.size()) {
            swap_tx.m_merkle_hash.clear();
        }
        swap_tx.m_block_hash = block_hash;
        if (pblockindex) {
            swap_tx.m_block_time = pblockindex->getBlockTime();
        }
        changed = true;
    }
    if (updateChainState(swap_tx, hold || pblockindex != nullptr)) {
        changed = true;
    }
    int return_type = confirmWatchedTx(watched_tx, swap_tx, changed);
    closeDB();
    if (return_type != -100) {
        return return_type;
    }
    return 0;
}

int BSXModule::confirmWatchedTx(const WatchedTxn &watched_tx, SwapTx &swap_tx, bool changed)
{
    auto tx_ci = ci(watched_tx.m_coin_type);
    if (!tx_ci) {
        LOGE("confirmWatchedTx: Unknown coin %s", Coins::to_str(watched_tx.m_coin_type));
        return 1;
    }
    const std::vector<unsigned char> &txid = swap_tx.m_txid;

    // The block hash is stored when the tx is first seen in a block, so the
    // index can be resolved without refetching the tx
    BlockIndex *pblockindex{nullptr};
    if (swap_tx.m_block_hash.size() == 32) {
        uint256 i_block_hash;
        i_block_hash.SetReverse(swap_tx.m_block_hash.data());
        pblockindex = tx_ci->getBestChainBlockIndex(i_block_hash);
    }

    int tip_height = tx_ci->getChainHeight();
    if (tx_ci->verifiesStake()) {
        tx_ci->assertDbLockHeld();
        tip_height = tx_ci->verifiedHeight();
    }
    const int confirmations = pblockindex && tip_height >= pblockindex->m_height
                                  ? tip_height - pblockindex->m_height + 1
                                  : 0;
    const bool deep_enough = confirmations >= tx_ci->m_blocks_confirmed;
    bool tx_confirmed = deep_enough;

    if (m_settings.m_require_tx_merkle_proof && !tx_ci->nodeClient()) {
        tx_confirmed = false;
        if (swap_tx.m_block_height < 0) {
        } else if (swap_tx.m_merkle_hash.size() != 32) {
            LOGI("%s TX: %s requires merkle proof, depth %d", TxTypes::to_str(watched_tx.m_tx_type),
                 hex_str(txid).c_str(), confirmations);
            auto ec = watchClientFor(watched_tx.m_coin_type, watched_tx.m_watched_id,
                                     ElectrumMessageTypes::GET_MERKLE_PATH);
            if (!ec) {
                LOGW("updateWatchedTx: No server for coin %s",
                     Coins::to_str(watched_tx.m_coin_type));
                // TODO: setError?
            } else {
                if (ec->waitingForResponse(watched_tx.m_watched_id,
                                           ElectrumMessageTypes::GET_MERKLE_PATH)) {
                    LOGW("%s TX: %s merkle proof already requested, depth %d",
                         TxTypes::to_str(watched_tx.m_tx_type), hex_str(txid).c_str(),
                         confirmations);
                } else {
                    ec->getMerklePath(watched_tx.m_watched_id, swap_tx.m_txid,
                                      swap_tx.m_block_height);
                }
            }
        } else if (!pblockindex) {
            LOGI("%s TX: %s requires block header, depth %d", TxTypes::to_str(watched_tx.m_tx_type),
                 hex_str(txid).c_str(), confirmations);
        } else {
            const unsigned char *pblock_merkle_root = pblockindex->getMerkleRoot();
            if (!pblock_merkle_root) {
                LOGE("%s TX: %s getMerkleRoot failed", TxTypes::to_str(watched_tx.m_tx_type),
                     hex_str(txid).c_str());
            } else if (0 == memcmp(pblock_merkle_root, swap_tx.m_merkle_hash.data(), 32)) {
                LOGD("%s TX: %s Merkle proof match", TxTypes::to_str(watched_tx.m_tx_type),
                     hex_str(txid).c_str());
                m_merkle_mismatches.erase(txid);
                tx_confirmed = deep_enough;
            } else {
                int &mismatches = m_merkle_mismatches[txid];
                mismatches++;
                std::string str_error = strprintf(
                    "%s TX: %s Merkle proof mismatch against header at height %d (attempt %d of %d)",
                    TxTypes::to_str(watched_tx.m_tx_type), hex_str(txid).c_str(),
                    swap_tx.m_block_height, mismatches, m_max_merkle_mismatches);
                LOGE("%s", str_error.c_str());
                logEvent(watched_tx.m_swap_id, EventLogTypes::ERROR, str_error);

                if (mismatches < m_max_merkle_mismatches) {
                    // Drop the resolved block and the proof so the next pass
                    // re-resolves the height and asks for a fresh proof, rather
                    // than re-comparing a stale one forever.
                    swap_tx.m_block_hash.clear();
                    swap_tx.m_merkle_hash.clear();
                    changed = true;
                } else if (mismatches == m_max_merkle_mismatches) {
                    // Stop asking, but leave the watch and the record alone: the
                    // tx stays unconfirmed, so the swap still refunds on its
                    // timelock.  Erroring the swap here would let a server that
                    // can force a mismatch disarm the refund path.
                    LOGE("%s TX: %s giving up on the merkle proof, the swap will refund on its "
                         "timelock unless the height changes",
                         TxTypes::to_str(watched_tx.m_tx_type), hex_str(txid).c_str());
                }
            }
        }
    }

    if (tx_confirmed && swap_tx.m_state < TxStates::CONFIRMED) {
        LOGI("%s TX: %s confirmed at depth %d", TxTypes::to_str(watched_tx.m_tx_type),
             hex_str(txid).c_str(), confirmations);
        logEvent(watched_tx.m_swap_id, Concepts::SWAP_TX, txid, EventLogTypes::TX_STATE_CHANGED,
                 TxStates::CONFIRMED, watched_tx.m_tx_type);
        swap_tx.m_state = TxStates::CONFIRMED;
        changed = true;
    }
    int64_t rowid;
    if (changed && 0 != saveSwapTx(rowid, swap_tx)) {
        LOGE("Failed to save tx to db: %s", hex_str(txid).c_str());
    }
    int return_type = -100;
    if (tx_confirmed) {
        switch (watched_tx.m_tx_type) {
            case TxTypes::A_LOCK_SPEND:
                if (0 == swapLockASpendTxConfirmed(swap_tx)) {
                    return_type = ReturnTypes::REMOVE;
                }
                break;
            case TxTypes::A_LOCK:
                if (0 == swapLockATxConfirmed(swap_tx)) {
                    return_type = ReturnTypes::REMOVE;
                }
                break;
            case TxTypes::A_LOCK_REFUND:
                if (0 == swapLockARefundTxConfirmed(swap_tx)) {
                    return_type = ReturnTypes::REMOVE;
                }
                break;
            case TxTypes::A_LOCK_REFUND_SPEND:
                if (0 == swapLockARefundSpendTxConfirmed(swap_tx)) {
                    return_type = ReturnTypes::REMOVE;
                }
                break;
            case TxTypes::A_LOCK_REFUND_SWIPE:
                if (0 == swapLockARefundSwipeTxConfirmed(swap_tx)) {
                    return_type = ReturnTypes::REMOVE;
                }
                break;
            case TxTypes::MERCY:
                if (0 == swapMercyTxSent(swap_tx)) {
                    return_type = ReturnTypes::REMOVE;
                }
                break;
            case TxTypes::B_LOCK:
                if (0 == swapLockBTxConfirmed(swap_tx)) {
                    return_type = ReturnTypes::REMOVE;
                }
                break;
            case TxTypes::B_LOCK_SPEND:
                if (0 == swapLockBSpendTxConfirmed(swap_tx)) {
                    return_type = ReturnTypes::REMOVE;
                }
                break;
            case TxTypes::B_LOCK_REFUND:
                if (0 == swapLockBRefundTxConfirmed(swap_tx)) {
                    return_type = ReturnTypes::REMOVE;
                }
                break;
            default:
                break;
        }
    }
    return return_type;
}

int BSXModule::processListUnspent(std::shared_ptr<ElectrumResponse> response)
{

    const auto &jdata = response->m_jdata;
    if (!jdata.contains("result") || !jdata["result"].is_array()) {
        LOGW("processGetTransaction: Malformed json response.");
        return 1;
    }
    for (auto it = m_deposit_watches.begin(); it != m_deposit_watches.end(); ++it) {
        if (it->m_watched_id != response->m_request.m_watched_id) {
            continue;
        }
        bool remove{false};
        int rv = processDepositUnspent(remove, *it, jdata["result"]);
        if (remove) {
            m_deposit_watches.erase(it);
        }
        return rv;
    }
    for (auto &watched_script : m_watched_scripts) {
        if (watched_script->m_watched_id == response->m_request.m_watched_id) {
            watched_script->m_answered = true;
        }
    }
    bool pin_matched{false};
    for (const auto &result : jdata["result"]) {
        for (auto it = m_watched_scripts.begin(); it != m_watched_scripts.end();) {
            auto &watched_script = *it;
            if (watched_script->m_watched_id != response->m_request.m_watched_id) {
                ++it;
                continue;
            }
            std::vector<unsigned char> result_txid;
            bool have_txid = 0 == decode_hex(result_txid, result.value("tx_hash", ""));
            if (ReturnTypes::REMOVE == updateWatchedScript(*watched_script.get(), result)) {
                LOGI("Removing watched script %" PRId64 " for swap %s",
                     watched_script->m_watched_id, hex_str(watched_script->m_swap_id).c_str());
                m_watched_scripts.erase(it);
                return 0;
            }
            if (have_txid && result_txid == watched_script->m_txid) {
                pin_matched = true;
            }
            break;
        }
    }

    // The pinned tx dropped out of the utxo set before reaching the chain
    // (e.g. RBF); release the pin so a replacement can match.  Empty responses
    // prove nothing (server hiccup, reconnect) and are ignored.
    if (!pin_matched && !jdata["result"].empty()) {
        openDB();
        for (auto &watched_script : m_watched_scripts) {
            if (watched_script->m_watched_id != response->m_request.m_watched_id) {
                continue;
            }
            if (!watched_script->m_txid.empty()) {
                SwapTx swap_tx;
                std::vector<FilterData> filters = {FilterData("txid", watched_script->m_txid)};
                std::vector<std::string> fields = {"state"};
                if (0 == loadSwapTx(swap_tx, filters, &fields) &&
                    swap_tx.m_state < TxStates::IN_CHAIN) {
                    releaseWatchedScriptPin(watched_script->m_watched_id);
                }
            }
            break;
        }
        closeDB();
    }
    return 0;
}

int BSXModule::processGetTransaction(std::shared_ptr<ElectrumResponse> response)
{

    const auto &jdata = response->m_jdata;
    if (jdata.contains("error")) {
        return 1;
    }
    if (!jdata.contains("result")) {
        LOGW("processGetTransaction: Malformed json response.");
        return 1;
    }
    const auto &result = jdata["result"];
    int64_t watched_id = response->m_request.m_watched_id;

    // Copied out of the list: updateWatchedTx can add watched txns through the
    // confirm handlers, invalidating iterators and references.
    WatchedTxn watched_tx;
    for (auto &w : m_watched_txns) {
        if (w->m_watched_id == watched_id) {
            watched_tx = *w;
            break;
        }
    }
    if (!watched_tx.m_txid.empty()) {
        if (result.is_object()) {
            if (ReturnTypes::REMOVE == updateWatchedTx(watched_tx, result)) {
                LOGI("Removing watched transaction %" PRId64 " for swap %s",
                     watched_tx.m_watched_id, hex_str(watched_tx.m_swap_id).c_str());
                removeWatchedTransaction(watched_id);
            }
            return 0;
        }
        if (!result.is_string()) {
            LOGW("processGetTransaction: Malformed json response.");
            return 1;
        }

        // Non-verbose servers return bare hex, so there is no height or
        // confirmation count in the reply; both are sourced below.
        std::vector<unsigned char> tx_data;
        if (0 != decode_hex(tx_data, result.get<std::string>())) {
            LOGW("processGetTransaction: Invalid tx hex");
            return 1;
        }
        auto tx_ci = ci(watched_tx.m_coin_type);
        if (!tx_ci) {
            LOGE("processGetTransaction: Unknown coin %s", Coins::to_str(watched_tx.m_coin_type));
            return 1;
        }
        std::vector<unsigned char> txid;
        if (0 != tx_ci->getTxid(txid, tx_data)) {
            LOGW("processGetTransaction: Failed to decode fetched tx %s",
                 hex_str(watched_tx.m_txid).c_str());
            return 1;
        }
        if (txid != watched_tx.m_txid) {
            LOGW("processGetTransaction: Fetched tx %s doesn't match watched txid %s",
                 hex_str(txid).c_str(), hex_str(watched_tx.m_txid).c_str());
            return 1;
        }

        openDB();
        std::vector<FilterData> filters = {FilterData("txid", txid)};
        SwapTx swap_tx;
        bool first_seen{false};
        // This runs on every poll, so only write when something actually moved
        bool changed{false};
        if (0 != loadSwapTx(swap_tx, filters)) {
            if (!acceptHistoryCandidate(watched_tx, tx_data)) {
                closeDB();
                removeWatchedTransaction(watched_id);
                return 0;
            }
            LOGI("Adding %s TX: %s", TxTypes::to_str(watched_tx.m_tx_type), hex_str(txid).c_str());
            swap_tx.m_swap_id = watched_tx.m_swap_id;
            swap_tx.m_txid = txid;
            swap_tx.m_coin_type = watched_tx.m_coin_type;
            swap_tx.m_tx_type = watched_tx.m_tx_type;
            swap_tx.m_tx_data = tx_data;
            first_seen = true;
            changed = true;
        } else if (swap_tx.m_state < TxStates::IN_MEMPOOL) {
            first_seen = true;
            if (swap_tx.m_tx_data.empty()) {
                swap_tx.m_tx_data = tx_data;
            }
            changed = true;
        }
        if (first_seen) {
            swap_tx.m_state = TxStates::IN_MEMPOOL;
        }

        // An output script to index the history lookup by.  Never guessed: it
        // is persisted below and then reused for the life of the record.
        std::vector<unsigned char> out_script;
        bool have_output{false};
        if (!swap_tx.m_txout_script.empty()) {
            out_script = swap_tx.m_txout_script;
            have_output = true;
        } else {
            int out_n = swap_tx.m_txout_n;
            if (out_n < 0 && watched_tx.m_tx_type == TxTypes::A_LOCK) {
                // The lock output isn't necessarily the first in a tx with
                // change; its index was recorded when the offer was verified.
                SwapInfo swap_info;
                std::vector<std::string> fields = {"lock_a_txo_n"};
                if (0 == loadSwapInfo(swap_info, watched_tx.m_swap_id, &fields)) {
                    out_n = swap_info.m_lock_a_txo_n;
                }
            }
            if (out_n < 0 && watched_tx.m_tx_type == TxTypes::A_LOCK_SPEND) {
                SwapInfo swap_info;
                std::vector<std::string> fields = {"lock_tx_spend_a_vout"};
                if (0 == loadSwapInfo(swap_info, watched_tx.m_swap_id, &fields)) {
                    tx_ci->findTxOutputForTxOut(out_n, tx_data, swap_info.m_lock_tx_spend_a_vout);
                }
            }
            if (out_n < 0 && watched_tx.m_tx_type == TxTypes::A_LOCK_REFUND_SWIPE) {
                // The swipe is the counterparty's, so its destination script is
                // not one we hold and has to be found by position instead.
                tx_ci->findTxSpendableOutput(out_n, tx_data);
            }
            if (out_n < 0 && 1 == tx_ci->getTxNumOutputs(tx_data)) {
                // Not a guess: the txid check authenticated the tx, and a
                // single-output tx's only output is at index 0.
                out_n = 0;
            }
            int64_t out_value{0};
            if (out_n < 0) {
                LOGW("processGetTransaction: No output index for %s TX %s yet",
                     TxTypes::to_str(watched_tx.m_tx_type), hex_str(txid).c_str());
            } else if (0 != tx_ci->getTxOutput(out_script, out_value, tx_data, out_n)) {
                LOGW("processGetTransaction: Failed to decode output %d of tx %s", out_n,
                     hex_str(txid).c_str());
            } else {
                // Decoded from a tx the txid check already authenticated
                swap_tx.m_txout_n = out_n;
                swap_tx.m_txout_value = out_value;
                swap_tx.m_txout_script = out_script;
                changed = true;
                have_output = true;
            }
        }
        closeDB();

        // Left unsaved, so the next fetch, maybe from another server, tries again
        if (first_seen && ReturnTypes::RETRY == swapTxFirstSeen(watched_tx.m_tx_type, swap_tx)) {
            return 0;
        }

        if (changed) {
            openDB();
            if (first_seen) {
                logEvent(watched_tx.m_swap_id, Concepts::SWAP_TX, txid,
                         EventLogTypes::TX_STATE_CHANGED, TxStates::IN_MEMPOOL,
                         watched_tx.m_tx_type);
            }
            int64_t rowid;
            if (0 != saveSwapTx(rowid, swap_tx)) {
                LOGE("Failed to save tx to db: %s", hex_str(txid).c_str());
            }
            closeDB();
        }

        // Stays a watched txn: matching a spend tx by its destination script
        // would be unsound, and listunspent stops reporting an output once it
        // is spent, which can happen before it is confirmed.  get_history has
        // neither problem - it reports spent txs, and the entry is selected by
        // our own txid, so out_script is only the index the server needs to
        // find it, never the tx's identity.
        if (swap_tx.m_block_height > 0) {
            openDB();
            int return_type =
                confirmWatchedTxAtHeight(watched_tx, swap_tx, swap_tx.m_block_height, false);
            closeDB();
            if (ReturnTypes::REMOVE == return_type) {
                LOGI("Removing watched transaction %" PRId64 " for swap %s", watched_id,
                     hex_str(watched_tx.m_swap_id).c_str());
                removeWatchedTransaction(watched_id);
            }
            return 0;
        }

        if (!have_output) {
            // Nothing to index the lookup by; retry on the next poll
            return 1;
        }
        auto ec =
            watchClientFor(watched_tx.m_coin_type, watched_id, ElectrumMessageTypes::GET_HISTORY);
        if (!ec) {
            LOGW("processGetTransaction: No server for coin %s",
                 Coins::to_str(watched_tx.m_coin_type));
        } else if (!ec->waitingForResponse(watched_id, ElectrumMessageTypes::GET_HISTORY)) {
            ec->watchSince(out_script, watched_tx.m_since);
            ec->getHistory(watched_id, out_script);
        }
        return 0;
    }

    WatchedScript watched_script;
    for (auto &w : m_watched_scripts) {
        if (w->m_watched_id == watched_id) {
            watched_script = *w;
            break;
        }
    }
    if (watched_script.m_txid.empty()) {
        LOGW("processGetTransaction: No watch found for id %" PRId64, watched_id);
        return 1;
    }

    // Requests from updateWatchedScript carry the script's watched id. The
    // script and expected value are derived locally, so verifying the raw tx
    // against them binds the server's utxo claims to the txid.
    std::string txdata_str;
    if (result.is_string()) {
        txdata_str = result.get<std::string>();
    } else if (result.is_object()) {
        txdata_str = result.value("hex", "");
    }
    std::vector<unsigned char> tx_data;
    if (txdata_str.empty() || 0 != decode_hex(tx_data, txdata_str)) {
        LOGW("processGetTransaction: Invalid tx hex");
        return 1;
    }

    auto tx_ci = ci(watched_script.m_coin_type);
    if (!tx_ci) {
        LOGE("processGetTransaction: Unknown coin %s", Coins::to_str(watched_script.m_coin_type));
        return 1;
    }

    std::vector<unsigned char> txid, out_script;
    int64_t out_value{0};
    if (0 != tx_ci->getTxid(txid, tx_data)) {
        // Local decode failure, not evidence against the server; keep the pin
        // and retry on the next pass.
        LOGW("processGetTransaction: Failed to decode fetched tx %s",
             hex_str(watched_script.m_txid).c_str());
        return 1;
    }
    bool output_known{true};
    if (0 != tx_ci->getTxOutput(out_script, out_value, tx_data, watched_script.m_txout_n)) {
        output_known = false;
    }

    std::string str_error;
    if (txid != watched_script.m_txid) {
        str_error = "fetched tx doesn't match pinned txid";
    } else if (output_known && (out_script != watched_script.m_script ||
                                out_value != watched_script.m_expect_value)) {
        str_error = "output script or value mismatch";
    }
    if (!str_error.empty()) {
        // The server's utxo claim doesn't check out.  Drop the claim and keep
        // watching; ending the swap here would hand the server a kill switch
        // over the refund path.
        str_error = strprintf("Watched tx failed verification: %s for tx %s", str_error.c_str(),
                              hex_str(watched_script.m_txid).c_str());
        LOGW("%s", str_error.c_str());
        openDB();
        logEvent(watched_script.m_swap_id, EventLogTypes::WARNING, str_error);
        // The tx record was created from the false claim.  Empty tx_data means
        // nothing has ever authenticated the row, so it can only have come from
        // an unverified claim.  Don't key this off the tx state: that is set
        // from the claimed height, so a server asserting a confirmed tx would
        // keep its own record alive, and activateSwap would then watch the
        // fabricated txid instead of the script after a restart.
        SwapTx swap_tx;
        std::vector<FilterData> filters = {FilterData("txid", watched_script.m_txid)};
        std::vector<std::string> fields = {"tx_data"};
        if (0 == loadSwapTx(swap_tx, filters, &fields) && swap_tx.m_tx_data.empty()) {
            removeRows("swaptxns", filters);
        }
        closeDB();
        releaseWatchedScriptPin(watched_id);
        return 1;
    }
    if (!output_known) {
        LOGW("processGetTransaction: Failed to decode output %d of tx %s", watched_script.m_txout_n,
             hex_str(txid).c_str());
        return 1;
    }

    openDB();
    std::vector<FilterData> filters = {FilterData("txid", txid)};
    SwapTx swap_tx;
    if (0 != loadSwapTx(swap_tx, filters)) {
        LOGW("processGetTransaction swap tx not found: %s", hex_str(txid).c_str());
        closeDB();
        return 1;
    }
    swap_tx.m_tx_data = tx_data;
    int64_t rowid;
    if (0 != saveSwapTx(rowid, swap_tx)) {
        LOGE("Failed to save tx to db: %s", hex_str(txid).c_str());
    }
    closeDB();

    // Recheck the script now that the tx is verified.
    nlohmann::json jutxo;
    jutxo["height"] = swap_tx.m_block_height;
    jutxo["tx_hash"] = hex_str(txid);
    jutxo["value"] = watched_script.m_expect_value;
    jutxo["tx_pos"] = watched_script.m_txout_n;
    if (ReturnTypes::REMOVE == updateWatchedScript(watched_script, jutxo)) {
        LOGI("Removing watched script %" PRId64 " for swap %s", watched_script.m_watched_id,
             hex_str(watched_script.m_swap_id).c_str());
        removeWatchedScript(watched_script.m_swap_id, watched_script.m_tx_type);
    }
    return 0;
}

int BSXModule::processBroadcastTx(std::shared_ptr<ElectrumResponse> response)
{
    LOGD("processBroadcastTx %d", response->m_request_id);
    if (m_pending_sends.count(response->m_request.m_watched_id)) {
        return processSendBroadcast(response);
    }
    // Deposit sweeps go out under negative ids, apart from the action rows
    if (response->m_request.m_watched_id < 0) {
        const auto &jdata = response->m_jdata;
        if (jdata.contains("error")) {
            LOGW("Deposit sweep broadcast: %s", jdata["error"].dump().c_str());
        } else {
            LOGI("Deposit sweep broadcast: %s",
                 jdata.value("result", nlohmann::json()).dump().c_str());
        }
        return 0;
    }

    std::vector<Action> actions;
    std::vector<FilterData> filters = {FilterData("action_id", response->m_request.m_watched_id)};
    openDB();
    int rv = getActions(actions, filters);
    if (rv != 0) {
        LOGE("processBroadcastTx: Failed to load action");
    }
    if (actions.size() < 1) {
        LOGD("action not found %" PRId64, response->m_request.m_watched_id);
        closeDB();
        return 1;
    }
    const auto &action = actions[0];
    std::vector<unsigned char> txid;

    try {
        const auto &jdata = response->m_jdata;
        if (jdata.contains("error")) {
            std::string err_msg = jdata["error"].value("message", "Unknown");
            throw std::runtime_error(err_msg);
        }
        if (!jdata.contains("result")) {
            throw std::runtime_error("Malformed json response");
        }
        const auto txid_str = jdata["result"].get<std::string>();
        rv = decode_hex(txid, txid_str);
        if (rv != 0 || txid.size() != 32) {
            throw std::runtime_error("Failed to decode txid");
        }
        if (txid != response->m_request.m_txid) {
            throw std::runtime_error("Reply names another txid");
        }
    } catch (std::exception &e) {
        // The daemon's reject reason survives inside electrum's message.  These
        // mean the tx made it out and only the reply was lost, so settle as a
        // success against the txid recorded when the request was sent.
        // test_00_broadcast_error_messages pins the message formats.
        std::string err_msg(e.what());
        std::transform(err_msg.begin(), err_msg.end(), err_msg.begin(),
                       [](unsigned char c) { return std::tolower(c); });
        if (response->m_request.m_txid.size() == 32 && broadcastAlreadyKnown(err_msg)) {
            txid = response->m_request.m_txid;
            LOGI("Broadcast tx already known: %s", hex_str(txid).c_str());
        } else {
            std::string str_error = std::string("Broadcast tx response: ") + e.what();
            auto c_i = ci(response->m_coin_type);
            LOGE("%s from %s", str_error.c_str(),
                 c_i ? serverUrl(*c_i, response->m_client_id).c_str() : "unknown");
            if (!c_i ||
                lastBroadcastRefusal(*c_i, action.m_action_id, response->m_client_id, getTime())) {
                logEvent(action.m_linked_id, EventLogTypes::ERROR, str_error);
            }
            const int spend_type = action.m_action_type == ActionTypes::SEND_LOCK_TXB_SPEND_TX
                                       ? TxTypes::B_LOCK_SPEND
                                   : action.m_action_type == ActionTypes::SEND_LOCK_TXB_REFUND_TX
                                       ? TxTypes::B_LOCK_REFUND
                                       : 0;
            SwapTx spend_tx;
            // A swap rebuilt after its lock tx b spend: the same tx, its outputs since spent
            if (spend_type != 0 &&
                (err_msg.find("missingorspent") != std::string::npos ||
                 err_msg.find("missing inputs") != std::string::npos) &&
                0 == loadSwapTx(spend_tx, {FilterData("swap_id", action.m_linked_id),
                                           FilterData("tx_type", spend_type)}) &&
                !haveWatchedTx(spend_tx.m_txid)) {
                LOGI("Watching refused lock tx b spend %s", hex_str(spend_tx.m_txid).c_str());
                WatchedTxn wtx;
                wtx.m_coin_type = spend_tx.m_coin_type;
                wtx.m_tx_type = spend_type;
                wtx.m_swap_id = spend_tx.m_swap_id;
                wtx.m_txid = spend_tx.m_txid;
                addWatchedTransaction(wtx);
            }
            closeDB();
            return 1;
        }
    }

    auto round = m_broadcasts.find(action.m_action_id);
    if (round != m_broadcasts.end()) {
        if (round->second.m_settled) {
            closeDB();
            return 0;
        }
        round->second.m_settled = true;
    }

    Savepoint step(*this, "broadcast");
    if (!step.isOpen()) {
        LOGE("processBroadcastTx: savepoint failed.");
        closeDB();
        return 1;
    }
    // These senders resend until their tx confirms, then remove their own actions
    if (action.m_action_type != ActionTypes::SEND_LOCK_TXA_SPEND_TX &&
        action.m_action_type != ActionTypes::SEND_LOCK_TXA_REFUND_TX &&
        action.m_action_type != ActionTypes::SEND_LOCK_TXA_REFUND_SPEND_TX &&
        action.m_action_type != ActionTypes::SEND_LOCK_TXA_REFUND_SWIPE_TX &&
        0 != removeActions(filters)) {
        LOGE("processBroadcastTx: removeActions failed");
    }

    if (action.m_action_type == ActionTypes::SEND_LOCK_TXA_SPEND_TX) {
        SwapTx lock_a_spend_stx;
        filters = {FilterData("swap_id", action.m_linked_id),
                   FilterData("tx_type", int(TxTypes::A_LOCK_SPEND))};
        if (0 != loadSwapTx(lock_a_spend_stx, filters)) {
            LOGE("processBroadcastTx: Failed to load swap lock a spend tx");
            closeDB();
            return 1;
        }

        if (lock_a_spend_stx.m_state < TxStates::PUBLISHED) {
            lock_a_spend_stx.m_state = TxStates::PUBLISHED;
            std::vector<std::string> update_fields = {
                "state",
            };
            if (0 != updateSwapTx(lock_a_spend_stx, &update_fields)) {
                LOGE("processBroadcastTx: Failed to update swap lock a spend tx");
                closeDB();
                return 1;
            }
            logEvent(lock_a_spend_stx.m_swap_id, Concepts::SWAP_TX, lock_a_spend_stx.m_txid,
                     EventLogTypes::TX_STATE_CHANGED, TxStates::PUBLISHED,
                     lock_a_spend_stx.m_tx_type);
        }

    } else if (action.m_action_type == ActionTypes::SEND_LOCK_TXA) {
        SwapTx lock_a_tx;
        filters = {FilterData("swap_id", action.m_linked_id),
                   FilterData("tx_type", int(TxTypes::A_LOCK))};
        if (0 != loadSwapTx(lock_a_tx, filters)) {
            LOGE("processBroadcastTx: Failed to load swap lock a tx");
            closeDB();
            return 1;
        }
        if (lock_a_tx.m_state < TxStates::PUBLISHED) {
            lock_a_tx.m_state = TxStates::PUBLISHED;
            std::vector<std::string> update_fields = {
                "state",
            };
            if (0 != updateSwapTx(lock_a_tx, &update_fields)) {
                LOGE("processBroadcastTx: Failed to update swap lock a tx");
                closeDB();
                return 1;
            }
        }
        logEvent(lock_a_tx.m_swap_id, Concepts::SWAP_TX, lock_a_tx.m_txid,
                 EventLogTypes::TX_STATE_CHANGED, TxStates::PUBLISHED, lock_a_tx.m_tx_type);
    } else if (action.m_action_type == ActionTypes::SEND_LOCK_TXB) {
        SwapTx lock_b_tx;
        filters = {FilterData("swap_id", action.m_linked_id),
                   FilterData("tx_type", int(TxTypes::B_LOCK))};
        if (0 != loadSwapTx(lock_b_tx, filters)) {
            LOGE("processBroadcastTx: Failed to load swap lock b tx");
            closeDB();
            return 1;
        }

        bool changed = lock_b_tx.m_state < TxStates::PUBLISHED;
        if (changed) {
            lock_b_tx.m_state = TxStates::PUBLISHED;
            std::vector<std::string> update_fields = {
                "state",
            };
            if (0 != updateSwapTx(lock_b_tx, &update_fields)) {
                LOGE("processBroadcastTx: Failed to update swap lock b spend tx");
                closeDB();
                return 1;
            }
        }

        logEvent(lock_b_tx.m_swap_id, Concepts::SWAP_TX, lock_b_tx.m_txid,
                 EventLogTypes::TX_STATE_CHANGED, TxStates::PUBLISHED, lock_b_tx.m_tx_type);

        // Remove the watched script as the txid is now known
        removeWatchedScript(lock_b_tx.m_swap_id, TxTypes::B_LOCK);
        if (!haveWatchedTx(lock_b_tx.m_txid)) {
            WatchedTxn wtx;
            wtx.m_coin_type = lock_b_tx.m_coin_type;
            wtx.m_tx_type = TxTypes::B_LOCK;
            wtx.m_swap_id = lock_b_tx.m_swap_id;
            wtx.m_txid = lock_b_tx.m_txid;
            addWatchedTransaction(wtx);
        }
    } else if (action.m_action_type == ActionTypes::SEND_LOCK_TXB_SPEND_TX) {
        SwapTx lock_b_spend_tx;
        filters = {FilterData("swap_id", action.m_linked_id),
                   FilterData("tx_type", int(TxTypes::B_LOCK_SPEND))};
        if (0 != loadSwapTx(lock_b_spend_tx, filters)) {
            LOGE("processBroadcastTx: Failed to load swap lock b spend tx");
            closeDB();
            return 1;
        }

        bool changed = lock_b_spend_tx.m_state < TxStates::PUBLISHED;
        if (changed) {
            lock_b_spend_tx.m_state = TxStates::PUBLISHED;
            std::vector<std::string> update_fields = {
                "state",
            };
            if (0 != updateSwapTx(lock_b_spend_tx, &update_fields)) {
                LOGE("processBroadcastTx: Failed to update swap lock b spend tx");
                closeDB();
                return 1;
            }
        }

        setSwapState(lock_b_spend_tx.m_swap_id, SwapStates::NOSCRIPT_TX_REDEEMED);
        logEvent(lock_b_spend_tx.m_swap_id, Concepts::SWAP_TX, lock_b_spend_tx.m_txid,
                 EventLogTypes::TX_STATE_CHANGED, TxStates::PUBLISHED, lock_b_spend_tx.m_tx_type);
        if (!haveWatchedTx(lock_b_spend_tx.m_txid)) {
            WatchedTxn wtx;
            wtx.m_coin_type = lock_b_spend_tx.m_coin_type;
            wtx.m_tx_type = TxTypes::B_LOCK_SPEND;
            wtx.m_swap_id = lock_b_spend_tx.m_swap_id;
            wtx.m_txid = lock_b_spend_tx.m_txid;
            addWatchedTransaction(wtx);
        }
    } else if (action.m_action_type == ActionTypes::SEND_LOCK_TXB_REFUND_TX) {
        SwapTx lock_b_refund_tx;
        filters = {FilterData("swap_id", action.m_linked_id),
                   FilterData("tx_type", int(TxTypes::B_LOCK_REFUND))};
        if (0 != loadSwapTx(lock_b_refund_tx, filters)) {
            LOGE("processBroadcastTx: Failed to load swap lock b refund tx");
            closeDB();
            return 1;
        }

        bool changed = lock_b_refund_tx.m_state < TxStates::PUBLISHED;
        if (changed) {
            lock_b_refund_tx.m_state = TxStates::PUBLISHED;
            std::vector<std::string> update_fields = {
                "state",
            };
            if (0 != updateSwapTx(lock_b_refund_tx, &update_fields)) {
                LOGE("processBroadcastTx: Failed to update swap lock b refund tx");
                closeDB();
                return 1;
            }
        }

        logEvent(lock_b_refund_tx.m_swap_id, Concepts::SWAP_TX, lock_b_refund_tx.m_txid,
                 EventLogTypes::TX_STATE_CHANGED, TxStates::PUBLISHED, lock_b_refund_tx.m_tx_type);
        if (!haveWatchedTx(lock_b_refund_tx.m_txid)) {
            WatchedTxn wtx;
            wtx.m_coin_type = lock_b_refund_tx.m_coin_type;
            wtx.m_tx_type = TxTypes::B_LOCK_REFUND;
            wtx.m_swap_id = lock_b_refund_tx.m_swap_id;
            wtx.m_txid = lock_b_refund_tx.m_txid;
            addWatchedTransaction(wtx);
        }
    } else if (action.m_action_type == ActionTypes::SEND_LOCK_TXA_REFUND_TX) {
        // tx is already in m_watched_txns, update swap state when it's detected
        recordPublished(response->m_request.m_txid);
        logEvent(action.m_linked_id, Concepts::SWAP_TX, txid, EventLogTypes::TX_STATE_CHANGED,
                 TxStates::PUBLISHED, TxTypes::A_LOCK_REFUND);
    } else if (action.m_action_type == ActionTypes::SEND_LOCK_TXA_REFUND_SPEND_TX) {
        recordPublished(response->m_request.m_txid);
        logEvent(action.m_linked_id, Concepts::SWAP_TX, txid, EventLogTypes::TX_STATE_CHANGED,
                 TxStates::PUBLISHED, TxTypes::A_LOCK_REFUND_SPEND);
        SwapInfo swap_info;
        std::vector<std::string> fields = {"coin_from"};
        int rv = loadSwapInfo(swap_info, action.m_linked_id, &fields);
        if (0 != rv) {
            LOGE("loadSwapInfo failed.");
            closeDB();
            return 1;
        }
        if (!haveWatchedTx(txid)) {
            WatchedTxn wtx;
            wtx.m_coin_type = swap_info.m_coin_from;
            wtx.m_tx_type = TxTypes::A_LOCK_REFUND_SPEND;
            wtx.m_swap_id = action.m_linked_id;
            wtx.m_txid = txid;
            addWatchedTransaction(wtx);
        }
    } else if (action.m_action_type == ActionTypes::SEND_LOCK_TXA_REFUND_SWIPE_TX) {
        recordPublished(response->m_request.m_txid);
        logEvent(action.m_linked_id, Concepts::SWAP_TX, txid, EventLogTypes::TX_STATE_CHANGED,
                 TxStates::PUBLISHED, TxTypes::A_LOCK_REFUND_SWIPE);
        SwapInfo swap_info;
        std::vector<std::string> fields = {"coin_from"};
        int rv = loadSwapInfo(swap_info, action.m_linked_id, &fields);
        if (0 != rv) {
            LOGE("loadSwapInfo failed.");
            closeDB();
            return 1;
        }
        if (!haveWatchedTx(txid)) {
            WatchedTxn wtx;
            wtx.m_coin_type = swap_info.m_coin_from;
            wtx.m_tx_type = TxTypes::A_LOCK_REFUND_SWIPE;
            wtx.m_swap_id = action.m_linked_id;
            wtx.m_txid = txid;
            addWatchedTransaction(wtx);
        }
    } else if (action.m_action_type == ActionTypes::SEND_MERCY_TX) {
        recordPublished(response->m_request.m_txid);
        logEvent(action.m_linked_id, Concepts::SWAP_TX, txid, EventLogTypes::TX_STATE_CHANGED,
                 TxStates::PUBLISHED, TxTypes::MERCY);
        logEvent(action.m_linked_id, EventLogTypes::MERCY_TX_PUBLISHED);
        SwapInfo swap_info;
        std::vector<std::string> fields = {"coin_from"};
        if (0 != loadSwapInfo(swap_info, action.m_linked_id, &fields)) {
            LOGE("loadSwapInfo failed.");
            closeDB();
            return 1;
        }
        if (!haveWatchedTx(txid)) {
            WatchedTxn wtx;
            wtx.m_coin_type = swap_info.m_coin_from;
            wtx.m_tx_type = TxTypes::MERCY;
            wtx.m_swap_id = action.m_linked_id;
            wtx.m_txid = txid;
            addWatchedTransaction(wtx);
        }
    } else if (action.m_action_type == ActionTypes::SEND_SWIPE_SWEEP_TX) {
        SwapTx sweep_stx;
        filters = {FilterData("swap_id", action.m_linked_id),
                   FilterData("tx_type", int(TxTypes::SWIPE_SWEEP))};
        if (0 == loadSwapTx(sweep_stx, filters) && sweep_stx.m_state < TxStates::PUBLISHED) {
            sweep_stx.m_state = TxStates::PUBLISHED;
            std::vector<std::string> update_fields = {"state"};
            if (0 != updateSwapTx(sweep_stx, &update_fields)) {
                LOGE("processBroadcastTx: Failed to update the swipe sweep tx");
            }
        }
        logEvent(action.m_linked_id, Concepts::SWAP_TX, txid, EventLogTypes::TX_STATE_CHANGED,
                 TxStates::PUBLISHED, TxTypes::SWIPE_SWEEP);
        std::string log_message = "in tx " + hex_str(txid);
        logEvent(action.m_linked_id, EventLogTypes::SWIPE_PAYOUT_SWEPT, log_message);
    } else {
        LOGW("processBroadcastTx: Unknown action type %d", action.m_action_type);
    }
    if (0 != step.release()) {
        LOGE("processBroadcastTx: release failed.");
        closeDB();
        return 1;
    }

    closeDB();

    return 0;
}

int BSXModule::processStakeProofs(std::shared_ptr<ElectrumResponse> response)
{
    LOGD("processStakeProofs %d", response->m_request_id);
    auto c_i = ci(response->m_coin_type);
    if (!c_i) {
        LOGE("processStakeProofs: Unknown coin type %d", response->m_coin_type);
        return 1;
    }
    c_i->assertDbLockHeld();
    return c_i->processStakeProofs(response);
}

int BSXModule::processBlockHeaders(std::shared_ptr<ElectrumResponse> response)
{
    LOGD("processBlockHeaders %d", response->m_request_id);
    auto c_i = ci(response->m_coin_type);
    if (!c_i) {
        LOGE("processBlockHeaders: Unknown coin type %d", response->m_coin_type);
        return 1;
    }

    c_i->assertDbLockHeld();
    return c_i->processBlockHeaders(response);
}

int BSXModule::processElectrumBlockHeader(std::shared_ptr<ElectrumResponse> response)
{
    LOGD("processElectrumBlockHeader %d", response->m_request_id);
    auto c_i = ci(response->m_coin_type);
    if (!c_i) {
        LOGE("processElectrumBlockHeader: Unknown coin type %d", response->m_coin_type);
        return 1;
    }
    const auto &jdata = response->m_jdata;
    if (!jdata.contains("result") || !jdata["result"].is_string()) {
        LOGW("processElectrumBlockHeader: Malformed json response.");
        return 1;
    }

    // blockchain.block.header replies with bare hex, the requested height
    // travels on the request.
    int height = response->m_request.m_height;
    if (height < 0) {
        LOGW("processElectrumBlockHeader: Missing height.");
        return 1;
    }
    std::vector<unsigned char> block_data;
    auto block_header = c_i->getBlockHeader();
    if (0 != decode_hex(block_data, jdata["result"].get<std::string>()) ||
        0 >= block_header->from_bytes(block_data.data(), block_data.size())) {
        LOGE("processElectrumBlockHeader: Failed to decode block header");
        return 1;
    }
    // The caller already holds the db lock, so not the DBLock variant.  A null
    // return means the header didn't connect (a backfill request was kicked
    // off); the next checkWatched pass retries instead of looping here.
    c_i->assertDbLockHeld();
    if (!c_i->newBlockHeader(height, block_header)) {
        return 0;
    }

    // Recheck the waiting script now instead of waiting for the next
    // listunspent pass.
    int64_t watched_id = response->m_request.m_watched_id;
    for (auto it = m_watched_scripts.begin(); it != m_watched_scripts.end(); ++it) {
        auto &watched_script = *it;
        if (watched_script->m_watched_id != watched_id) {
            continue;
        }
        if (watched_script->m_txid.empty()) {
            return 0;
        }
        nlohmann::json jutxo;
        jutxo["height"] = height;
        jutxo["tx_hash"] = hex_str(watched_script->m_txid);
        jutxo["value"] = watched_script->m_expect_value;
        jutxo["tx_pos"] = watched_script->m_txout_n;
        if (ReturnTypes::REMOVE == updateWatchedScript(*watched_script, jutxo)) {
            LOGI("Removing watched script %" PRId64 " for swap %s", watched_script->m_watched_id,
                 hex_str(watched_script->m_swap_id).c_str());
            m_watched_scripts.erase(it);
        }
        return 0;
    }

    // Watched txns request headers too, once get_history has given them a
    // height to resolve.
    WatchedTxn watched_tx;
    for (auto &w : m_watched_txns) {
        if (w->m_watched_id == watched_id) {
            watched_tx = *w;
            break;
        }
    }
    if (watched_tx.m_txid.empty()) {
        return 0;
    }
    std::vector<FilterData> filters = {FilterData("txid", watched_tx.m_txid)};
    SwapTx swap_tx;
    openDB();
    if (0 != loadSwapTx(swap_tx, filters) || swap_tx.m_block_height <= 0) {
        closeDB();
        return 0;
    }
    int return_type = confirmWatchedTxAtHeight(watched_tx, swap_tx, swap_tx.m_block_height, false);
    closeDB();

    if (ReturnTypes::REMOVE == return_type) {
        LOGI("Removing watched transaction %" PRId64 " for swap %s", watched_id,
             hex_str(watched_tx.m_swap_id).c_str());
        removeWatchedTransaction(watched_id);
    }
    return 0;
}

/**
 * Find the follower's swipe in the history of the chain a lock refund output.
 *
 * The history holds the refund tx, whatever spent it, and anything else that paid
 * the script.  The follower builds and signs the swipe alone, so its txid cannot be
 * known before it appears: each other entry is fetched as a candidate, and
 * acceptHistoryCandidate takes it only if it spends the refund output.
 */
int BSXModule::processRefundSwipeHistory(const WatchedScript &ws, const nlohmann::json &entries)
{
    SwapInfo swap_info;
    openDB();
    std::vector<std::string> fields = {"coin_from", "lock_refund_tx_a", "lock_refund_spend_tx_a"};
    if (0 != loadSwapInfo(swap_info, ws.m_swap_id, &fields)) {
        LOGE("processRefundSwipeHistory: loadSwapInfo failed.");
        closeDB();
        return 1;
    }
    closeDB();

    auto ci_from = ci(swap_info.m_coin_from);
    std::vector<unsigned char> refund_txid(32), refund_spend_txid(32);
    if (0 != ci_from->getTxid(refund_txid, swap_info.m_lock_refund_tx_a) ||
        0 != ci_from->getTxid(refund_spend_txid, swap_info.m_lock_refund_spend_tx_a)) {
        LOGE("processRefundSwipeHistory: getTxid failed.");
        return 1;
    }

    for (const auto &entry : entries) {
        std::vector<unsigned char> entry_txid;
        if (0 != decode_hex(entry_txid, entry.value("tx_hash", ""))) {
            continue;
        }
        if (entry_txid == refund_txid || entry_txid == refund_spend_txid ||
            isRejectedSpender(ws.m_swap_id, entry_txid) || haveWatchedTx(entry_txid)) {
            continue;
        }
        // 0 is mempool, -1 is mempool with an unconfirmed parent
        if (entry.value("height", 0) <= 0) {
            LOGD("processRefundSwipeHistory: swipe %s unconfirmed", hex_str(entry_txid).c_str());
            continue;
        }
        LOGI("Checking %s as the swipe of swap %s", hex_str(entry_txid).c_str(),
             hex_str(ws.m_swap_id).c_str());

        WatchedTxn wtx;
        wtx.m_coin_type = ws.m_coin_type;
        wtx.m_swap_id = ws.m_swap_id;
        wtx.m_tx_type = TxTypes::A_LOCK_REFUND_SWIPE;
        wtx.m_txid = entry_txid;
        wtx.m_from_history = true;
        addWatchedTransaction(wtx);
        return 0;
    }
    return 0;
}

/**
 * Find the mercy tx, if the swiper sent one.
 *
 * The watched script is the swipe's payout.  The history holds the swipe itself
 * and whatever spent it; anything else is the swiper handing back its keyshare,
 * in a tx it builds alone so its txid cannot be known in advance.
 */
int BSXModule::processMercyHistory(const WatchedScript &ws, const nlohmann::json &entries)
{
    SwapTx swipe_tx;
    openDB();
    std::vector<FilterData> filters = {FilterData("swap_id", ws.m_swap_id),
                                       FilterData("tx_type", int(TxTypes::A_LOCK_REFUND_SWIPE))};
    if (0 != loadSwapTx(swipe_tx, filters)) {
        LOGE("processMercyHistory: no swipe tx for swap %s", hex_str(ws.m_swap_id).c_str());
        closeDB();
        return 1;
    }
    closeDB();

    bool checking{false};
    for (const auto &entry : entries) {
        std::vector<unsigned char> entry_txid;
        if (0 != decode_hex(entry_txid, entry.value("tx_hash", ""))) {
            continue;
        }
        if (entry_txid == swipe_tx.m_txid || isRejectedSpender(ws.m_swap_id, entry_txid)) {
            continue;
        }
        if (haveWatchedTx(entry_txid)) {
            checking = true;
            continue;
        }
        // 0 is mempool, -1 is mempool with an unconfirmed parent
        if (entry.value("height", 0) <= 0) {
            LOGD("processMercyHistory: mercy %s unconfirmed", hex_str(entry_txid).c_str());
            continue;
        }
        LOGI("Checking %s as the mercy tx of swap %s", hex_str(entry_txid).c_str(),
             hex_str(ws.m_swap_id).c_str());

        WatchedTxn wtx;
        wtx.m_coin_type = ws.m_coin_type;
        wtx.m_swap_id = ws.m_swap_id;
        wtx.m_tx_type = TxTypes::MERCY;
        wtx.m_txid = entry_txid;
        wtx.m_from_history = true;
        addWatchedTransaction(wtx);
        return 0;
    }
    if (checking) {
        return 0;
    }

    // Mercy is altruistic, so one may simply never arrive.  Without this the
    // swap would stay open for as long as the counterparty declines to send it.
    auto ci_from = ci(ws.m_coin_type);
    if (!ci_from || swipe_tx.m_block_height < 1) {
        return 0;
    }
    const int blocks_watched = ci_from->getChainHeight() - swipe_tx.m_block_height;
    if (blocks_watched < m_mercy_watch_timeout_blocks) {
        return 0;
    }

    std::string give_up_reason = strprintf("%d blocks passed", blocks_watched);
    LOGI("No mercy tx for swap %s: %s", hex_str(ws.m_swap_id).c_str(), give_up_reason.c_str());
    openDB();
    logEvent(ws.m_swap_id, EventLogTypes::MERCY_TX_NOT_FOUND, give_up_reason);
    setSwapState(ws.m_swap_id, SwapStates::FAILED_SWIPED);
    Action new_action = initSwapAction(ws.m_swap_id, ActionTypes::DEACTIVATE_SWAP);
    int64_t rowid;
    if (0 != saveAction(rowid, new_action)) {
        LOGE("processMercyHistory: saveAction failed.");
    }
    closeDB();
    removeWatchedScript(ws.m_swap_id, TxTypes::MERCY);
    return 0;
}

bool BSXModule::acceptHistoryCandidate(const WatchedTxn &watched_tx,
                                       const std::vector<unsigned char> &tx_data)
{
    if (!watched_tx.m_from_history) {
        return true;
    }
    auto tx_ci = ci(watched_tx.m_coin_type);
    std::vector<std::pair<std::vector<unsigned char>, int>> watched_outpoints;
    if (tx_ci && watched_tx.m_tx_type == TxTypes::A_LOCK_REFUND_SWIPE) {
        SwapInfo swap_info;
        std::vector<std::string> fields = {"lock_refund_tx_a"};
        std::vector<unsigned char> refund_txid;
        if (0 == loadSwapInfo(swap_info, watched_tx.m_swap_id, &fields) &&
            0 == tx_ci->getTxid(refund_txid, swap_info.m_lock_refund_tx_a)) {
            watched_outpoints.emplace_back(refund_txid, 0);
        }
    } else if (tx_ci && watched_tx.m_tx_type == TxTypes::MERCY) {
        SwapTx swipe_tx;
        std::vector<FilterData> filters = {
            FilterData("swap_id", watched_tx.m_swap_id),
            FilterData("tx_type", int(TxTypes::A_LOCK_REFUND_SWIPE))};
        std::vector<int> watch_vouts;
        if (0 == loadSwapTx(swipe_tx, filters) &&
            0 == tx_ci->getMercyWatchVouts(watch_vouts, swipe_tx.m_tx_data)) {
            for (const int vout_n : watch_vouts) {
                watched_outpoints.emplace_back(swipe_tx.m_txid, vout_n);
            }
        }
    }

    int input_n{0};
    for (const auto &[prev_txid, prev_n] : watched_outpoints) {
        if (0 != tx_ci->findTxInputSpending(input_n, tx_data, prev_txid, prev_n)) {
            continue;
        }
        if (watched_tx.m_tx_type == TxTypes::A_LOCK_REFUND_SWIPE) {
            LOGI("Lock a refund output swiped by %s for swap %s",
                 hex_str(watched_tx.m_txid).c_str(), hex_str(watched_tx.m_swap_id).c_str());
        } else {
            LOGI("Swipe payout spent by %s for swap %s", hex_str(watched_tx.m_txid).c_str(),
                 hex_str(watched_tx.m_swap_id).c_str());
        }
        while (removeWatchedScript(watched_tx.m_swap_id, watched_tx.m_tx_type)) {
        }
        m_rejected_spenders.erase(watched_tx.m_swap_id);
        return true;
    }
    LOGW("%s TX: %s does not spend the output watched for swap %s, ignoring it",
         TxTypes::to_str(watched_tx.m_tx_type), hex_str(watched_tx.m_txid).c_str(),
         hex_str(watched_tx.m_swap_id).c_str());
    rejectSpender(watched_tx.m_swap_id, watched_tx.m_txid);
    return false;
}

int BSXModule::processGetHistory(std::shared_ptr<ElectrumResponse> response)
{
    LOGD("processGetHistory %d", response->m_request_id);
    const auto &jdata = response->m_jdata;
    if (!jdata.contains("result") || !jdata["result"].is_array()) {
        LOGW("processGetHistory: Malformed json response: %s",
             jdata.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace)
                 .substr(0, 300)
                 .c_str());
        return 1;
    }

    int64_t watched_id = response->m_request.m_watched_id;
    for (auto &scan : m_deposit_scans) {
        if (scan.m_pending.count(watched_id)) {
            return processDepositScanHistory(scan, watched_id, jdata["result"]);
        }
    }
    WatchedTxn watched_tx;
    for (auto &w : m_watched_txns) {
        if (w->m_watched_id == watched_id) {
            watched_tx = *w;
            break;
        }
    }
    if (watched_tx.m_txid.empty()) {
        for (auto &w : m_watched_scripts) {
            if (w->m_watched_id == watched_id) {
                if (w->m_tx_type == TxTypes::MERCY) {
                    return processMercyHistory(*w, jdata["result"]);
                }
                return processRefundSwipeHistory(*w, jdata["result"]);
            }
        }
        LOGW("processGetHistory: No watched tx for id %" PRId64, watched_id);
        return 1;
    }

    // Selected by txid, so an unrelated entry on a shared or reused script
    // can't be mistaken for the watched tx.
    int height{0};
    bool found{false};
    for (const auto &entry : jdata["result"]) {
        std::vector<unsigned char> entry_txid;
        if (0 != decode_hex(entry_txid, entry.value("tx_hash", "")) ||
            entry_txid != watched_tx.m_txid) {
            continue;
        }
        height = entry.value("height", 0);
        found = true;
        break;
    }
    if (!found) {
        LOGD("processGetHistory: tx %s not in history yet", hex_str(watched_tx.m_txid).c_str());
        return 0;
    }
    auto tx_ci = ci(watched_tx.m_coin_type);
    if (!tx_ci) {
        LOGE("processGetHistory: Unknown coin %s", Coins::to_str(watched_tx.m_coin_type));
        return 1;
    }

    openDB();
    std::vector<FilterData> filters = {FilterData("txid", watched_tx.m_txid)};
    SwapTx swap_tx;
    if (0 != loadSwapTx(swap_tx, filters)) {
        LOGW("processGetHistory swap tx not found: %s", hex_str(watched_tx.m_txid).c_str());
        closeDB();
        return 1;
    }
    const bool in_block = height > 0 && tx_ci->getBlockIndexAtHeight(height) != nullptr;
    const bool hold = blockHolds(*tx_ci, swap_tx, in_block);
    if (hold) {
        height = swap_tx.m_block_height;
    }
    bool changed = updateChainState(swap_tx, hold || in_block);
    if (height <= 0) {
        // 0 is mempool, -1 is mempool with an unconfirmed parent
        LOGD("processGetHistory: tx %s unconfirmed", hex_str(watched_tx.m_txid).c_str());
        int64_t rowid;
        if (changed && 0 != saveSwapTx(rowid, swap_tx)) {
            LOGE("Failed to save tx to db: %s", hex_str(swap_tx.m_txid).c_str());
        }
        closeDB();
        return 0;
    }
    int return_type = confirmWatchedTxAtHeight(watched_tx, swap_tx, height, changed);
    closeDB();

    if (ReturnTypes::REMOVE == return_type) {
        LOGI("Removing watched transaction %" PRId64 " for swap %s", watched_id,
             hex_str(watched_tx.m_swap_id).c_str());
        removeWatchedTransaction(watched_id);
    }
    return 0;
}

int BSXModule::processChainTip(std::shared_ptr<ElectrumResponse> response)
{
    LOGD("processChainTip %d", response->m_request_id);
    auto c_i = ci(response->m_coin_type);
    if (!c_i) {
        LOGE("processChainTip: Unknown coin type %d", response->m_coin_type);
        return 1;
    }

    c_i->assertDbLockHeld();
    return c_i->processChainTip(response);
}

void BSXModule::proposeChainAnchor(CoinInterface &c_i, int height, const uint256 &chain_work,
                                   std::shared_ptr<BlockHeader> header,
                                   std::shared_ptr<BlockHeader> parent, int64_t now)
{
    if (c_i.anchorHeight() >= 0) {
        return;
    }
    AnchorCheck check;
    if (0 != header->getBlockHash(check.m_hash)) {
        LOGE("proposeChainAnchor %s: getBlockHash failed", c_i.coinTicker());
        return;
    }
    auto it = m_anchor_checks.find(c_i.coinType());
    if (it != m_anchor_checks.end() && it->second.m_height == height &&
        it->second.m_hash == check.m_hash) {
        return;
    }
    check.m_height = height;
    check.m_chain_work = chain_work;
    check.m_header = std::move(header);
    check.m_parent = std::move(parent);
    LOGI("%s chain anchor %d %s from the glue server, checking it with the electrum servers",
         c_i.coinTicker(), height, check.m_hash.ToString().c_str());
    AnchorCheck &stored = m_anchor_checks[c_i.coinType()] = std::move(check);
    askAnchorServers(c_i, stored, now);
}

void BSXModule::recheckChainAnchor(CoinInterface &c_i)
{
    AnchorCheck check;
    if (!c_i.anchorBlock(check.m_height, check.m_hash)) {
        return;
    }
    BlockIndex *anchor = c_i.getBlockIndexAtHeight(check.m_height);
    if (anchor) {
        check.m_header = anchor->m_header;
    }
    check.m_reloaded = true;
    m_anchor_checks[c_i.coinType()] = std::move(check);
}

void BSXModule::askAnchorServers(CoinInterface &c_i, AnchorCheck &check, int64_t now)
{
    for (auto &client : c_i.chainClients()) {
        const int client_id = client->m_client_id;
        if (!client->live(now) || check.m_asked.count(client_id)) {
            continue;
        }
        if (0 == client->getBlockHeader(0, check.m_height, ElectrumMessageTypes::CHECK_ANCHOR)) {
            check.m_asked[client_id] = now;
        }
    }
}

void BSXModule::settleChainAnchor(CoinInterface &c_i, int64_t now)
{
    auto it = m_anchor_checks.find(c_i.coinType());
    if (it == m_anchor_checks.end()) {
        return;
    }
    AnchorCheck &check = it->second;
    for (auto &client : c_i.chainClients()) {
        const int client_id = client->m_client_id;
        auto asked = check.m_asked.find(client_id);
        if (asked != check.m_asked.end() && !check.m_confirmed.count(client_id) &&
            !check.m_dissented.count(client_id) && !check.m_ignored.count(client_id) &&
            client->live(now) && now - asked->second < m_anchor_check_timeout) {
            return;
        }
    }
    const bool stored_tie_stands = check.m_reloaded && !check.m_confirmed.empty() &&
                                   check.m_confirmed.size() == check.m_dissented.size();
    if (check.m_confirmed.size() <= check.m_dissented.size() && !stored_tie_stands) {
        if (!check.m_dissented.empty()) {
            refuseChainAnchor(c_i, check);
            m_anchor_checks.erase(it);
        }
        return;
    }
    if (!check.m_reloaded) {
        c_i.assertDbLockHeld();
        if (!c_i.newChainAnchor(check.m_height, check.m_chain_work, check.m_header,
                                check.m_parent)) {
            LOGE("%s chain anchor %d confirmed but not set", c_i.coinTicker(), check.m_height);
            m_anchor_checks.erase(it);
            return;
        }
    }
    if (check.m_dissented.empty()) {
        m_anchor_disputes.erase(c_i.coinType());
    }
    m_disputed_anchor_servers.erase(c_i.coinType());
    c_i.setAnchorDisputed(false);
    if (c_i.nodeClient()) {
        LOGI("%s chain anchor %d confirmed by its node", c_i.coinTicker(), check.m_height);
    } else if (stored_tie_stands) {
        LOGW("%s chain anchor %d stands: %zu electrum servers confirm it and %zu disagree",
             c_i.coinTicker(), check.m_height, check.m_confirmed.size(), check.m_dissented.size());
    } else if (check.m_confirmed.size() > 1) {
        LOGI("%s chain anchor %d confirmed by %zu electrum servers", c_i.coinTicker(),
             check.m_height, check.m_confirmed.size());
    } else {
        LOGW("%s chain anchor %d confirmed by one electrum server only", c_i.coinTicker(),
             check.m_height);
        if (!check.m_reloaded) {
            notifyMessage("warning",
                          strprintf("The %s chain anchor was confirmed by one electrum server only",
                                    c_i.coinTicker()));
        }
    }
    m_anchor_checks.erase(it);
}

void BSXModule::reportServerDispute(CoinInterface &c_i, const std::string &url, int height,
                                    bool reloaded, const char *what)
{
    auto it = m_anchor_disputes.find(c_i.coinType());
    if (it != m_anchor_disputes.end() && it->second.m_url == url && it->second.m_height == height &&
        it->second.m_reloaded == reloaded) {
        return;
    }
    m_anchor_disputes[c_i.coinType()] = {.m_url = url, .m_height = height, .m_reloaded = reloaded};
    notifyMessage("error",
                  strprintf("The %s %s from the %s does not match %s %s", c_i.coinTicker(), what,
                            reloaded ? "database" : "glue server",
                            c_i.nodeClient() ? "the node at" : "electrum server", url.c_str()));
}

void BSXModule::startCommitmentCheck(CoinInterface &c_i, int height, int64_t now)
{
    LOGI("%s chain commitment at %d from the glue server, checking it with the electrum servers",
         c_i.coinTicker(), height);
    CommitmentCheck &check = m_commitment_checks[c_i.coinType()] =
        CommitmentCheck{.m_height = height};
    askCommitmentServers(c_i, check, now);
}

void BSXModule::askCommitmentServers(CoinInterface &c_i, CommitmentCheck &check, int64_t now)
{
    c_i.assertDbLockHeld();
    for (auto &client : c_i.electrumServers()) {
        const int client_id = client->m_client_id;
        if (!client->live(now) || check.m_asked.count(client_id)) {
            continue;
        }
        if (0 == c_i.askChainCommitment(*client)) {
            check.m_asked[client_id] = now;
        }
    }
}

void BSXModule::settleChainCommitment(CoinInterface &c_i, int64_t now)
{
    auto it = m_commitment_checks.find(c_i.coinType());
    if (it == m_commitment_checks.end()) {
        return;
    }
    CommitmentCheck &check = it->second;
    for (auto &client : c_i.electrumServers()) {
        const int client_id = client->m_client_id;
        auto asked = check.m_asked.find(client_id);
        if (asked != check.m_asked.end() && !check.m_confirmed.count(client_id) &&
            !check.m_unable.count(client_id) && !check.m_contradicted.count(client_id) &&
            client->live(now) && now - asked->second < m_anchor_check_timeout) {
            return;
        }
    }
    c_i.assertDbLockHeld();
    if (check.m_confirmed.size() <= check.m_contradicted.size()) {
        if (!check.m_contradicted.empty()) {
            LOGE("%s chain commitment at %d refused: %zu electrum servers contradict it, %zu "
                 "confirm",
                 c_i.coinTicker(), check.m_height, check.m_contradicted.size(),
                 check.m_confirmed.size());
            c_i.dropChainCommitment();
            m_commitment_checks.erase(it);
        }
        return;
    }
    if (0 != c_i.applyChainCommitment()) {
        LOGE("%s chain commitment at %d confirmed but not set", c_i.coinTicker(), check.m_height);
    } else if (check.m_confirmed.size() > 1) {
        LOGI("%s chain commitment set at height %d, confirmed by %zu electrum servers",
             c_i.coinTicker(), check.m_height, check.m_confirmed.size());
    } else {
        LOGW("%s chain commitment set at height %d, confirmed by one electrum server only",
             c_i.coinTicker(), check.m_height);
        notifyMessage("warning", strprintf("The %s stake commitment was confirmed by one "
                                           "electrum server only",
                                           c_i.coinTicker()));
    }
    if (check.m_contradicted.empty()) {
        m_anchor_disputes.erase(c_i.coinType());
    }
    m_commitment_checks.erase(it);
}

int BSXModule::processCommitmentReply(std::shared_ptr<ElectrumResponse> response)
{
    auto c_i = ci(response->m_coin_type);
    if (!c_i) {
        LOGE("processCommitmentReply: Unknown coin type %d", response->m_coin_type);
        return 1;
    }
    auto it = m_commitment_checks.find(c_i->coinType());
    if (it == m_commitment_checks.end() || !it->second.m_asked.count(response->m_client_id) ||
        response->m_request.m_height != it->second.m_height + 1) {
        return 0;
    }
    CommitmentCheck &check = it->second;
    const std::string url = serverUrl(*c_i, response->m_client_id);
    std::string detail;
    c_i->assertDbLockHeld();
    const CommitmentReply reply = c_i->checkChainCommitmentReply(*response, detail);
    if (reply == CommitmentReply::CONTRADICTS) {
        LOGE("%s chain commitment at %d: electrum server %s has %s", c_i->coinTicker(),
             check.m_height, url.c_str(), detail.c_str());
        reportServerDispute(*c_i, url, check.m_height, false, "stake commitment");
        check.m_contradicted.insert(response->m_client_id);
    } else if (reply == CommitmentReply::UNKNOWN) {
        LOGW("%s chain commitment at %d: electrum server %s can't confirm it, %s",
             c_i->coinTicker(), check.m_height, url.c_str(), detail.c_str());
        check.m_unable.insert(response->m_client_id);
    } else {
        check.m_confirmed.insert(response->m_client_id);
    }
    const int64_t now = getTime();
    askCommitmentServers(*c_i, check, now);
    settleChainCommitment(*c_i, now);
    return 0;
}

void BSXModule::checkChainCommitments(int64_t now)
{
    for (auto &c_i : coinInterfaces()) {
        auto it = m_commitment_checks.find(c_i->coinType());
        if (it == m_commitment_checks.end()) {
            continue;
        }
        CommitmentCheck &check = it->second;
        if (check.m_confirmed.empty()) {
            std::erase_if(check.m_asked, [&](const auto &asked) {
                if (now - asked.second < m_anchor_check_timeout) {
                    return false;
                }
                check.m_unable.erase(asked.first);
                return true;
            });
        }
        askCommitmentServers(*c_i, check, now);
        settleChainCommitment(*c_i, now);
    }
}

std::string BSXModule::serverUrl(CoinInterface &c_i, int client_id)
{
    for (auto &client : c_i.chainClients()) {
        if (client->m_client_id == client_id) {
            return client->m_url;
        }
    }
    return "unknown";
}

int BSXModule::recordPublishing(SwapTx &stx)
{
    if (stx.m_state >= TxStates::PUBLISHING) {
        return 0;
    }
    SwapTx stored;
    std::vector<std::string> state_field = {"state"};
    const bool exists = 0 == loadSwapTx(stored, {FilterData("txid", stx.m_txid)}, &state_field);
    if (exists && stored.m_state >= TxStates::PUBLISHING) {
        stx.m_state = stored.m_state;
        return 0;
    }
    stx.m_state = TxStates::PUBLISHING;
    int64_t rowid;
    if (exists ? 0 != updateSwapTx(stx, &state_field) : 0 != saveSwapTx(rowid, stx)) {
        LOGE("recordPublishing: Failed to save %s tx %s", TxTypes::to_str(stx.m_tx_type),
             hex_str(stx.m_txid).c_str());
        return 1;
    }
    return logEvent(stx.m_swap_id, Concepts::SWAP_TX, stx.m_txid, EventLogTypes::TX_STATE_CHANGED,
                    TxStates::PUBLISHING, stx.m_tx_type);
}

int BSXModule::recordPublishing(const std::vector<unsigned char> &swap_id, int coin_type,
                                int tx_type, const std::vector<unsigned char> &tx_data)
{
    auto c_i = ci(coin_type);
    SwapTx stx;
    stx.m_swap_id = swap_id;
    stx.m_coin_type = coin_type;
    stx.m_tx_type = tx_type;
    stx.m_tx_data = tx_data;
    if (!c_i || 0 != c_i->getTxid(stx.m_txid, stx.m_tx_data)) {
        LOGE("recordPublishing: No txid for %s tx", TxTypes::to_str(tx_type));
        return 1;
    }
    return recordPublishing(stx);
}

int BSXModule::recordPublished(const std::vector<unsigned char> &txid)
{
    SwapTx stx;
    std::vector<std::string> state_field = {"state"};
    if (0 != loadSwapTx(stx, {FilterData("txid", txid)}, &state_field) ||
        stx.m_state >= TxStates::PUBLISHED) {
        return 0;
    }
    stx.m_txid = txid;
    stx.m_state = TxStates::PUBLISHED;
    return updateSwapTx(stx, &state_field);
}

int BSXModule::broadcastTx(int coin_type, int64_t action_id,
                           const std::vector<unsigned char> &tx_data)
{
    auto c_i = ci(coin_type);
    if (!c_i) {
        LOGE("broadcastTx: Unknown coin type %d", coin_type);
        return 1;
    }
    BroadcastRound round{.m_started = getTime()};
    for (auto &client : c_i->chainClients()) {
        if (!client->active()) {
            continue;
        }
        if (0 == client->submitTransaction(action_id, tx_data)) {
            round.m_asked.insert(client->m_client_id);
        }
    }
    if (round.m_asked.empty()) {
        return 1;
    }
    m_broadcasts[action_id] = std::move(round);
    return 0;
}

bool BSXModule::canBroadcast(int coin_type)
{
    auto c_i = ci(coin_type);
    if (!c_i) {
        return false;
    }
    for (auto &client : c_i->chainClients()) {
        if (client->active() && client->connected()) {
            return true;
        }
    }
    return false;
}

bool BSXModule::broadcastPending(CoinInterface &c_i, const BroadcastRound &round, int64_t now)
{
    for (auto &client : c_i.chainClients()) {
        const int client_id = client->m_client_id;
        if (round.m_asked.count(client_id) && !round.m_refused.count(client_id) &&
            client->live(now) && now - round.m_started < client->m_request_timeout) {
            return true;
        }
    }
    return false;
}

bool BSXModule::broadcastWaiting(int coin_type, int64_t action_id, int64_t now)
{
    auto c_i = ci(coin_type);
    auto it = m_broadcasts.find(action_id);
    return c_i && it != m_broadcasts.end() && !it->second.m_settled &&
           broadcastPending(*c_i, it->second, now);
}

bool BSXModule::lastBroadcastRefusal(CoinInterface &c_i, int64_t action_id, int client_id,
                                     int64_t now)
{
    auto it = m_broadcasts.find(action_id);
    if (it == m_broadcasts.end()) {
        return true;
    }
    it->second.m_refused.insert(client_id);
    return !it->second.m_settled && !broadcastPending(c_i, it->second, now);
}

void BSXModule::refuseChainAnchor(CoinInterface &c_i, const AnchorCheck &check)
{
    LOGE("%s chain anchor %d refused: %zu %s disagree, %zu confirm", c_i.coinTicker(),
         check.m_height, check.m_dissented.size(), c_i.nodeClient() ? "nodes" : "electrum servers",
         check.m_confirmed.size());
    if (check.m_reloaded) {
        c_i.setAnchorDisputed(true);
        m_disputed_anchor_servers[c_i.coinType()] = liveServerIds(c_i, getTime());
    }
}

std::set<int> BSXModule::liveServerIds(CoinInterface &c_i, int64_t now)
{
    std::set<int> ids;
    for (auto &client : c_i.chainClients()) {
        if (client->live(now)) {
            ids.insert(client->m_client_id);
        }
    }
    return ids;
}

int BSXModule::processAnchorHeader(std::shared_ptr<ElectrumResponse> response)
{
    auto c_i = ci(response->m_coin_type);
    if (!c_i) {
        LOGE("processAnchorHeader: Unknown coin type %d", response->m_coin_type);
        return 1;
    }
    auto it = m_anchor_checks.find(c_i->coinType());
    if (it == m_anchor_checks.end() || !it->second.m_asked.count(response->m_client_id) ||
        response->m_request.m_height != it->second.m_height) {
        return 0;
    }
    const auto &jdata = response->m_jdata;
    uint256 server_hash;
    std::vector<unsigned char> header_data;
    auto header = c_i->getBlockHeader();
    if (!jdata.contains("result") || !jdata["result"].is_string() ||
        0 != decode_hex(header_data, jdata["result"].get<std::string>()) ||
        0 >= header->from_bytes(header_data.data(), header_data.size()) ||
        0 != header->getBlockHash(server_hash)) {
        LOGW("processAnchorHeader %s: no header at %d from client %d", c_i->coinTicker(),
             it->second.m_height, response->m_client_id);
        return 1;
    }
    const int64_t now = getTime();
    if (server_hash != it->second.m_hash) {
        AnchorCheck &check = it->second;
        const std::string url = serverUrl(*c_i, response->m_client_id);
        if (!c_i->nodeClient() && check.m_header &&
            !c_i->dissentCarriesWork(check.m_height, header, *check.m_header)) {
            LOGW("%s chain anchor %d: electrum server %s sent %s, which lacks the work of the "
                 "header it contradicts; ignored",
                 c_i->coinTicker(), check.m_height, url.c_str(), server_hash.ToString().c_str());
            check.m_ignored.insert(response->m_client_id);
        } else {
            LOGE("%s chain anchor %d: %s %s has %s, the %s is %s", c_i->coinTicker(),
                 check.m_height, c_i->nodeClient() ? "the node at" : "electrum server", url.c_str(),
                 server_hash.ToString().c_str(), check.m_reloaded ? "stored" : "glue server's",
                 check.m_hash.ToString().c_str());
            reportServerDispute(*c_i, url, check.m_height, check.m_reloaded, "chain anchor");
            check.m_dissented.insert(response->m_client_id);
        }
        settleChainAnchor(*c_i, now);
        return 0;
    }
    it->second.m_confirmed.insert(response->m_client_id);
    askAnchorServers(*c_i, it->second, now);
    settleChainAnchor(*c_i, now);
    return 0;
}

void BSXModule::checkChainAnchors(int64_t now)
{
    for (auto &c_i : coinInterfaces()) {
        auto disputed = m_disputed_anchor_servers.find(c_i->coinType());
        if (disputed != m_disputed_anchor_servers.end() &&
            !m_anchor_checks.count(c_i->coinType()) &&
            liveServerIds(*c_i, now) != disputed->second) {
            recheckChainAnchor(*c_i);
        }
        auto it = m_anchor_checks.find(c_i->coinType());
        if (it == m_anchor_checks.end()) {
            continue;
        }
        AnchorCheck &check = it->second;
        if (check.m_confirmed.empty()) {
            std::erase_if(check.m_asked, [&](const auto &asked) {
                return now - asked.second >= m_anchor_check_timeout;
            });
        }
        askAnchorServers(*c_i, check, now);
        settleChainAnchor(*c_i, now);
    }
}

int BSXModule::processTxMerklePath(std::shared_ptr<ElectrumResponse> response)
{
    if (!response->m_jdata.contains("result")) {
        LOGW("processTxMerklePath no result, request: %d, %s", response->m_request_id,
             response->m_jdata.contains("error") ? response->m_jdata["error"].dump().c_str()
                                                 : "malformed");
        return 1;
    }
    const auto &jresult = response->m_jdata["result"];
    if (!jresult.contains("merkle")) {
        LOGW("processTxMerklePath malformed response, request: %d", response->m_request_id);
        return 1;
    }
    const auto &jmerkle = jresult["merkle"];
    if (!jmerkle.is_array()) {
        LOGW("processTxMerklePath malformed response, request: %d", response->m_request_id);
        return 1;
    }

    std::vector<unsigned char> txid;
    WatchedTxn watched_tx;
    bool from_script{false};
    int64_t watched_id = response->m_request.m_watched_id;
    for (auto &w : m_watched_txns) {
        if (w->m_watched_id == watched_id) {
            watched_tx = *w;
            break;
        }
    }
    if (watched_tx.m_txid.empty()) {
        // Merkle requests can also be issued by watched scripts
        for (auto &w : m_watched_scripts) {
            if (w->m_watched_id == watched_id) {
                watched_tx.m_watched_id = w->m_watched_id;
                watched_tx.m_coin_type = w->m_coin_type;
                watched_tx.m_tx_type = w->m_tx_type;
                watched_tx.m_swap_id = w->m_swap_id;
                watched_tx.m_txid = w->m_txid;
                from_script = true;
                break;
            }
        }
    }
    txid = watched_tx.m_txid;
    if (txid.empty()) {
        LOGW("processTxMerklePath watched tx not found, request: %d", response->m_request_id);
        return 1;
    }
    auto c_i = ci(watched_tx.m_coin_type);
    if (!c_i) {
        LOGW("processTxMerklePath unknown coin, request: %d", response->m_request_id);
        return 1;
    }

    int tx_index = jresult.value("pos", -1);
    if (tx_index < 0) {
        LOGW("processTxMerklePath invalid tx pos, request: %d", response->m_request_id);
        return 1;
    }
    std::vector<uint256> hashes;
    for (const auto &jstr : jmerkle) {
        std::string merkle_hex = jstr.get<std::string>();
        uint256 mn;
        if (merkle_hex.size() != 64 || 0 != mn.FromStr(merkle_hex.c_str())) {
            LOGW("processTxMerklePath invalid merkle hex, request: %d", response->m_request_id);
            return 1;
        }
        hashes.push_back(std::move(mn));
    }

    uint256 merkle_root, txid_int;
    txid_int.SetReverse(txid.data());
    if (0 != hash_merkle_root(merkle_root, hashes, txid_int, tx_index,
                              [&c_i](const unsigned char *data, size_t data_len) {
                                  return c_i->isValidTx(data, data_len);
                              })) {
        LOGW("processTxMerklePath hash_merkle_root failed, request: %d", response->m_request_id);
        return 1;
    }

    openDB();
    std::vector<FilterData> filters = {FilterData("txid", txid)};
    SwapTx swap_tx;
    if (0 != loadSwapTx(swap_tx, filters)) {
        LOGW("processTxMerklePath swap tx not found: %s", hex_str(txid).c_str());
        closeDB();
        return 1;
    }

    // Servers are entitled to echo back the height the request supplied rather
    // than resolve it (electrs returns the argument verbatim), so a matching
    // value proves nothing.  A differing one is the only case worth acting on.
    int block_height = jresult.value("block_height", -1);
    if (block_height > 0 && block_height != swap_tx.m_block_height) {
        BlockIndex *pindex = c_i->getBlockIndexAtHeight(block_height);
        const unsigned char *header_root = pindex ? pindex->getMerkleRoot() : nullptr;
        if (!header_root || 0 != memcmp(header_root, merkle_root.data(), 32)) {
            LOGW("processTxMerklePath block height %d for tx %s doesn't match our header, ignored",
                 block_height, hex_str(txid).c_str());
            closeDB();
            return 1;
        }
        // The height the block hash was resolved from was wrong; correct it
        // and let the next pass re-resolve the hash and proof.  Pinned on the
        // watch as well, or the next listunspent pass would put the rejected
        // height straight back.
        LOGW("processTxMerklePath block height mismatch for tx %s: %d != %d, correcting",
             hex_str(txid).c_str(), block_height, swap_tx.m_block_height);
        swap_tx.m_block_height = block_height;
        swap_tx.m_block_hash.clear();
        swap_tx.m_merkle_hash.clear();
        int64_t rowid;
        if (0 != saveSwapTx(rowid, swap_tx)) {
            LOGE("Failed to save tx to db: %s", hex_str(txid).c_str());
        }
        closeDB();
        if (from_script) {
            for (auto &w : m_watched_scripts) {
                if (w->m_watched_id == watched_id) {
                    w->m_block_height = block_height;
                    break;
                }
            }
        }
        return 0;
    }

    std::vector<FieldData> fields = {FieldData("merkle_hash", merkle_root.data(), 32)};
    if (0 != updateTableData("swaptxns", fields, filters)) {
        LOGE("processTxMerklePath updateTableData failed, request: %d", response->m_request_id);
        closeDB();
        return 1;
    }
    swap_tx.m_merkle_hash.assign(merkle_root.begin(), merkle_root.end());
    // The merkle proof is the last thing a tx waits on, so confirm it here
    // rather than waiting for the next checkWatched pass.
    int confirmations{0};
    auto tx_ci = ci(swap_tx.m_coin_type);
    if (tx_ci && swap_tx.m_block_height > 0) {
        int chain_height = tx_ci->getChainHeight();
        if (chain_height >= swap_tx.m_block_height) {
            confirmations = chain_height - swap_tx.m_block_height + 1;
        }
    }
    int rv{0};
    if (confirmations > 0) {
        rv = confirmWatchedTx(watched_tx, swap_tx, false);
    }
    closeDB();

    if (rv == ReturnTypes::REMOVE) {
        if (from_script) {
            removeWatchedScript(watched_tx.m_swap_id, watched_tx.m_tx_type);
        } else {
            removeWatchedTransaction(watched_id);
        }
    }

    return 0;
}

int BSXModule::processEstimateFee(std::shared_ptr<ElectrumResponse> response)
{
    auto c_i = ci(response->m_coin_type);
    if (!c_i) {
        LOGE("processEstimateFee: Unknown coin type %d", response->m_coin_type);
        return 1;
    }
    const auto &jdata = response->m_jdata;
    if (!jdata.contains("result") || !jdata["result"].is_number()) {
        LOGW("processEstimateFee: Malformed json response.");
        return 1;
    }
    // Coin per kB; negative when the server has no estimate. Above 1.0 it is
    // nonsense, so it is dropped too.
    double estimate = jdata["result"].get<double>();
    if (estimate <= 0.0 || estimate > 1.0) {
        // Mainnet prices a lock at the relay fee only for a coin that allows it
        if (estimate <= 0.0 &&
            (m_settings.m_chain_type == ChainParams::REGTEST || c_i->relayFeeWithoutEstimate())) {
            if (auto ec = getElectrumClient(response->m_coin_type)) {
                ec->relayFee();
            }
        }
        return 0;
    }
    const int64_t fee_rate = static_cast<int64_t>(std::llround(estimate * c_i->Coin()));
    if (fee_rate < c_i->minFeeRate()) {
        LOGD("processEstimateFee %s %" PRId64 " sat/kvB is below the min fee rate %" PRId64,
             c_i->coinTicker(), fee_rate, c_i->minFeeRate());
    }
    if (fee_rate > c_i->maxFeeRate()) {
        LOGD("processEstimateFee %s %" PRId64 " sat/kvB is above the max fee rate %" PRId64,
             c_i->coinTicker(), fee_rate, c_i->maxFeeRate());
    }
    c_i->setServerFeeRate(response->m_client_id,
                          std::clamp(fee_rate, c_i->minFeeRate(), c_i->maxFeeRate()), getTime());
    LOGD("processEstimateFee %s %" PRId64 " sat/kvB", c_i->coinTicker(), c_i->m_est_fee_rate);
    return 0;
}

int BSXModule::processEstimateLowFee(std::shared_ptr<ElectrumResponse> response)
{
    auto c_i = ci(response->m_coin_type);
    if (!c_i) {
        LOGE("processEstimateLowFee: Unknown coin type %d", response->m_coin_type);
        return 1;
    }
    const auto &jdata = response->m_jdata;
    if (!jdata.contains("result") || !jdata["result"].is_number()) {
        LOGW("processEstimateLowFee: Malformed json response.");
        return 1;
    }
    const double estimate = jdata["result"].get<double>();
    if (estimate <= 0.0 || estimate > 1.0) {
        return 0;
    }
    const int64_t fee_rate = static_cast<int64_t>(std::llround(estimate * c_i->Coin()));
    c_i->setServerLowFeeRate(response->m_client_id,
                             std::clamp(fee_rate, c_i->minFeeRate(), c_i->maxFeeRate()), getTime());
    LOGD("processEstimateLowFee %s %" PRId64 " sat/kvB", c_i->coinTicker(),
         c_i->m_est_low_fee_rate);
    return 0;
}

int BSXModule::processRelayFee(std::shared_ptr<ElectrumResponse> response)
{
    auto c_i = ci(response->m_coin_type);
    if (!c_i) {
        LOGE("processRelayFee: Unknown coin type %d", response->m_coin_type);
        return 1;
    }
    const auto &jdata = response->m_jdata;
    if (!jdata.contains("result") || !jdata["result"].is_number()) {
        LOGW("processRelayFee: Malformed json response.");
        return 1;
    }
    double relay_fee = jdata["result"].get<double>();
    if (relay_fee <= 0.0 || relay_fee > 1.0) {
        return 0;
    }
    // A relay fee is a floor, used only while no server has an estimate
    c_i->dropStaleFeeRates(getTime());
    if (!c_i->m_server_fee_rates.empty()) {
        return 0;
    }
    c_i->m_est_fee_rate = std::clamp(static_cast<int64_t>(std::llround(relay_fee * c_i->Coin())),
                                     c_i->minFeeRate(), c_i->maxFeeRate());
    c_i->m_est_fee_rate_at = getTime();
    c_i->m_est_fee_rate_from_relay = true;
    LOGD("processRelayFee %s %" PRId64 " sat/kvB", c_i->coinTicker(), c_i->m_est_fee_rate);
    return 0;
}

int BSXModule::processElectrumResponse(std::shared_ptr<ElectrumResponse> response)
{
    BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);

    switch (response->m_request.m_message_type) {
        case ElectrumMessageTypes::LIST_UNSPENT:
            return processListUnspent(response);
        case ElectrumMessageTypes::GET_TRANSACTION:
            return processGetTransaction(response);
        case ElectrumMessageTypes::BROADCAST_TRANSACTION:
            return processBroadcastTx(response);
        case ElectrumMessageTypes::GET_BLOCK_HEADERS:
            return processBlockHeaders(response);
        case ElectrumMessageTypes::GET_STAKE_PROOFS:
            return processStakeProofs(response);
        case ElectrumMessageTypes::GET_BLOCK_HEADER:
            return processElectrumBlockHeader(response);
        case ElectrumMessageTypes::GET_HISTORY:
            return processGetHistory(response);
        case ElectrumMessageTypes::SUBSCRIBE_HEADERS:
            return processChainTip(response);
        case ElectrumMessageTypes::CHECK_ANCHOR:
            return processAnchorHeader(response);
        case ElectrumMessageTypes::CHECK_COMMITMENT:
            return processCommitmentReply(response);
        case ElectrumMessageTypes::GET_MERKLE_PATH:
            return processTxMerklePath(response);
        case ElectrumMessageTypes::ESTIMATE_FEE:
            return processEstimateFee(response);
        case ElectrumMessageTypes::ESTIMATE_LOW_FEE:
            return processEstimateLowFee(response);
        case ElectrumMessageTypes::RELAY_FEE:
            return processRelayFee(response);
        case ElectrumMessageTypes::DEPOSIT_TX:
            return processDepositTx(response);
        case ElectrumMessageTypes::DEPOSIT_PROOF:
            return processDepositProof(response);
        case ElectrumMessageTypes::DEPOSIT_HISTORY:
            return processDepositHistory(response);
        case ElectrumMessageTypes::DEPOSIT_SCAN_TX:
            return processDepositScanTx(response);
        case ElectrumMessageTypes::DEPOSIT_SCAN_UNSPENT:
            return processDepositScanUnspent(response);
        case ElectrumMessageTypes::RECOVERY_INPUT_TX:
            return processRecoveryInputTx(response);
        case ElectrumMessageTypes::RECOVERY_HEADER:
            return processRecoveryHeader(response);
        case ElectrumMessageTypes::RECOVERY_HEADERS:
            return processRecoveryHeaders(response);
        case ElectrumMessageTypes::RECOVERY_LOCK_B_HISTORY:
            return processRecoveryLockBHistory(response);
        case ElectrumMessageTypes::WALLET_STATUS:
            return processWalletStatus(response);
        case ElectrumMessageTypes::WALLET_HISTORY:
            return processWalletHistory(response);
        case ElectrumMessageTypes::WALLET_TX:
            return processWalletTx(response);
        case ElectrumMessageTypes::WALLET_PROOF:
            return processWalletProof(response);
        default:
            LOGW("Unknown electrum response type %d", (int)response->m_request.m_message_type);
            return 1;
    }

    return 0;
}

int BSXModule::swapLockATxConfirmed(const SwapTx &stx)
{
    const auto &swap_id = stx.m_swap_id;
    LOGI("swapLockATxConfirmed %s", hex_str(swap_id).c_str());
    if (!isDBOpen()) {
        LOGE("swapLockATxConfirmed DB not open");
        return 1;
    }
    SwapInfo swap_info;
    int rv = loadSwapInfo(swap_info, swap_id);
    if (0 != rv) {
        LOGE("loadSwapInfo failed.");
        return 1;
    }

    if (stx.m_txout_value != swap_info.m_amount_from) {
        // Should not be possible as the tx is pre-verified
        LOGE("swapLockATxConfirmed: LockTXA %s, has incorrect value %" PRId64 " for "
             "swap %s.",
             hex_str(stx.m_txid).c_str(), stx.m_txout_value, hex_str(swap_id).c_str());
        reportSwapError(swap_id, "LockTXA, has incorrect value", "");
        return 1;
    }

    auto ci_from = ci(swap_info.m_coin_from);

    // Check that the AL tx ids match
    auto tx = ci_from->getTransaction();
    rv = tx->from_bytes(swap_info.m_lock_tx_a.data(), swap_info.m_lock_tx_a.size());
    if (rv <= 0) {
        LOGE("Failed to load tx.");
        return 1;
    }
    unsigned char buf[32];
    rv = tx->getTxid(buf);
    if (rv != 0) {
        LOGE("swapLockATxConfirmed: Could not get LockTXA txid for swap %s.",
             hex_str(swap_id).c_str());
        return 1;
    }
    if (stx.m_txid.size() != 32 || memcmp(stx.m_txid.data(), buf, 32) != 0) {
        LOGE("swapLockATxConfirmed: Unexpected LockTXA txid have %s, expect %s "
             "for swap %s.",
             hex_str(stx.m_txid).c_str(), hex_str(buf, 32).c_str(), hex_str(swap_id).c_str());
        return 1;
    }

    switch (swap_info.m_state) {
        case SwapStates::ACCEPTED:
        case SwapStates::NOSCRIPT_COIN_LOCKED:
            break;
        case SwapStates::SENT:
        case SwapStates::RECEIVING:
        case SwapStates::RECEIVED:
        case SwapStates::RECEIVING_ACC:
        case SwapStates::AWAITING_LOCK_SIGS: {
            // tx info may be received out of order
            std::string str_error = strprintf("Invalid swap state to confirm lock tx a: %s",
                                              SwapStates::to_str(swap_info.m_state));
            logEvent(swap_info.m_swap_id, EventLogTypes::WARNING, str_error);
            return 1;
        }
        default:
            LOGD("swapLockATxConfirmed: swap %s is past lock tx a, %s", hex_str(swap_id).c_str(),
                 SwapStates::to_str(swap_info.m_state));
            return 1;
    }

    if (swap_info.m_state == SwapStates::ACCEPTED) {
        setSwapState(swap_info, SwapStates::SCRIPT_COIN_LOCKED);
    }

    // Held by a recovery: the server released, so lock tx b was sent and confirmed
    if (swap_info.m_participating && !swap_info.m_lock_tx_spend_a_otves_l.empty()) {
        return releaseSwapLockA(swap_info);
    }
    if (swap_info.m_participating) {
        Action new_action = initSwapAction(swap_id, ActionTypes::SEND_LOCK_TXB);
        int64_t rowid;
        rv = saveAction(rowid, new_action);
        if (0 != rv) {
            LOGE("saveAction failed.");
            reportSwapError(swap_id, "saveAction failed", "");
            return 1;
        }
    }

    return 0;
}

int BSXModule::swapLockBTxConfirmed(const SwapTx &stx)
{
    const auto &swap_id = stx.m_swap_id;
    LOGI("swapLockBTxConfirmed %s", hex_str(swap_id).c_str());
    if (!isDBOpen()) {
        LOGE("setSwapError DB not open");
        return 1;
    }
    SwapInfo swap_info;
    int rv = loadSwapInfo(swap_info, swap_id);
    if (0 != rv) {
        LOGE("loadSwapInfo failed.");
        return 1;
    }
    if (stx.m_txout_value != swap_info.m_amount_to) {
        LOGE("swapLockBTxConfirmed: LockTXB %s, has incorrect value %" PRId64 " for "
             "swap %s.",
             hex_str(stx.m_txid).c_str(), stx.m_txout_value, hex_str(swap_id).c_str());
        return 1;
    }

    StateData state_info;
    rv = getStateInfo(state_info, swap_info.m_state);
    if (0 != rv) {
        LOGE("getStateInfo failed.");
        return 1;
    }
    if (state_info.m_swap_ended) {
        LOGW("Invalid swap state %s, to go to %s", SwapStates::to_str(swap_info.m_state),
             SwapStates::to_str(SwapStates::NOSCRIPT_COIN_LOCKED));
        return 1;
    }
    switch (swap_info.m_state) {
        case SwapStates::SCRIPT_COIN_LOCK_RELEASED:
        case SwapStates::SCRIPT_COIN_LOCK_REDEEMED:
        case SwapStates::NOSCRIPT_COIN_LOCK_RELEASED:
        case SwapStates::NOSCRIPT_TX_REDEEMED:
            LOGD("swapLockBTxConfirmed: swap %s is past lock tx b, %s", hex_str(swap_id).c_str(),
                 SwapStates::to_str(swap_info.m_state));
            return 0;
        default:
            break;
    }
    if (lockARefundStarted(swap_id)) {
        LOGW("swapLockBTxConfirmed: Chain A lock refund tx already exists for swap %s",
             hex_str(swap_id).c_str());
        return 0;
    }

    setSwapState(swap_info, SwapStates::NOSCRIPT_COIN_LOCKED);

    if (swap_info.m_participating && !swap_info.m_lock_tx_spend_a_otves_l.empty()) {
        return releaseSwapLockA(swap_info);
    }
    if (swap_info.m_initiating) {
        Action new_action = initSwapAction(swap_id, ActionTypes::SEND_LOCK_TXA_RELEASE);
        int64_t rowid;
        rv = saveAction(rowid, new_action);
        if (0 != rv) {
            LOGE("saveAction failed.");
            reportSwapError(swap_id, "saveAction failed", "");
            return 1;
        }
    }
    return 0;
}

int BSXModule::swapLockASpendTxSeen(const SwapTx &stx)
{
    const auto &swap_id = stx.m_swap_id;
    LOGI("swapLockASpendTxSeen %s", hex_str(swap_id).c_str());

    auto tx_ci = ci(stx.m_coin_type);

    SwapInfo swap_info;
    openDB();
    int rv = loadSwapInfo(swap_info, swap_id);
    if (0 != rv) {
        LOGE("loadSwapInfo failed.");
        closeDB();
        return 1;
    }

    if (!swap_info.m_initiating) {
        closeDB();
        return 1;
    }

    std::vector<unsigned char> extracted_sig;
    std::string str_error;
    // Extract the leader's signature
    rv = tx_ci->extractTxSig(extracted_sig, 1, stx.m_tx_data, str_error);
    if (rv != 0) {
        reportSwapError(swap_id, "Failed to extract lock tx a spend sig", str_error);
        closeDB();
        return ReturnTypes::RETRY;
    }
    if (extracted_sig.empty()) {
        reportSwapError(swap_id, "Empty lock tx a spend sig", str_error);
        closeDB();
        return ReturnTypes::RETRY;
    }
    // Remove the hash_type byte
    extracted_sig.pop_back();

    secure_bytes kbsf;
    if (swap_info.m_Kbf_a.size() != 33) {
        reportSwapError(swap_id, "Invalid Kbf size", str_error);
        closeDB();
        return 1;
    }
    rv = tx_ci->recoverEncKey(kbsf, swap_info.m_lock_tx_spend_a_otves_l, extracted_sig,
                              swap_info.m_Kbf_a.data());
    if (rv != 0) {
        reportSwapError(swap_id, "Failed to recover kbsf from extracted sig", str_error);
        closeDB();
        return ReturnTypes::RETRY;
    }

    Savepoint step(*this, "swap_step");
    if (!step.isOpen()) {
        LOGE("swapLockASpendTxSeen: savepoint failed.");
        closeDB();
        return 1;
    }
    std::vector<unsigned char> kbsf_sealed;
    rv = sealSwapKey(kbsf_sealed, kbsf, swap_id, KeyTypes::KBSF);
    if (0 == rv) {
        rv = saveSwapKey(kbsf_sealed, swap_id, KeyTypes::KBSF);
    }
    if (0 != rv) {
        LOGE("saveSwapKey failed: %s", hex_str(swap_id).c_str());
        closeDB();
        return 1;
    }

    rv = setSwapState(swap_info, SwapStates::NOSCRIPT_COIN_LOCK_RELEASED,
                      /* sync_db */ true);
    if (0 != rv) {
        LOGE("setSwapState failed: %s", hex_str(swap_info.m_swap_id).c_str());
        closeDB();
        return 1;
    }

    Action new_action = initSwapAction(swap_id, ActionTypes::SEND_LOCK_TXB_SPEND_TX);
    int64_t rowid;
    rv = saveAction(rowid, new_action);
    if (0 != rv) {
        step.rollback();
        LOGE("saveAction failed.");
        reportSwapError(swap_id, "saveAction failed", "");
        closeDB();
        return 1;
    }
    if (0 != step.release()) {
        LOGE("swapLockASpendTxSeen: release failed.");
        closeDB();
        return 1;
    }

    closeDB();
    return 0;
}

int BSXModule::swapLockASpendTxConfirmed(const SwapTx &stx)
{
    assert(isDBOpen());
    const auto &swap_id = stx.m_swap_id;
    LOGI("swapLockASpendTxConfirmed %s", hex_str(swap_id).c_str());
    SwapInfo swap_info;
    int rv = loadSwapInfo(swap_info, swap_id);
    if (0 != rv) {
        LOGE("loadSwapInfo failed.");
        return 1;
    }

    if (swap_info.m_initiating) {
        return 1;
    }

    rv = setSwapState(swap_info, SwapStates::COMPLETED, /* sync_db */ true);
    if (0 != rv) {
        LOGE("setSwapState failed: %s", hex_str(swap_id).c_str());
        return 1;
    }

    Action new_action = initSwapAction(swap_id, ActionTypes::DEACTIVATE_SWAP);
    int64_t rowid;
    rv = saveAction(rowid, new_action);
    if (0 != rv) {
        LOGE("saveAction failed.");
        return 1;
    }

    return 0;
}

int BSXModule::swapLockARefundTxConfirmed(const SwapTx &stx)
{
    assert(isDBOpen());
    const auto &swap_id = stx.m_swap_id;
    LOGI("swapLockARefundTxConfirmed %s", hex_str(swap_id).c_str());
    auto tx_ci = ci(stx.m_coin_type);

    SwapInfo swap_info;
    std::vector<std::string> fields = {"state",      "created_at",       "coin_from",
                                       "initiating", "lock_refund_tx_a", "lock_refund_spend_tx_a",
                                       "lock_type",  "lock_time_1",      "lock_time_2"};
    int rv = loadSwapInfo(swap_info, swap_id, &fields);
    if (0 != rv) {
        LOGE("loadSwapInfo failed.");
        return 1;
    }

    if (swap_info.m_state < SwapStates::SCRIPT_COIN_LOCK_PREREFUND) {
        setSwapState(swap_id, SwapStates::SCRIPT_COIN_LOCK_PREREFUND);
    }

    if (swap_info.m_initiating) {
        Action new_action = initSwapAction(swap_id, ActionTypes::SEND_LOCK_TXA_REFUND_SPEND_TX);

        int64_t rowid;
        rv = saveAction(rowid, new_action);
        if (0 != rv) {
            LOGE("saveAction failed.");
            return 1;
        }

        // The follower may take this output instead once its timelock matures,
        // with a tx we cannot name in advance - it signs it itself.  So watch the
        // output rather than a txid, and read the spender out of its history.
        auto ci_from = ci(swap_info.m_coin_from);
        auto tx_refund = ci_from->getTransaction();
        int refund_n{-1};
        if (tx_refund->from_bytes(swap_info.m_lock_refund_tx_a.data(),
                                  swap_info.m_lock_refund_tx_a.size()) < 1 ||
            0 != ci_from->findTxSpendableOutput(refund_n, swap_info.m_lock_refund_tx_a)) {
            LOGE("Could not read the lock a refund tx output to watch it.");
        } else {
            WatchedScript ws;
            ws.m_coin_type = swap_info.m_coin_from;
            ws.m_tx_type = TxTypes::A_LOCK_REFUND_SWIPE;
            ws.m_expect_value = tx_refund->m_vout[refund_n]->value();
            ws.m_swap_id = swap_id;
            ws.m_script = *tx_refund->m_vout[refund_n]->script();
            addWatchedScript(ws);
        }
    } else {
        WatchedTxn wtx;
        wtx.m_coin_type = swap_info.m_coin_from;
        wtx.m_swap_id = swap_id;
        auto ci_from = ci(swap_info.m_coin_from);

        wtx.m_tx_type = TxTypes::A_LOCK_REFUND_SPEND;
        if (0 != ci_from->getTxid(wtx.m_txid, swap_info.m_lock_refund_spend_tx_a)) {
            LOGE("Get a lock refund spend txid failed.");
        } else {
            addWatchedTransaction(wtx);
        }

        SwapTx stx_lock_a_refund;
        std::vector<FilterData> filters;
        filters = {FilterData("swap_id", swap_id),
                   FilterData("tx_type", int(TxTypes::A_LOCK_REFUND))};
        if (0 != loadSwapTx(stx_lock_a_refund, filters)) {
            LOGW("Load lock a refund tx failed.");
        }

        std::string str_error;
        uint32_t lock_sequence, lock_sequence_2;
        int lock_value{0}, lock_value_2{0};

        int rv = ci_from->getExpectedSequence(lock_sequence, swap_info.m_lock_type,
                                              swap_info.m_lock_time_1, str_error);
        if (rv != 0) {
            LOGE("getExpectedSequence failed %s", str_error.c_str());
            return 1;
        }
        ci_from->decodeSequence(lock_value, lock_sequence);

        rv = ci_from->getExpectedSequence(lock_sequence_2, swap_info.m_lock_type,
                                          swap_info.m_lock_time_2, str_error);
        if (rv != 0) {
            LOGE("getExpectedSequence 2 failed %s", str_error.c_str());
            return 1;
        }
        ci_from->decodeSequence(lock_value_2, lock_sequence_2);
        Action new_action = initSwapAction(swap_id, ActionTypes::SEND_LOCK_TXA_REFUND_SWIPE_TX);
        if (swap_info.m_lock_type == TxLockTypes::SEQUENCE_LOCK_TIME) {
            if (stx_lock_a_refund.m_block_time) {
                new_action.m_trigger_at = stx_lock_a_refund.m_block_time + lock_value_2;
            } else {
                new_action.m_trigger_at = swap_info.m_created_at + lock_value + lock_value_2;
            }
        }
        int64_t rowid;
        rv = saveAction(rowid, new_action);
        if (0 != rv) {
            LOGE("saveAction failed.");
            return 1;
        }
    }
    return 0;
}

// A recovered swap's lock tx b may be the previous app's, which left no row here
int BSXModule::lockBNeverBuilt(bool &never_built, const SwapId &swap_id)
{
    never_built = false;
    SwapTx lock_b_tx;
    const int rv = loadSwapTx(
        lock_b_tx, {FilterData("swap_id", swap_id), FilterData("tx_type", int(TxTypes::B_LOCK))});
    if (rv == 0 && lock_b_tx.m_state >= TxStates::PUBLISHING) {
        return 0;
    }
    if (rv != 0 && rv != 2) {
        return 1;
    }
    int64_t recovered{0};
    if (0 != countEvents(recovered, {FilterData("swap_id", swap_id),
                                     FilterData("event_type", EventLogTypes::SWAP_RECOVERED)})) {
        return 1;
    }
    never_built = recovered == 0;
    return 0;
}

int BSXModule::swapLockARefundSpendTxSeen(const SwapTx &stx)
{
    const auto &swap_id = stx.m_swap_id;
    LOGI("swapLockARefundSpendTxSeen %s", hex_str(swap_id).c_str());

    openDB();
    SwapInfo swap_info;
    int rv = loadSwapInfo(swap_info, swap_id);
    if (0 != rv) {
        LOGE("loadSwapInfo failed.");
        closeDB();
        return 1;
    }
    if (!swap_info.m_participating) {
        closeDB();
        return 0;
    }
    bool never_built{false};
    if (0 == lockBNeverBuilt(never_built, swap_id) && never_built) {
        // Nothing of ours to refund: the confirmed refund spend ends the swap
        closeDB();
        return 0;
    }
    auto ci_from = ci(swap_info.m_coin_from);
    auto ci_to = ci(swap_info.m_coin_to);

    std::vector<unsigned char> extracted_sig;
    std::string str_error;
    // Extract the follower's decrypted signature and use it to recover the leader's privatekey
    rv = ci_from->extractTxSig(extracted_sig, 2, stx.m_tx_data, str_error);
    if (rv != 0) {
        reportSwapError(swap_id, "Failed to extract lock a refund spend tx spend sig", str_error);
        closeDB();
        return ReturnTypes::RETRY;
    }
    if (extracted_sig.empty()) {
        reportSwapError(swap_id, "Empty lock a refund spend tx spend sig", str_error);
        closeDB();
        return ReturnTypes::RETRY;
    }
    // Remove the hash_type byte
    extracted_sig.pop_back();

    secure_bytes kbsl;
    if (swap_info.m_Kbl_a.size() != 33) {
        reportSwapError(swap_id, "Invalid Kbl size", str_error);
        closeDB();
        return 1;
    }
    rv = ci_from->recoverEncKey(kbsl, swap_info.m_lock_tx_refund_spend_a_otves_f, extracted_sig,
                                swap_info.m_Kbl_a.data());
    if (rv != 0) {
        reportSwapError(swap_id, "Failed to recover kbsl from extracted sig", str_error);
        closeDB();
        return ReturnTypes::RETRY;
    }
    if (ci_to->viewKeyChain()) {
        rv = queueViewKeyRefund(swap_id, kbsl);
        closeDB();
        return rv;
    }

    SwapTx lock_b_tx, lock_b_refund_tx;
    std::vector<FilterData> filters = {FilterData("swap_id", swap_id),
                                       FilterData("tx_type", int(TxTypes::B_LOCK))};
    if (0 != loadSwapTx(lock_b_tx, filters)) {
        // Don't end the swap
        str_error = "Failed to load swap lock b tx";
        logEvent(swap_info.m_swap_id, EventLogTypes::WARNING, str_error);
        closeDB();
        return 1;
    }
    secure_bytes kbsf;
    if (0 != getKbsf(kbsf, swap_info)) {
        reportSwapError(swap_id, "Failed to load kbsf signing key", str_error);
        closeDB();
        return 1;
    }
    const std::vector<std::span<const unsigned char>> vkeys = {kbsl, kbsf};

    rv = ci_to->createBLockSpendTx(lock_b_refund_tx, swap_info, lock_b_tx, vkeys, str_error,
                                   /* refund */ true);
    if (rv != 0) {
        reportSwapError(swap_id, "createBLockSpendTx Failed", str_error);
        closeDB();
        return 1;
    }

    Savepoint step(*this, "swap_step");
    if (!step.isOpen()) {
        LOGE("swapLockARefundSpendTxSeen: savepoint failed.");
        closeDB();
        return 1;
    }
    int64_t rowid;
    if (0 != saveSwapTx(rowid, lock_b_refund_tx)) {
        step.rollback();
        reportSwapError(swap_id, "Failed to save lock tx b refund tx to db", str_error);
        closeDB();
        return 1;
    }

    Action new_action = initSwapAction(swap_id, ActionTypes::SEND_LOCK_TXB_REFUND_TX);
    rv = saveAction(rowid, new_action);
    if (0 != rv) {
        step.rollback();
        LOGE("saveAction failed.");
        reportSwapError(swap_id, "saveAction failed", "");
        closeDB();
        return 1;
    }
    if (0 != step.release()) {
        LOGE("swapLockARefundSpendTxSeen: release failed.");
        closeDB();
        return 1;
    }

    closeDB();
    return 0;
}

int BSXModule::swapLockARefundSpendTxConfirmed(const SwapTx &stx)
{
    const auto &swap_id = stx.m_swap_id;
    LOGI("swapLockARefundSpendTxConfirmed %s", hex_str(swap_id).c_str());

    SwapInfo swap_info;
    std::vector<std::string> fields = {"state", "initiating", "participating"};
    int rv = loadSwapInfo(swap_info, swap_id, &fields);
    if (0 != rv) {
        LOGE("loadSwapInfo failed.");
        return 1;
    }

    int end_state{0};
    if (swap_info.m_initiating) {
        end_state = SwapStates::FAILED_REFUNDED;
    } else if (swap_info.m_participating) {
        bool never_built{false};
        if (0 != lockBNeverBuilt(never_built, swap_id)) {
            LOGE("lockBNeverBuilt failed.");
            return 1;
        }
        if (never_built) {
            end_state = SwapStates::FAILED_NOTHING_TO_RECOVER;
        }
    }

    if (end_state != 0) {
        setSwapState(swap_id, end_state);
        Action new_action = initSwapAction(swap_id, ActionTypes::DEACTIVATE_SWAP);
        int64_t rowid;
        int rv = saveAction(rowid, new_action);
        if (0 != rv) {
            LOGE("saveAction failed.");
            return 1;
        }
    }

    return 0;
}

int BSXModule::swapLockARefundSwipeTxConfirmed(const SwapTx &stx)
{
    const auto &swap_id = stx.m_swap_id;
    LOGI("swapLockARefundSwipeTxConfirmed %s", hex_str(swap_id).c_str());

    SwapInfo swipe_swap_info;
    if (0 == loadSwapInfo(swipe_swap_info, swap_id) && swipe_swap_info.m_participating) {
        // We swiped.  The swipe can no longer be replaced now it has confirmed,
        // so the keyshare is safe to publish; it goes in a tx of its own, which
        // spends the key the swipe paid and forwards the coin to the host.
        auto swipe_ci = ci(swipe_swap_info.m_coin_from);
        if (m_settings.m_altruistic && swipe_ci && swipe_ci->canSendMercyTx()) {
            setSwapState(swap_id, SwapStates::FAILED_SWIPED_SENDING_MERCY);
            Action mercy_action = initSwapAction(swap_id, ActionTypes::SEND_MERCY_TX);
            int64_t mercy_rowid;
            if (0 != saveAction(mercy_rowid, mercy_action)) {
                LOGE("saveAction failed.");
                return 1;
            }
            return 0;
        }
    }

    // We were swiped.  The keyshare, if the swiper sends one, arrives in a tx of
    // its own spending the swipe payout, so watch that output for a spender we
    // cannot name in advance.
    auto swipe_ci_from = ci(swipe_swap_info.m_coin_from);
    if (!swipe_swap_info.m_participating && swipe_ci_from && swipe_ci_from->canSendMercyTx()) {
        std::vector<int> watch_vouts;
        if (0 == swipe_ci_from->getMercyWatchVouts(watch_vouts, stx.m_tx_data)) {
            bool watching{false};
            for (const int vout_n : watch_vouts) {
                std::vector<unsigned char> payout_script;
                int64_t payout_value{0};
                if (0 != swipe_ci_from->getTxOutput(payout_script, payout_value, stx.m_tx_data,
                                                    vout_n)) {
                    continue;
                }
                WatchedScript ws;
                ws.m_coin_type = swipe_swap_info.m_coin_from;
                ws.m_tx_type = TxTypes::MERCY;
                ws.m_expect_value = payout_value;
                ws.m_swap_id = swap_id;
                ws.m_script = payout_script;
                addWatchedScript(ws);
                watching = true;
            }
            if (watching) {
                return 0;
            }
        }
    }

    // Nothing can arrive, so don't hold the swap open waiting for it.
    setSwapState(swap_id, SwapStates::FAILED_SWIPED);
    Action new_action = initSwapAction(swap_id, ActionTypes::DEACTIVATE_SWAP);
    int64_t rowid;
    if (0 != saveAction(rowid, new_action)) {
        LOGE("saveAction failed.");
        return 1;
    }

    return 0;
}

/**
 * Our own mercy tx confirmed, so the keyshare is handed over and the swap ends.
 *
 * The swiper never reads it back: it built the tx and has nothing to recover.
 * The victim acts at seen instead, so its confirmation only clears the watch.
 */
int BSXModule::swapMercyTxSent(const SwapTx &stx)
{
    const auto &swap_id = stx.m_swap_id;
    LOGI("swapMercyTxSent %s", hex_str(swap_id).c_str());

    SwapInfo swap_info;
    std::vector<std::string> fields = {"participating"};
    if (0 != loadSwapInfo(swap_info, swap_id, &fields)) {
        LOGE("loadSwapInfo failed.");
        return 1;
    }
    if (!swap_info.m_participating) {
        return 0;
    }

    setSwapState(swap_id, SwapStates::FAILED_SWIPED);
    Action new_action = initSwapAction(swap_id, ActionTypes::DEACTIVATE_SWAP);
    int64_t rowid;
    if (0 != saveAction(rowid, new_action)) {
        LOGE("saveAction failed.");
        return 1;
    }
    return 0;
}

/**
 * The mercy tx spending the swipe payout was seen, so its keyshare can be used.
 */
int BSXModule::swapTxFirstSeen(int tx_type, const SwapTx &swap_tx)
{
    switch (tx_type) {
        case TxTypes::A_LOCK_SPEND:
            return swapLockASpendTxSeen(swap_tx);
        case TxTypes::A_LOCK_REFUND_SPEND:
            return swapLockARefundSpendTxSeen(swap_tx);
        case TxTypes::MERCY:
            return swapMercyTxSeen(swap_tx);
        default:
            return 0;
    }
}

int BSXModule::swapMercyTxSeen(const SwapTx &stx)
{
    const auto &swap_id = stx.m_swap_id;
    LOGI("swapMercyTxSeen %s", hex_str(swap_id).c_str());

    // Reached from the seen dispatch, which has already closed the db
    openDB();
    const int recover_rv = recoverSwapLockBFromMercy(stx);
    if (0 == recover_rv) {
        // Chain b is being recovered.
        setSwapState(swap_id, SwapStates::FAILED_SWIPED_USING_MERCY);
        logEvent(swap_id, EventLogTypes::MERCY_TX_FOUND);
        closeDB();
        return 0;
    }
    if (2 == recover_rv) {
        setSwapState(swap_id, SwapStates::FAILED_SWIPED_MERCY_UNUSED);
        logEvent(swap_id, EventLogTypes::MERCY_TX_UNUSABLE);
    } else {
        setSwapState(swap_id, SwapStates::FAILED_SWIPED);
    }

    Action new_action = initSwapAction(swap_id, ActionTypes::DEACTIVATE_SWAP);
    int64_t rowid;
    if (0 != saveAction(rowid, new_action)) {
        LOGE("saveAction failed.");
        closeDB();
        return 1;
    }

    closeDB();
    return 0;
}

/**
 * Spend the chain b lock with the keyshare a swipe published.
 *
 * The swiper took chain a and handed back the secret for chain b, so the two
 * shares can be combined here the way swapLockARefundSpendTxSeen does for the
 * other side.  Only the leader can use it: the share published is the follower's.
 *
 * @return 0 when a chain b refund was built and queued
 */
int BSXModule::recoverSwapLockBFromMercy(const SwapTx &stx)
{
    const auto &swap_id = stx.m_swap_id;
    std::string str_error;

    SwapInfo swap_info;
    if (0 != loadSwapInfo(swap_info, swap_id)) {
        LOGE("recoverSwapLockBFromMercy: loadSwapInfo failed.");
        return 2;
    }
    if (!swap_info.m_initiating) {
        return 1;
    }
    auto ci_to = ci(swap_info.m_coin_to);
    auto ci_from = ci(swap_info.m_coin_from);

    std::vector<unsigned char> kbsf;
    if (stx.m_tx_data.empty() || 0 != ci_from->getMercyKeyshare(kbsf, stx.m_tx_data)) {
        LOGI("No mercy keyshare in the swipe payout spend for swap %s.", hex_str(swap_id).c_str());
        return 1;
    }
    // It is the counterparty's key or it is nothing: a swiper is free to publish
    // whatever it likes.
    std::vector<unsigned char> pubkey;
    if (0 != ci_to->getPubkey(pubkey, kbsf) || pubkey != swap_info.m_Kbf) {
        LOGW("Mercy keyshare does not match Kbf for swap %s.", hex_str(swap_id).c_str());
        return 2;
    }

    SwapTx lock_b_tx, lock_b_refund_tx;
    std::vector<FilterData> filters = {FilterData("swap_id", swap_id),
                                       FilterData("tx_type", int(TxTypes::B_LOCK))};
    if (0 != loadSwapTx(lock_b_tx, filters)) {
        LOGW("recoverSwapLockBFromMercy: no lock b tx for swap %s.", hex_str(swap_id).c_str());
        return 2;
    }

    if (ci_to->viewKeyChain()) {
        Savepoint step(*this, "swap_step");
        std::vector<unsigned char> kbsf_sealed;
        if (!step.isOpen() || 0 != sealSwapKey(kbsf_sealed, kbsf, swap_id, KeyTypes::KBSF) ||
            0 != saveSwapKey(kbsf_sealed, swap_id, KeyTypes::KBSF)) {
            LOGE("recoverSwapLockBFromMercy: saving kbsf failed.");
            return 2;
        }
        int64_t rowid;
        Action new_action = initSwapAction(swap_id, ActionTypes::SEND_LOCK_TXB_REFUND_TX);
        if (0 != saveAction(rowid, new_action) || 0 != step.release()) {
            LOGE("recoverSwapLockBFromMercy: saveAction failed.");
            return 2;
        }
        LOGI("Recovering chain b from the mercy output for swap %s.", hex_str(swap_id).c_str());
        return 0;
    }

    std::vector<unsigned char> key_id_bl(20);
    secure_bytes kbsl;
    if (swap_info.m_Kbl.size() != 33 ||
        0 != get_pubkeyid(key_id_bl.data(), swap_info.m_Kbl.data()) ||
        0 != getSigningKey(kbsl, swap_info.m_coin_to, key_id_bl)) {
        LOGE("recoverSwapLockBFromMercy: failed to load kbsl signing key.");
        return 2;
    }
    const std::vector<std::span<const unsigned char>> vkeys = {kbsl, kbsf};

    if (0 != ci_to->createBLockSpendTx(lock_b_refund_tx, swap_info, lock_b_tx, vkeys, str_error,
                                       /* refund */ true)) {
        LOGE("recoverSwapLockBFromMercy: createBLockSpendTx failed: %s", str_error.c_str());
        return 2;
    }

    Savepoint step(*this, "swap_step");
    if (!step.isOpen()) {
        LOGE("recoverSwapLockBFromMercy: savepoint failed.");
        return 2;
    }
    int64_t rowid;
    if (0 != saveSwapTx(rowid, lock_b_refund_tx)) {
        LOGE("recoverSwapLockBFromMercy: saveSwapTx failed.");
        return 2;
    }
    Action new_action = initSwapAction(swap_id, ActionTypes::SEND_LOCK_TXB_REFUND_TX);
    if (0 != saveAction(rowid, new_action)) {
        LOGE("recoverSwapLockBFromMercy: saveAction failed.");
        return 2;
    }
    if (0 != step.release()) {
        LOGE("recoverSwapLockBFromMercy: release failed.");
        return 2;
    }
    LOGI("Recovering chain b from the mercy output for swap %s.", hex_str(swap_id).c_str());
    return 0;
}

int BSXModule::swapLockBSpendTxConfirmed(const SwapTx &stx)
{
    const auto &swap_id = stx.m_swap_id;
    LOGI("swapLockBSpendTxConfirmed %s", hex_str(swap_id).c_str());
    setSwapState(swap_id, SwapStates::COMPLETED);

    Action new_action = initSwapAction(swap_id, ActionTypes::DEACTIVATE_SWAP);
    int64_t rowid;
    int rv = saveAction(rowid, new_action);
    if (0 != rv) {
        LOGE("saveAction failed.");
        return 1;
    }

    return 0;
}

int BSXModule::swapLockBRefundTxConfirmed(const SwapTx &stx)
{
    const auto &swap_id = stx.m_swap_id;
    LOGI("swapLockBRefundTxConfirmed %s", hex_str(swap_id).c_str());
    auto tx_ci = ci(stx.m_coin_type);

    // A swipe took chain a, so only chain b came back - a different outcome from
    // a refund, where both sides recover.
    SwapInfo swap_info;
    std::vector<std::string> fields = {"state"};
    const bool swiped = 0 == loadSwapInfo(swap_info, swap_id, &fields) &&
                        swap_info.m_state == SwapStates::FAILED_SWIPED_USING_MERCY;
    setSwapState(swap_id,
                 swiped ? SwapStates::FAILED_SWIPED_USED_MERCY : SwapStates::FAILED_REFUNDED);

    Action new_action = initSwapAction(swap_id, ActionTypes::DEACTIVATE_SWAP);
    int64_t rowid;
    int rv = saveAction(rowid, new_action);
    if (0 != rv) {
        LOGE("saveAction failed.");
        return 1;
    }

    return 0;
}

int BSXModule::sendSwapLockARelease(const SwapId &swap_id)
{
    LOGI("sendSwapLockARelease %s", hex_str(swap_id).c_str());
    BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);

    std::string str_error;
    SwapInfo swap_info;
    openDB();
    int rv = loadSwapInfo(swap_info, swap_id);
    if (0 != rv) {
        LOGE("loadSwapInfo failed.");
        closeDB();
        return 1;
    }
    if (swap_info.m_state > SwapStates::SCRIPT_COIN_LOCK_RELEASED) {
        // Queued while the swap was waiting on the release, moved on since
        LOGI("Not sending SwapRelease for swap %s", hex_str(swap_id).c_str());
        closeDB();
        return ReturnTypes::REMOVE;
    }
    if (lockARefundStarted(swap_id)) {
        std::string event_msg = "Chain A lock refund tx already exists";
        LOGW("Not sending SwapRelease for swap %s: %s", hex_str(swap_id).c_str(),
             event_msg.c_str());
        logEvent(swap_id, EventLogTypes::LOCK_RELEASE_ABANDONED_LOCK_CLOSE, event_msg);
        closeDB();
        return ReturnTypes::REMOVE;
    }
    int64_t handed_over{0};
    if (0 !=
        countEvents(handed_over, {FilterData("swap_id", swap_id),
                                  FilterData("event_type", EventLogTypes::REFUND_HANDED_OVER)})) {
        closeDB();
        return ReturnTypes::RETRY;
    }
    if (handed_over > 0) {
        std::string event_msg = "The refund was handed to the server";
        LOGW("Not sending SwapRelease for swap %s: %s", hex_str(swap_id).c_str(),
             event_msg.c_str());
        logEvent(swap_id, EventLogTypes::LOCK_RELEASE_ABANDONED_LOCK_CLOSE, event_msg);
        closeDB();
        return ReturnTypes::REMOVE;
    }
    bool lock_close{false};
    if (0 != lockARefundClose(lock_close, swap_info, m_settings.m_sc_lock_release_min_margin)) {
        LOGW("Can't determine the chain A lock refund timelock for swap %s",
             hex_str(swap_id).c_str());
        closeDB();
        return ReturnTypes::RETRY;
    }
    if (lock_close) {
        LOGE("Not sending SwapRelease for swap %s: refund timelock too close",
             hex_str(swap_id).c_str());
        logEvent(swap_id, EventLogTypes::LOCK_RELEASE_ABANDONED_LOCK_CLOSE);
        closeDB();
        return ReturnTypes::REMOVE;
    }
    rv = lockBFeeError(str_error, swap_info);
    if (rv == 2) {
        LOGW("Not sending SwapRelease for swap %s yet: %s", hex_str(swap_id).c_str(),
             str_error.c_str());
        closeDB();
        return ReturnTypes::RETRY;
    }
    if (rv != 0) {
        LOGE("Not sending SwapRelease for swap %s: %s", hex_str(swap_id).c_str(),
             str_error.c_str());
        logEvent(swap_id, EventLogTypes::LOCK_RELEASE_ABANDONED_MISSING_FEES, str_error);
        closeDB();
        return ReturnTypes::REMOVE;
    }

    npb::SwapRelease sr;
    sr.swap_id = swap_info.m_swap_id;
    sr.lock_tx_a_spend_otves_l = swap_info.m_lock_tx_spend_a_otves_l;

    bool send_message{true};
    if (m_settings.m_debug) {
        if (haveDebugFlag(swap_id, DebugTypes::DROP_SWAP_RELEASE_MSG)) {
            Event new_event = {.m_event_type = EventLogTypes::DEBUG_TWEAK_APPLIED,
                               .m_event_sub_type = DebugTypes::DROP_SWAP_RELEASE_MSG};
            logEvent(swap_id, new_event);
            send_message = false;
        } else if (haveDebugFlag(swap_id, DebugTypes::DELAY_SWAP_RELEASE_MSG)) {
            // Skip the first two send attempts to trigger the resend path
            int64_t num_events{0};
            std::vector<FilterData> filters = {
                FilterData("swap_id", swap_id),
                FilterData("event_type", EventLogTypes::SENT_MESSAGE),
                FilterData("event_sub_type", npb::MessageTypes::GLUE_SWAP_RELEASE)};
            if (0 != countEvents(num_events, filters)) {
                LOGE("countEvents failed.");
            } else if (num_events < 2) {
                Event new_event = {.m_event_type = EventLogTypes::DEBUG_TWEAK_APPLIED,
                                   .m_event_sub_type = DebugTypes::DELAY_SWAP_RELEASE_MSG,
                                   .m_event_msg = strprintf("num_events: %d", num_events)};
                logEvent(swap_id, new_event);
                send_message = false;
            }
        }
    }

    if (send_message) {
        if (0 != sendMessage(sr)) {
            LOGE("sendMessage failed.");
            closeDB();
            return ReturnTypes::RETRY;
        }
    }
    Event new_event = {.m_event_type = EventLogTypes::SENT_MESSAGE,
                       .m_event_sub_type = npb::MessageTypes::GLUE_SWAP_RELEASE};
    logEvent(swap_id, new_event);
    setSwapState(swap_info, SwapStates::SCRIPT_COIN_LOCK_RELEASED);
    closeDB();
    return ReturnTypes::REMOVE;
}

int BSXModule::sendSwapLockATx(Action &action)
{
    const std::vector<unsigned char> &swap_id = action.m_linked_id;
    LOGI("sendSwapLockATx %s", hex_str(swap_id).c_str());
    BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);

    if (0 != openDB()) {
        return ReturnTypes::RETRY;
    }
    SwapTx lock_a_tx;
    std::vector<FilterData> filters = {FilterData("swap_id", swap_id),
                                       FilterData("tx_type", int(TxTypes::A_LOCK))};
    if (0 != loadSwapTx(lock_a_tx, filters) || lock_a_tx.m_tx_data.empty()) {
        LOGE("sendSwapLockATx: Failed to load the signed lock tx a");
        closeDB();
        return ReturnTypes::REMOVE;
    }
    if (lock_a_tx.m_state >= TxStates::IN_MEMPOOL) {
        closeDB();
        return ReturnTypes::REMOVE;
    }
    SwapInfo swap_info;
    std::vector<std::string> swap_fields = {"state", "initiating"};
    if (0 != loadSwapInfo(swap_info, swap_id, &swap_fields) ||
        swap_info.m_state != SwapStates::ACCEPTED || !swap_info.m_initiating) {
        LOGW("sendSwapLockATx: swap %s is not an accepted swap this app leads, lock tx a not sent",
             hex_str(swap_id).c_str());
        closeDB();
        return ReturnTypes::REMOVE;
    }
    if (lock_a_tx.m_state < TxStates::PUBLISHING) {
        std::vector<std::vector<unsigned char>> timed_out;
        if (0 != getAcceptTimeoutIds(timed_out, getTime())) {
            closeDB();
            return ReturnTypes::RETRY;
        }
        if (std::find(timed_out.begin(), timed_out.end(), swap_id) != timed_out.end()) {
            std::string str_error = "Lock tx a not sent: its counterparty no longer waits for it";
            LOGW("sendSwapLockATx: swap %s: %s", hex_str(swap_id).c_str(), str_error.c_str());
            logEvent(swap_id, EventLogTypes::WARNING, str_error);
            closeDB();
            return ReturnTypes::REMOVE;
        }
    }

    // Increase action tries here, to avoid retry event
    action.m_num_tries++;
    action.m_trigger_at += getActionInterval(action.m_action_type);
    std::vector<std::string> fields = {"num_tries", "trigger_at"};
    updateAction(action, &fields);

    if (!canBroadcast(lock_a_tx.m_coin_type)) {
        LOGW("sendSwapLockATx: No connected server for coin %s",
             Coins::to_str(lock_a_tx.m_coin_type));
        closeDB();
        return ReturnTypes::RETRY;
    }
    if (0 != recordPublishing(lock_a_tx)) {
        closeDB();
        return ReturnTypes::RETRY;
    }
    if (0 != broadcastTx(lock_a_tx.m_coin_type, action.m_action_id, lock_a_tx.m_tx_data)) {
        std::string str_error = "Submit transaction failed";
        logEvent(swap_id, EventLogTypes::WARNING, str_error);
    }
    closeDB();
    return ReturnTypes::SUCCESS;
}

int BSXModule::getAcceptTimeoutIds(std::vector<std::vector<unsigned char>> &swap_ids, int64_t now)
{
    return getSwapIdsForAcceptTimeout(
        swap_ids, now, m_settings.m_lock_tx_a_timeout, m_settings.m_lock_tx_a_long_timeout,
        m_settings.m_lock_tx_a_timeout - m_settings.m_lock_tx_a_send_margin);
}

int BSXModule::sendSwapLockASpendTx(Action &action)
{
    const std::vector<unsigned char> &swap_id = action.m_linked_id;
    LOGI("sendSwapLockASpendTx %s", hex_str(swap_id).c_str());
    BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);

    openDB();

    std::string str_error;
    SwapTx lock_a_spend_stx;
    std::vector<FilterData> filters = {FilterData("swap_id", action.m_linked_id),
                                       FilterData("tx_type", int(TxTypes::A_LOCK_SPEND))};
    if (0 != loadSwapTx(lock_a_spend_stx, filters)) {
        LOGE("sendSwapLockASpendTx: Failed to load swap lock a spend tx");
        closeDB();
        return 1;
    }
    if (lock_a_spend_stx.m_state == TxStates::CONFIRMED) {
        closeDB();
        return ReturnTypes::REMOVE;
    }
    if (lock_a_spend_stx.m_state == TxStates::CREATED) {
        SwapInfo swap_info;
        std::vector<std::string> fields = {"coin_from", "lock_type", "lock_time_1"};
        if (0 != loadSwapInfo(swap_info, swap_id, &fields)) {
            LOGE("sendSwapLockASpendTx: loadSwapInfo failed");
            closeDB();
            return 1;
        }
        if (lockARefundStarted(swap_id)) {
            std::string event_msg = "Chain A lock refund tx already exists";
            LOGW("Not publishing the lock spend tx for swap %s: %s", hex_str(swap_id).c_str(),
                 event_msg.c_str());
            logEvent(swap_id, EventLogTypes::LOCK_SPEND_ABANDONED_LOCK_CLOSE, event_msg);
            closeDB();
            return ReturnTypes::REMOVE;
        }
        bool lock_close{false};
        if (0 != lockARefundClose(lock_close, swap_info, m_settings.m_sc_lock_spend_min_margin)) {
            LOGW("Can't determine the chain A lock refund timelock for swap %s",
                 hex_str(swap_id).c_str());
            closeDB();
            return ReturnTypes::RETRY;
        }
        if (lock_close) {
            LOGE("Not publishing the lock spend tx for swap %s: refund timelock too close",
                 hex_str(swap_id).c_str());
            logEvent(swap_id, EventLogTypes::LOCK_SPEND_ABANDONED_LOCK_CLOSE);
            closeDB();
            return ReturnTypes::REMOVE;
        }

        // Increase action tries here, to avoid retry event
        action.m_num_tries++;
        action.m_trigger_at += getActionInterval(action.m_action_type);
        fields = {"num_tries", "trigger_at"};
        updateAction(action, &fields);
    } else {
        SwapTx a_lock_refund_tx;
        filters = {FilterData("swap_id", swap_id),
                   FilterData("tx_type", int(TxTypes::A_LOCK_REFUND))};
        if (0 == loadSwapTx(a_lock_refund_tx, filters) &&
            a_lock_refund_tx.m_state == TxStates::CONFIRMED) {
            closeDB();
            return ReturnTypes::REMOVE;
        }
        scheduleResubmit(action);
    }

    if (!canBroadcast(lock_a_spend_stx.m_coin_type)) {
        LOGW("sendSwapLockASpendTx: No connected server for coin %s",
             Coins::to_str(lock_a_spend_stx.m_coin_type));
        closeDB();
        return ReturnTypes::SUCCESS;
    }
    if (0 != recordPublishing(lock_a_spend_stx)) {
        closeDB();
        return ReturnTypes::RETRY;
    }
    if (0 !=
        broadcastTx(lock_a_spend_stx.m_coin_type, action.m_action_id, lock_a_spend_stx.m_tx_data)) {
        str_error = "Submit transaction failed";
        logEvent(swap_id, EventLogTypes::WARNING, str_error);
    }
    closeDB();
    return ReturnTypes::SUCCESS;
}

int BSXModule::sendSwapLockARefundTx(Action &action)
{
    const auto &swap_id = action.m_linked_id;
    LOGI("sendSwapLockARefundTx %s", hex_str(swap_id).c_str());
    BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);

    std::string str_error;

    SwapInfo swap_info;
    openDB();

    int rv = loadSwapInfo(swap_info, swap_id);
    if (0 != rv) {
        LOGE("loadSwapInfo failed.");
        closeDB();
        return ReturnTypes::RETRY;
    }

    auto coin_type = Coins::Coins(swap_info.m_coin_from);
    auto ci_from = ci(coin_type);

    SwapTx a_lock_tx, a_lock_refund_tx, a_lock_spend_tx;
    std::vector<FilterData> filters = {FilterData("swap_id", swap_id),
                                       FilterData("tx_type", int(TxTypes::A_LOCK_SPEND))};
    // A sent lock spend has revealed kbsf, a mined refund would give the leader both locks
    if (!swap_info.m_initiating && 0 == loadSwapTx(a_lock_spend_tx, filters) &&
        a_lock_spend_tx.m_state >= TxStates::PUBLISHING) {
        closeDB();
        return ReturnTypes::REMOVE;
    }
    filters = {FilterData("swap_id", swap_id), FilterData("tx_type", int(TxTypes::A_LOCK_REFUND))};
    if (0 == loadSwapTx(a_lock_refund_tx, filters)) {
        LOGW("A lock refund tx exists, state %s", TxStates::to_str(a_lock_refund_tx.m_state));
        if (a_lock_refund_tx.m_state == TxStates::CONFIRMED) {
            closeDB();
            return ReturnTypes::REMOVE;
        }
    }

    bool retry_later{false};
    filters = {FilterData("swap_id", swap_id), FilterData("tx_type", int(TxTypes::A_LOCK))};
    if (0 == loadSwapTx(a_lock_tx, filters)) {
        retry_later = !relativeLockExpired(ci_from, swap_info.m_lock_type, swap_info.m_lock_time_1,
                                           a_lock_tx);
    } else {
        // Wait for the lock tx to be detected before trying to refund it
        retry_later = true;
    }

    if (m_settings.m_debug &&
        haveDebugFlag(swap_id, DebugTypes::WAIT_FOR_COIN_B_LOCK_BEFORE_PREREFUND)) {
        SwapTx swap_txb;
        std::vector<FilterData> filters = {FilterData("swap_id", swap_id),
                                           FilterData("tx_type", int(TxTypes::B_LOCK))};
        if (0 == loadSwapTx(swap_txb, filters) && swap_txb.m_state != TxStates::CREATED) {
            LOGD("Checking debug flag: B lock tx exists, state %d", swap_txb.m_state);
        } else {
            str_error = "Stalling for debug WAIT_FOR_COIN_B_LOCK_BEFORE_PREREFUND";
            logEvent(swap_id, EventLogTypes::WARNING, str_error);
            retry_later = true;
        }
    }

    if (retry_later) {
        // Increase action tries here, to avoid retry event
        action.m_num_tries++;
        action.m_trigger_at += getActionInterval(action.m_action_type);
        std::vector<std::string> fields = {"num_tries", "trigger_at"};
        updateAction(action, &fields);
        closeDB();
        return ReturnTypes::SUCCESS;
    }

    closeDB();

    // TODO: check blockheight / time vs bestblock

    std::vector<unsigned char> lock_refund_tx_a;
    rv = ci_from->setSCLockRefundTxSig(lock_refund_tx_a, swap_info, str_error);
    if (0 != rv) {
        LOGE("setSCLockRefundTxSig failed.");
        return ReturnTypes::RETRY;
    }

    openDB();
    scheduleResubmit(action);
    if (!canBroadcast(coin_type)) {
        LOGW("sendSwapLockARefundTx: No connected server for coin %s", Coins::to_str(coin_type));
        closeDB();
        return ReturnTypes::SUCCESS;
    }
    if (0 == recordPublishing(swap_id, coin_type, TxTypes::A_LOCK_REFUND, lock_refund_tx_a)) {
        broadcastTx(coin_type, action.m_action_id, lock_refund_tx_a);
    }
    closeDB();
    return ReturnTypes::SUCCESS;
}

int BSXModule::sendSwapLockARefundSpendTx(Action &action)
{
    const auto &swap_id = action.m_linked_id;
    LOGI("sendSwapLockARefundSpendTx %s", hex_str(swap_id).c_str());
    BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);

    std::string str_error;
    SwapInfo swap_info;
    openDB();
    int rv = loadSwapInfo(swap_info, swap_id);
    if (0 != rv) {
        LOGE("loadSwapInfo failed.");
        closeDB();
        return ReturnTypes::RETRY;
    }

    if (!swap_info.m_initiating) {
        LOGE("Invalid swap role");
        closeDB();
        return ReturnTypes::REMOVE;
    }

    auto coin_type = Coins::Coins(swap_info.m_coin_from);
    auto ci_from = ci(coin_type);
    SwapTx a_lock_refund_tx, a_lock_refund_spend_tx;
    std::vector<FilterData> filters = {FilterData("swap_id", swap_id),
                                       FilterData("tx_type", int(TxTypes::A_LOCK_REFUND_SPEND))};
    if (0 == loadSwapTx(a_lock_refund_spend_tx, filters)) {
        LOGI("A lock refund spend tx exists, state %s",
             TxStates::to_str(a_lock_refund_spend_tx.m_state));
        // IN_CHAIN rests on the server's inclusion claim; only CONFIRMED is proven
        if (a_lock_refund_spend_tx.m_state == TxStates::CONFIRMED) {
            closeDB();
            return ReturnTypes::REMOVE;
        }
    }
    bool retry_later{false};
    filters = {FilterData("swap_id", swap_id), FilterData("tx_type", int(TxTypes::A_LOCK_REFUND))};
    if (0 != loadSwapTx(a_lock_refund_tx, filters)) {
        // Wait for the lock pre-refund tx to be detected before trying to spend it
        retry_later = true;
    } else {
        // The refund spend tx has a one block csv, it can't be mined until the
        // lock refund tx has confirmed
        const int min_refund_tx_depth = std::max(ci_from->m_blocks_confirmed, 1);
        int refund_tx_depth{0};
        if (a_lock_refund_tx.m_block_height > 0) {
            const int chain_height = ci_from->getChainHeight();
            if (chain_height >= a_lock_refund_tx.m_block_height) {
                refund_tx_depth = chain_height - a_lock_refund_tx.m_block_height + 1;
            }
        }
        if (refund_tx_depth < min_refund_tx_depth) {
            LOGD("Retrying later: waiting for lock refund tx to reach depth %d, currently %d",
                 min_refund_tx_depth, refund_tx_depth);
            retry_later = true;
        }
    }

    if (m_settings.m_debug &&
        haveDebugFlag(swap_id, DebugTypes::BID_DONT_SPEND_COIN_A_LOCK_REFUND2)) {
        str_error = "Stalling for debug BID_DONT_SPEND_COIN_A_LOCK_REFUND2";
        logEvent(swap_id, EventLogTypes::WARNING, str_error);
        retry_later = true;
    }

    if (retry_later) {
        // Increase action tries here, to avoid retry event
        action.m_num_tries++;
        action.m_trigger_at += getActionInterval(action.m_action_type);
        std::vector<std::string> fields = {"num_tries", "trigger_at"};
        updateAction(action, &fields);
        closeDB();
        return ReturnTypes::SUCCESS;
    }

    scheduleResubmit(action);
    if (!canBroadcast(coin_type)) {
        LOGW("sendSwapLockARefundSpendTx: No connected server for coin %s",
             Coins::to_str(coin_type));
        closeDB();
        return ReturnTypes::SUCCESS;
    }
    if (0 == recordPublishing(swap_id, coin_type, TxTypes::A_LOCK_REFUND_SPEND,
                              swap_info.m_lock_refund_spend_tx_a)) {
        broadcastTx(coin_type, action.m_action_id, swap_info.m_lock_refund_spend_tx_a);
    }
    closeDB();
    return ReturnTypes::SUCCESS;
}

int BSXModule::sendSwapLockARefundSwipeTx(Action &action)
{
    const auto &swap_id = action.m_linked_id;
    LOGI("sendSwapLockARefundSwipeTx %s", hex_str(swap_id).c_str());
    BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);

    std::string str_error;
    SwapInfo swap_info;
    SwapTx a_lock_refund_tx, a_lock_refund_swipe_tx, a_lock_refund_spend_tx;
    std::vector<FilterData> filters = {FilterData("swap_id", swap_id),
                                       FilterData("tx_type", int(TxTypes::A_LOCK_REFUND_SWIPE))};
    std::vector<FilterData> filters_spend = {
        FilterData("swap_id", swap_id), FilterData("tx_type", int(TxTypes::A_LOCK_REFUND_SPEND))};

    openDB();

    int rv = loadSwapInfo(swap_info, swap_id);
    if (0 != rv) {
        LOGE("loadSwapInfo failed.");
        closeDB();
        return ReturnTypes::RETRY;
    }
    if (!swap_info.m_participating) {
        LOGE("Invalid swap role");
        closeDB();
        return ReturnTypes::REMOVE;
    }
    auto coin_type = Coins::Coins(swap_info.m_coin_from);
    auto ci_from = ci(coin_type);

    if (0 == loadSwapTx(a_lock_refund_spend_tx, filters_spend)) {
        LOGI("A lock refund spend tx exists, state %s",
             TxStates::to_str(a_lock_refund_spend_tx.m_state));
        if (a_lock_refund_spend_tx.m_state == TxStates::CONFIRMED) {
            LOGI("Stopping sending swipe tx as spend tx is confirmed");
            closeDB();
            return ReturnTypes::REMOVE;
        }
    }
    std::vector<FilterData> filters_refund = {FilterData("swap_id", swap_id),
                                              FilterData("tx_type", int(TxTypes::A_LOCK_REFUND))};
    if (0 != loadSwapTx(a_lock_refund_tx, filters_refund) ||
        !relativeLockExpired(ci_from, swap_info.m_lock_type, swap_info.m_lock_time_2,
                             a_lock_refund_tx)) {
        action.m_num_tries++;
        action.m_trigger_at += getActionInterval(action.m_action_type);
        std::vector<std::string> fields = {"num_tries", "trigger_at"};
        updateAction(action, &fields);
        closeDB();
        return ReturnTypes::SUCCESS;
    }
    if (0 == loadSwapTx(a_lock_refund_swipe_tx, filters)) {
        LOGW("A lock refund swipe tx exists, state %s",
             TxStates::to_str(a_lock_refund_swipe_tx.m_state));
        if (a_lock_refund_swipe_tx.m_state < TxStates::CONFIRMED &&
            a_lock_refund_swipe_tx.m_txid.size() == 32) {
            // The broadcast may have landed with its reply lost to a restart,
            // so the watch settles the swap rather than the reply
            WatchedTxn wtx;
            wtx.m_coin_type = swap_info.m_coin_from;
            wtx.m_swap_id = swap_id;
            wtx.m_tx_type = TxTypes::A_LOCK_REFUND_SWIPE;
            wtx.m_txid = a_lock_refund_swipe_tx.m_txid;
            addWatchedTransaction(wtx);
        }
        if (a_lock_refund_swipe_tx.m_state == TxStates::CONFIRMED) {
            closeDB();
            return ReturnTypes::REMOVE;
        }
    } else {
        bool never_built{false};
        if (m_settings.m_swipe_only_with_lock_b && 0 != lockBNeverBuilt(never_built, swap_id)) {
            LOGE("lockBNeverBuilt failed.");
            closeDB();
            return ReturnTypes::RETRY;
        }
        if (never_built) {
            LOGI("Not swiping swap %s: no lock tx b was sent", hex_str(swap_id).c_str());
            Savepoint step(*this, "swap_step");
            Action new_action = initSwapAction(swap_id, ActionTypes::DEACTIVATE_SWAP);
            int64_t rowid;
            if (!step.isOpen() ||
                0 != setSwapState(swap_info, SwapStates::FAILED_NOTHING_TO_RECOVER) ||
                0 != saveAction(rowid, new_action) || 0 != step.release()) {
                LOGE("sendSwapLockARefundSwipeTx: ending the swap failed.");
                closeDB();
                return ReturnTypes::RETRY;
            }
            closeDB();
            return ReturnTypes::REMOVE;
        }
        std::vector<unsigned char> key_id_af(20);
        secure_bytes ka;
        if (swap_info.m_Kaf.size() != 33 ||
            0 != get_pubkeyid(key_id_af.data(), swap_info.m_Kaf.data()) ||
            0 != getSigningKey(ka, swap_info.m_coin_from, key_id_af)) {
            reportSwapError(swap_id, "Failed to load chain a signing key", str_error);
            closeDB();
            return 1;
        }
        // Paying a key of ours is what lets the mercy tx spend the swipe: the
        // keyshare goes out in a tx of its own once the swipe has confirmed, and
        // that tx pays the host wallet.
        std::vector<unsigned char> script_to = swap_info.m_script_to;
        if (m_settings.m_altruistic && ci_from->canSendMercyTx()) {
            // The locked variant: m_mtx_db is held here and the wallet spells the
            // same mutex m_db->m_mtx_db, so getNewKey would deadlock.
            std::vector<unsigned char> pubkey, key_id;
            if (0 != getSwapPathKeyLocked(pubkey, key_id, coin_type,
                                          swapKeyPath(swap_info.m_created_at,
                                                      swap_info.m_day_key_count,
                                                      KeyTypes::KA_SWIPE)) ||
                0 != ci_from->getScriptForPubkeyHash(script_to, key_id)) {
                reportSwapError(swap_id, "Failed to derive a mercy swipe destination", str_error);
                closeDB();
                return 1;
            }
        }
        rv = ci_from->createALockRefundSwipeTx(a_lock_refund_swipe_tx, swap_info, ka, script_to,
                                               str_error);
        if (rv != 0) {
            reportSwapError(swap_id, "createALockRefundSwipeTx failed", str_error);
            closeDB();
            return ReturnTypes::REMOVE;
        }
        // Stored before it is sent: the mercy tx reads the payout back off this
        // row, and a resubmit sends this tx rather than building another.
        a_lock_refund_swipe_tx.m_state = TxStates::CREATED;
        int64_t rowid;
        if (0 != saveSwapTx(rowid, a_lock_refund_swipe_tx)) {
            reportSwapError(swap_id, "saveSwapTx failed", str_error);
            closeDB();
            return ReturnTypes::RETRY;
        }
    }

    scheduleResubmit(action);
    if (!canBroadcast(coin_type)) {
        LOGW("sendSwapLockARefundSwipeTx: No connected server for coin %s",
             Coins::to_str(coin_type));
        closeDB();
        return ReturnTypes::SUCCESS;
    }
    if (0 == recordPublishing(a_lock_refund_swipe_tx)) {
        broadcastTx(coin_type, action.m_action_id, a_lock_refund_swipe_tx.m_tx_data);
    }
    closeDB();
    return ReturnTypes::SUCCESS;
}

int BSXModule::sendSwapMercyTx(Action &action)
{
    const auto &swap_id = action.m_linked_id;
    LOGI("sendSwapMercyTx %s", hex_str(swap_id).c_str());
    BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);

    std::string str_error;
    SwapInfo swap_info;
    openDB();
    if (0 != loadSwapInfo(swap_info, swap_id)) {
        LOGE("loadSwapInfo failed.");
        closeDB();
        return ReturnTypes::RETRY;
    }
    if (!swap_info.m_participating) {
        LOGE("Invalid swap role");
        closeDB();
        return ReturnTypes::REMOVE;
    }

    SwapTx mercy_tx;
    std::vector<FilterData> filters = {FilterData("swap_id", swap_id),
                                       FilterData("tx_type", int(TxTypes::MERCY))};
    const bool have_mercy = 0 == loadSwapTx(mercy_tx, filters);
    if (have_mercy && mercy_tx.m_state >= TxStates::PUBLISHED) {
        LOGI("Mercy tx already published");
        closeDB();
        return ReturnTypes::REMOVE;
    }
    if (have_mercy && mercy_tx.m_state == TxStates::PUBLISHING) {
        broadcastTx(mercy_tx.m_coin_type, action.m_action_id, mercy_tx.m_tx_data);
        closeDB();
        return ReturnTypes::RETRY;
    }

    SwapTx swipe_tx;
    filters = {FilterData("swap_id", swap_id),
               FilterData("tx_type", int(TxTypes::A_LOCK_REFUND_SWIPE))};
    if (0 != loadSwapTx(swipe_tx, filters) || swipe_tx.m_tx_data.empty()) {
        LOGE("sendSwapMercyTx: no swipe tx for swap %s", hex_str(swap_id).c_str());
        closeDB();
        return ReturnTypes::REMOVE;
    }

    auto coin_type = Coins::Coins(swap_info.m_coin_from);
    auto ci_from = ci(coin_type);
    auto ci_to = ci(swap_info.m_coin_to);
    if (!ci_from || !ci_to) {
        LOGE("sendSwapMercyTx: unknown coin");
        closeDB();
        return ReturnTypes::REMOVE;
    }

    std::string give_up_reason;
    if (!m_settings.m_altruistic) {
        // The setting can be turned off while the swipe confirms
        give_up_reason = "altruistic is disabled";
    } else if (!ci_from->canSendMercyTx()) {
        give_up_reason = strprintf("%s can't build a mercy tx", ci_from->coinTicker());
    } else if (swipe_tx.m_block_height < 1) {
        give_up_reason = "the swipe tx height is unknown";
    } else {
        const int blocks_waited = ci_from->getChainHeight() - swipe_tx.m_block_height;
        if (blocks_waited >= m_mercy_watch_timeout_blocks) {
            give_up_reason = strprintf("%d blocks passed", blocks_waited);
        }
    }
    if (!give_up_reason.empty()) {
        LOGI("Not sending mercy tx for swap %s: %s", hex_str(swap_id).c_str(),
             give_up_reason.c_str());
        Savepoint step(*this, "swap_step");
        logEvent(swap_id, EventLogTypes::MERCY_TX_NOT_SENT, give_up_reason);
        setSwapState(swap_info, SwapStates::FAILED_SWIPED);
        Action new_action = initSwapAction(swap_id, ActionTypes::DEACTIVATE_SWAP);
        int64_t rowid;
        int rv = saveAction(rowid, new_action);
        if (0 == rv && ci_from->canSendMercyTx()) {
            Action sweep_action = initSwapAction(swap_id, ActionTypes::SEND_SWIPE_SWEEP_TX);
            rv = saveAction(rowid, sweep_action);
        }
        if (0 != rv || 0 != step.release()) {
            LOGE("sendSwapMercyTx: saveAction failed.");
            closeDB();
            return ReturnTypes::RETRY;
        }
        closeDB();
        return ReturnTypes::REMOVE;
    }

    // The swipe paid a key of ours, so its id is the pubkey hash carried in that
    // output and the wallet can hand back the key to sign with.
    int prevout_n{-1};
    int64_t prevout_value{0};
    std::vector<unsigned char> prevout_script;
    if (0 != ci_from->getMercyPrevout(prevout_n, swipe_tx.m_tx_data) ||
        0 != ci_from->getTxOutput(prevout_script, prevout_value, swipe_tx.m_tx_data, prevout_n)) {
        LOGE("sendSwapMercyTx: no spendable swipe output");
        closeDB();
        return ReturnTypes::REMOVE;
    }
    std::vector<unsigned char> swipe_key_id;
    secure_bytes key;
    if (0 != ci_from->getPubkeyHashFromScript(swipe_key_id, prevout_script) ||
        0 != getSigningKey(key, coin_type, swipe_key_id)) {
        // Reached when the swipe was built while altruistic was off, so it paid
        // the host wallet and there is nothing here we can spend.
        LOGI("sendSwapMercyTx: the swipe output is not ours to spend");
        Savepoint step(*this, "swap_step");
        logEvent(swap_id, EventLogTypes::MERCY_TX_NOT_SENT);
        setSwapState(swap_info, SwapStates::FAILED_SWIPED);
        Action new_action = initSwapAction(swap_id, ActionTypes::DEACTIVATE_SWAP);
        int64_t rowid;
        if (0 != saveAction(rowid, new_action) || 0 != step.release()) {
            LOGE("sendSwapMercyTx: saveAction failed.");
            closeDB();
            return ReturnTypes::RETRY;
        }
        closeDB();
        return ReturnTypes::REMOVE;
    }

    secure_bytes kbsf;
    if (0 != getKbsf(kbsf, swap_info)) {
        reportSwapError(swap_id, "Failed to load chain b signing key", str_error);
        closeDB();
        return ReturnTypes::RETRY;
    }
    if (m_settings.m_debug && haveDebugFlag(swap_id, DebugTypes::MAKE_INVALID_MERCY_TX)) {
        LOGD("Sending an invalid keyshare for debug MAKE_INVALID_MERCY_TX");
        get_strong_random_bytes(kbsf.data(), kbsf.size());
    }

    std::vector<unsigned char> mercy_tx_data;
    if (0 != ci_from->createMercyTx(mercy_tx_data, swipe_tx.m_tx_data, kbsf, swap_info.m_script_to,
                                    key, swap_info.m_fee_rate_from, str_error)) {
        LOGE("createMercyTx failed: %s", str_error.c_str());
        Savepoint step(*this, "swap_step");
        logEvent(swap_id, EventLogTypes::MERCY_TX_NOT_SENT, str_error);
        setSwapState(swap_info, SwapStates::FAILED_SWIPED);
        Action new_action = initSwapAction(swap_id, ActionTypes::DEACTIVATE_SWAP);
        Action sweep_action = initSwapAction(swap_id, ActionTypes::SEND_SWIPE_SWEEP_TX);
        int64_t rowid;
        if (0 != saveAction(rowid, new_action) || 0 != saveAction(rowid, sweep_action) ||
            0 != step.release()) {
            LOGE("sendSwapMercyTx: saveAction failed.");
            closeDB();
            return ReturnTypes::RETRY;
        }
        closeDB();
        return ReturnTypes::REMOVE;
    }

    SwapTx stx_mercy;
    stx_mercy.m_swap_id = swap_id;
    stx_mercy.m_coin_type = swap_info.m_coin_from;
    stx_mercy.m_tx_type = TxTypes::MERCY;
    stx_mercy.m_tx_data = mercy_tx_data;
    stx_mercy.m_state = TxStates::CREATED;
    stx_mercy.m_txid.resize(32);
    if (0 != ci_from->getTxid(stx_mercy.m_txid, mercy_tx_data)) {
        LOGE("sendSwapMercyTx: getTxid failed.");
        closeDB();
        return ReturnTypes::RETRY;
    }
    int64_t rowid;
    if (0 != saveSwapTx(rowid, stx_mercy)) {
        LOGE("sendSwapMercyTx: saveSwapTx failed.");
        closeDB();
        return ReturnTypes::RETRY;
    }
    closeDB();

    if (!canBroadcast(coin_type)) {
        LOGW("sendSwapMercyTx: No connected server for coin %s", Coins::to_str(coin_type));
        return ReturnTypes::RETRY;
    }
    if (0 == openDB()) {
        const bool recorded = 0 == recordPublishing(stx_mercy);
        closeDB();
        if (recorded) {
            broadcastTx(coin_type, action.m_action_id, mercy_tx_data);
        }
    }
    return ReturnTypes::RETRY;
}

int BSXModule::sendSwipeSweepTx(Action &action)
{
    const auto &swap_id = action.m_linked_id;
    LOGI("sendSwipeSweepTx %s", hex_str(swap_id).c_str());
    BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);

    if (0 != openDB()) {
        return ReturnTypes::RETRY;
    }
    SwapInfo swap_info;
    if (0 != loadSwapInfo(swap_info, swap_id)) {
        LOGE("loadSwapInfo failed.");
        closeDB();
        return ReturnTypes::RETRY;
    }
    auto coin_type = Coins::Coins(swap_info.m_coin_from);
    auto ci_from = ci(coin_type);
    if (!ci_from) {
        LOGE("sendSwipeSweepTx: unknown coin");
        closeDB();
        return ReturnTypes::REMOVE;
    }
    if (m_broadcasts.count(action.m_action_id)) {
        if (broadcastWaiting(coin_type, action.m_action_id, getTime())) {
            closeDB();
            return ReturnTypes::RETRY;
        }
        std::string log_message = "Swipe payout not swept: no server took the tx";
        logEvent(swap_id, EventLogTypes::WARNING, log_message);
        closeDB();
        return ReturnTypes::REMOVE;
    }
    SwapTx sent_sweep;
    if (0 == loadSwapTx(sent_sweep, {FilterData("swap_id", swap_id),
                                     FilterData("tx_type", int(TxTypes::SWIPE_SWEEP))}) &&
        sent_sweep.m_state >= TxStates::PUBLISHING) {
        if (sent_sweep.m_state < TxStates::PUBLISHED) {
            broadcastTx(coin_type, action.m_action_id, sent_sweep.m_tx_data);
            closeDB();
            return ReturnTypes::RETRY;
        }
        closeDB();
        return ReturnTypes::REMOVE;
    }
    if (!canBroadcast(coin_type)) {
        LOGW("sendSwipeSweepTx: No connected server for coin %s", Coins::to_str(coin_type));
        closeDB();
        return ReturnTypes::RETRY;
    }

    SwapTx swipe_tx;
    std::vector<FilterData> filters = {FilterData("swap_id", swap_id),
                                       FilterData("tx_type", int(TxTypes::A_LOCK_REFUND_SWIPE))};
    if (0 != loadSwapTx(swipe_tx, filters) || swipe_tx.m_tx_data.empty()) {
        LOGE("sendSwipeSweepTx: no swipe tx for swap %s", hex_str(swap_id).c_str());
        closeDB();
        return ReturnTypes::REMOVE;
    }
    int prevout_n{-1};
    int64_t prevout_value{0};
    std::vector<unsigned char> prevout_script;
    if (0 != ci_from->getMercyPrevout(prevout_n, swipe_tx.m_tx_data) ||
        0 != ci_from->getTxOutput(prevout_script, prevout_value, swipe_tx.m_tx_data, prevout_n)) {
        LOGE("sendSwipeSweepTx: no spendable swipe output");
        closeDB();
        return ReturnTypes::REMOVE;
    }
    std::vector<unsigned char> swipe_key_id;
    secure_bytes key;
    if (0 != ci_from->getPubkeyHashFromScript(swipe_key_id, prevout_script) ||
        0 != getSigningKey(key, coin_type, swipe_key_id)) {
        LOGI("sendSwipeSweepTx: the swipe paid the host wallet");
        closeDB();
        return ReturnTypes::REMOVE;
    }

    std::string str_error;
    std::vector<unsigned char> sweep_tx_data;
    if (0 != ci_from->createMercyTx(sweep_tx_data, swipe_tx.m_tx_data,
                                    std::span<const unsigned char>(), swap_info.m_script_to, key,
                                    swap_info.m_fee_rate_from, str_error)) {
        LOGE("sendSwipeSweepTx: %s", str_error.c_str());
        std::string log_message = "Swipe payout not swept: " + str_error;
        logEvent(swap_id, EventLogTypes::WARNING, log_message);
        closeDB();
        return ReturnTypes::REMOVE;
    }
    SwapTx stx_sweep;
    stx_sweep.m_swap_id = swap_id;
    stx_sweep.m_coin_type = swap_info.m_coin_from;
    stx_sweep.m_tx_type = TxTypes::SWIPE_SWEEP;
    stx_sweep.m_tx_data = sweep_tx_data;
    stx_sweep.m_state = TxStates::CREATED;
    stx_sweep.m_txid.resize(32);
    int64_t rowid;
    if (0 != ci_from->getTxid(stx_sweep.m_txid, sweep_tx_data) ||
        0 != saveSwapTx(rowid, stx_sweep)) {
        LOGE("sendSwipeSweepTx: saving the sweep tx failed.");
        closeDB();
        return ReturnTypes::RETRY;
    }
    const bool recorded = 0 == recordPublishing(stx_sweep);
    closeDB();

    if (recorded && 0 != broadcastTx(coin_type, action.m_action_id, sweep_tx_data)) {
        LOGW("sendSwipeSweepTx: No server for coin %s", Coins::to_str(coin_type));
    }
    return ReturnTypes::RETRY;
}

int BSXModule::resendSwapSign(Action &action)
{
    const auto &swap_id = action.m_linked_id;
    LOGI("resendSwapSign %s", hex_str(swap_id).c_str());
    BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);

    SwapInfo swap_info;
    if (0 != openDB()) {
        return ReturnTypes::RETRY;
    }
    if (0 != loadSwapInfo(swap_info, swap_id)) {
        LOGE("loadSwapInfo failed.");
        closeDB();
        return ReturnTypes::RETRY;
    }
    if ((swap_info.m_state != SwapStates::ACCEPTED &&
         swap_info.m_state != SwapStates::AWAITING_LOCK_SIGS) ||
        swap_info.m_expire_at <= getTime()) {
        closeDB();
        return ReturnTypes::REMOVE;
    }

    npb::SwapSign sa;
    sa.swap_id = swap_info.m_swap_id;
    if (swap_info.m_initiating) {
        sa.lock_tx_a_refund_sig_l = swap_info.m_lock_tx_refund_a_sig_l;
        sa.kal_sig = swap_info.m_kal_sig;
        sa.kbsl_dleag = swap_info.m_kbsl_dleag;
    } else {
        sa.lock_tx_a_refund_sig_f = swap_info.m_lock_tx_refund_a_sig_f;
        sa.lock_tx_a_refund_spend_otves_f = swap_info.m_lock_tx_refund_spend_a_otves_f;
    }

    std::vector<unsigned char> smsg_id;
    if (0 != sendMessage(sa, &smsg_id)) {
        LOGE("sendMessage failed.");
        closeDB();
        return ReturnTypes::RETRY;
    }
    logSentMessage(swap_id, npb::MessageTypes::GLUE_SWAP_SIGN, smsg_id);
    closeDB();
    return ReturnTypes::REMOVE;
}

int BSXModule::sendSwapEnded(Action &action)
{
    const auto &swap_id = action.m_linked_id;
    BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);

    if (0 != openDB()) {
        return ReturnTypes::RETRY;
    }
    SwapInfo swap_info;
    if (0 != loadSwapInfo(swap_info, swap_id)) {
        LOGE("sendSwapEnded: loadSwapInfo failed.");
        closeDB();
        return ReturnTypes::RETRY;
    }
    if (!SwapStates::reported(swap_info.m_state)) {
        closeDB();
        return ReturnTypes::REMOVE;
    }

    npb::SwapEnded msg;
    msg.protocol_version = swap_info.m_protocol_version > 0 ? swap_info.m_protocol_version
                                                            : connectionProtocolVersion();
    msg.swap_id = swap_id;
    msg.state = swap_info.m_state;
    std::vector<unsigned char> smsg_id;
    if (0 != sendMessage(msg, &smsg_id)) {
        LOGW("sendSwapEnded: not sent for swap %s", hex_str(swap_id).c_str());
        closeDB();
        return ReturnTypes::RETRY;
    }
    LOGI("SwapEnded sent for swap %s, state %s", hex_str(swap_id).c_str(),
         SwapStates::to_str(swap_info.m_state));
    logSentMessage(swap_id, npb::MessageTypes::GLUE_SWAP_ENDED, smsg_id, swap_info.m_state);
    closeDB();
    return ReturnTypes::REMOVE;
}

// False too while chain b isn't known up to its tip
bool BSXModule::lockBMissing(const SwapInfo &swap_info)
{
    SwapTx lock_b_tx;
    if (2 != loadSwapTx(lock_b_tx, {FilterData("swap_id", swap_info.m_swap_id),
                                    FilterData("tx_type", int(TxTypes::B_LOCK))})) {
        return false;
    }
    auto ci_to = ci(swap_info.m_coin_to);
    if (!ci_to) {
        return false;
    }
    if (!ci_to->viewKeyChain()) {
        return ci_to->chainSynced(getTime()) &&
               std::any_of(m_watched_scripts.begin(), m_watched_scripts.end(), [&](const auto &w) {
                   return w->m_answered && w->m_tx_type == TxTypes::B_LOCK &&
                          w->m_swap_id == swap_info.m_swap_id;
               });
    }
    const int64_t id = viewKeyId(swap_info.m_swap_id);
    ViewKeyLockStatus status;
    return id != 0 &&
           0 == withViewKeyChain(swap_info.m_coin_to,
                                 [&](ViewKeyChain &chain) {
                                     status = chain.lockStatus(id);
                                     return 0;
                                 }) &&
           status.m_state == ViewKeyLockStates::MISSING;
}

int BSXModule::countReleasesSent(int64_t &sent, const SwapId &swap_id)
{
    return countEvents(sent, {FilterData("swap_id", swap_id),
                              FilterData("event_type", EventLogTypes::SENT_MESSAGE),
                              FilterData("event_sub_type", npb::MessageTypes::GLUE_SWAP_RELEASE)});
}

// SUCCESS when the refund can be handed over, RETRY while it can't be yet, REMOVE when it never can
int BSXModule::canHandOverRefund(const SwapInfo &swap_info)
{
    const auto &swap_id = swap_info.m_swap_id;
    int64_t released{0}, recovered{0};
    if (0 != countReleasesSent(released, swap_id) ||
        0 != countEvents(recovered, {FilterData("swap_id", swap_id),
                                     FilterData("event_type", EventLogTypes::SWAP_RECOVERED)})) {
        return ReturnTypes::RETRY;
    }
    // The app before a restore may have sent a release this one doesn't know of
    if (released > 0 || recovered > 0) {
        return ReturnTypes::REMOVE;
    }
    if (swap_info.m_lock_type == TxLockTypes::SEQUENCE_LOCK_TIME) {
        bool lock_close{false};
        if (0 != lockARefundClose(lock_close, swap_info, m_settings.m_sc_lock_release_min_margin) ||
            !lock_close) {
            return ReturnTypes::RETRY;
        }
    } else {
        // Block count locks are regtest only and have no release margin
        SwapTx a_lock_tx;
        if (0 != loadSwapTx(a_lock_tx, {FilterData("swap_id", swap_id),
                                        FilterData("tx_type", int(TxTypes::A_LOCK))}) ||
            !relativeLockExpired(ci(swap_info.m_coin_from), swap_info.m_lock_type,
                                 swap_info.m_lock_time_1, a_lock_tx)) {
            return ReturnTypes::RETRY;
        }
    }
    return lockBMissing(swap_info) ? ReturnTypes::SUCCESS : ReturnTypes::RETRY;
}

int BSXModule::sendRefundHandover(Action &action)
{
    const auto &swap_id = action.m_linked_id;
    BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);

    SwapInfo swap_info;
    openDB();
    if (0 != loadSwapInfo(swap_info, swap_id)) {
        LOGE("sendRefundHandover: loadSwapInfo failed.");
        closeDB();
        return ReturnTypes::RETRY;
    }
    int64_t acked{0}, handed_over{0};
    if (0 != countEvents(acked,
                         {FilterData("swap_id", swap_id),
                          FilterData("event_type", EventLogTypes::ACK_RECEIVED),
                          FilterData("event_sub_type", npb::MessageTypes::GLUE_REFUND_HANDOVER)}) ||
        0 != countEvents(handed_over,
                         {FilterData("swap_id", swap_id),
                          FilterData("event_type", EventLogTypes::REFUND_HANDED_OVER)})) {
        closeDB();
        return ReturnTypes::RETRY;
    }
    if (!swap_info.m_initiating || acked > 0 || SwapStates::ended(swap_info.m_state)) {
        closeDB();
        return ReturnTypes::REMOVE;
    }

    const auto try_later = [&]() {
        // Increase action tries here, to avoid retry event
        action.m_num_tries++;
        action.m_trigger_at = getTime() + getActionInterval(action.m_action_type);
        std::vector<std::string> fields = {"num_tries", "trigger_at"};
        updateAction(action, &fields);
        closeDB();
        return ReturnTypes::SUCCESS;
    };
    if (connectionProtocolVersion() < npb::PROTOCOL_REFUND_HANDOVER) {
        return try_later();
    }
    if (m_settings.m_debug &&
        haveDebugFlag(swap_id, DebugTypes::BID_DONT_SPEND_COIN_A_LOCK_REFUND2)) {
        return try_later();
    }
    if (handed_over < 1) {
        const int rv = canHandOverRefund(swap_info);
        if (rv == ReturnTypes::REMOVE) {
            closeDB();
            return rv;
        }
        if (rv != ReturnTypes::SUCCESS) {
            return try_later();
        }
        // On disk before the refund leaves the app: it must never be released after
        if (0 != logEvent(swap_id, EventLogTypes::REFUND_HANDED_OVER) || 0 != closeDB()) {
            LOGE("sendRefundHandover: swap %s not marked", hex_str(swap_id).c_str());
            return ReturnTypes::RETRY;
        }
        openDB();
    }

    npb::RefundHandover msg;
    msg.protocol_version = connectionProtocolVersion();
    msg.swap_id = swap_id;
    msg.lock_refund_spend_tx_a = swap_info.m_lock_refund_spend_tx_a;
    std::string str_error;
    if (0 != ci(swap_info.m_coin_from)
                 ->setSCLockRefundTxSig(msg.lock_refund_tx_a, swap_info, str_error)) {
        LOGE("sendRefundHandover: setSCLockRefundTxSig failed: %s", str_error.c_str());
        closeDB();
        return ReturnTypes::RETRY;
    }
    std::vector<unsigned char> smsg_id;
    if (0 != sendMessage(msg, &smsg_id)) {
        LOGW("sendRefundHandover: not sent for swap %s", hex_str(swap_id).c_str());
        return try_later();
    }
    LOGI("RefundHandover sent for swap %s", hex_str(swap_id).c_str());
    logSentMessage(swap_id, npb::MessageTypes::GLUE_REFUND_HANDOVER, smsg_id, 0);
    return try_later();
}

int BSXModule::resendAccept(Action &action)
{
    const auto &offer_id = action.m_linked_id;
    LOGI("resendAccept %s", hex_str(offer_id).c_str());
    BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);

    if (0 != openDB()) {
        return ReturnTypes::RETRY;
    }
    OfferData offer;
    if (0 != loadOffer(offer, offer_id)) {
        LOGE("loadOffer failed.");
        closeDB();
        return ReturnTypes::REMOVE;
    }
    // The sweep queues this; by the time it runs the accept may have been
    // answered or released.
    if (!offer.m_chosen || offer.m_expire_at <= getTime()) {
        closeDB();
        return ReturnTypes::REMOVE;
    }

    std::vector<unsigned char> smsg_id;
    if (0 != sendAccept(offer, &smsg_id)) {
        LOGE("sendMessage failed.");
        closeDB();
        return ReturnTypes::RETRY;
    }
    logSentMessage(offer_id, acceptType(offer), smsg_id);
    closeDB();
    return ReturnTypes::REMOVE;
}

int BSXModule::sendSwapSign(Action &action)
{
    const auto &swap_id = action.m_linked_id;
    LOGI("sendSwapSign %s", hex_str(swap_id).c_str());

    nlohmann::json ai;
    if (0 == signSwapSetup(ai, swap_id)) {
        return ReturnTypes::REMOVE;
    }
    LOGE("sendSwapSign: %s", bsx::json_error(ai, "sign failed").c_str());

    // Retry only while accepting could still work: everything that ends the
    // swap - expiry, another offer accepted for the request, an error state -
    // leaves it out of RECEIVED, and retrying then is an error row every few
    // seconds until the offer expires.
    BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
    if (0 != openDB()) {
        return ReturnTypes::RETRY;
    }
    SwapInfo swap_info;
    std::vector<std::string> fields = {"state", "expire_at"};
    int rv = loadSwapInfo(swap_info, swap_id, &fields);
    closeDB();
    if (0 != rv || swap_info.m_state != SwapStates::RECEIVED ||
        swap_info.m_expire_at <= getTime()) {
        return ReturnTypes::REMOVE;
    }
    return ReturnTypes::RETRY;
}

int BSXModule::applyLockSigs(Action &action)
{
    const auto &swap_id = action.m_linked_id;
    LOGI("applyLockSigs %s", hex_str(swap_id).c_str());

    SwapInfo swap_info;
    {
        BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
        if (0 != openDB()) {
            return ReturnTypes::RETRY;
        }
        int rv = loadSwapInfo(swap_info, swap_id);
        closeDB();
        if (0 != rv) {
            LOGE("applyLockSigs: loadSwapInfo failed.");
            return ReturnTypes::RETRY;
        }
    }
    if (swap_info.m_state != SwapStates::AWAITING_LOCK_SIGS) {
        return ReturnTypes::REMOVE;
    }
    auto ci_from = ci(swap_info.m_coin_from);
    if (!ci_from) {
        LOGE("applyLockSigs unknown coin from.");
        return ReturnTypes::REMOVE;
    }

    std::vector<unsigned char> key_id_al(20), lock_refund_spend_tx_a;
    secure_bytes kal, kbl;
    std::string str_error;
    if (0 != get_pubkeyid(key_id_al.data(), swap_info.m_Kal.data()) ||
        0 != getSigningKeySL(kal, swap_info.m_coin_from, key_id_al) ||
        0 != getKbsl(kbl, swap_info) ||
        0 != ci_from->setSCLockRefundSpendTxSig(lock_refund_spend_tx_a, swap_info, kal, kbl,
                                                str_error)) {
        LOGE("applyLockSigs %s failed: %s", hex_str(swap_id).c_str(), str_error.c_str());
        return ReturnTypes::RETRY;
    }

    BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
    if (0 != openDB()) {
        return ReturnTypes::RETRY;
    }
    SwapInfo swap_now;
    std::vector<std::string> state_fields = {"state"};
    if (0 != loadSwapInfo(swap_now, swap_id, &state_fields) ||
        swap_now.m_state != SwapStates::AWAITING_LOCK_SIGS) {
        closeDB();
        return ReturnTypes::REMOVE;
    }
    Savepoint step(*this, "swap_step");
    if (!step.isOpen()) {
        LOGE("applyLockSigs: savepoint failed.");
        closeDB();
        return ReturnTypes::RETRY;
    }
    swap_info.m_lock_refund_spend_tx_a = lock_refund_spend_tx_a;
    std::vector<std::string> fields = {"lock_refund_spend_tx_a"};
    if (0 != updateSwapInfo(swap_info, &fields) ||
        0 != setSwapState(swap_info, SwapStates::ACCEPTED)) {
        LOGE("applyLockSigs: saving swap %s failed", hex_str(swap_id).c_str());
        closeDB();
        return ReturnTypes::RETRY;
    }
    // A replayed swap holds no signed lock tx a, only its txid to watch
    SwapTx lock_a;
    std::vector<std::string> data_field = {"tx_data"};
    if (0 == loadSwapTx(
                 lock_a,
                 {FilterData("swap_id", swap_id), FilterData("tx_type", int(TxTypes::A_LOCK))},
                 &data_field) &&
        !lock_a.m_tx_data.empty()) {
        Action send_action = initSwapAction(swap_id, ActionTypes::SEND_LOCK_TXA);
        int64_t rowid;
        if (0 != saveAction(rowid, send_action)) {
            LOGE("applyLockSigs: saveAction failed.");
            closeDB();
            return ReturnTypes::RETRY;
        }
    }
    if (0 != step.release()) {
        LOGE("applyLockSigs: release failed.");
        closeDB();
        return ReturnTypes::RETRY;
    }
    closeDB();
    return ReturnTypes::REMOVE;
}

static int lockBScript(std::vector<unsigned char> &script, CoinInterface &c_i,
                       const SwapInfo &swap_info)
{
    std::vector<unsigned char> pubkey_sum, pubkey_hash;
    if (0 != c_i.sumPubkeys(pubkey_sum, swap_info.m_Kbl, swap_info.m_Kbf) ||
        0 != c_i.getPubkeyHash(pubkey_hash, pubkey_sum) ||
        0 != c_i.getScriptForPubkeyHash(script, pubkey_hash)) {
        return 1;
    }
    return 0;
}

int BSXModule::recoveredLockBSeen(const SwapInfo &swap_info, CoinInterface &c_i)
{
    RecoveryLockB &check = m_recovery_lock_b[swap_info.m_swap_id];
    if (check.m_answered) {
        const bool found = check.m_found;
        m_recovery_lock_b.erase(swap_info.m_swap_id);
        if (!found) {
            LOGI("Swap recovery: swap %s has no lock tx b on chain, sending it",
                 hex_str(swap_info.m_swap_id).c_str());
        }
        return found ? 1 : 0;
    }
    std::vector<unsigned char> script;
    if (0 != lockBScript(script, c_i, swap_info)) {
        m_recovery_lock_b.erase(swap_info.m_swap_id);
        return 1;
    }
    if (check.m_watched_id < 0) {
        check.m_watched_id = m_watched_count++;
    }
    auto ec = getElectrumClient(swap_info.m_coin_to);
    if (ec && ec->live(getTime()) &&
        !ec->waitingForResponse(check.m_watched_id,
                                ElectrumMessageTypes::RECOVERY_LOCK_B_HISTORY)) {
        ec->watchSince(script, swap_info.m_created_at);
        ec->getHistory(check.m_watched_id, script, ElectrumMessageTypes::RECOVERY_LOCK_B_HISTORY);
    }
    return ReturnTypes::RETRY;
}

int BSXModule::recoveredViewKeyLockBSeen(const SwapInfo &swap_info)
{
    const int coin_type = swap_info.m_coin_to;
    const int64_t id = viewKeyId(swap_info.m_swap_id);
    if (id == 0) {
        return ReturnTypes::RETRY;
    }
    const auto swap = m_view_key_swaps.find(id);
    if (swap != m_view_key_swaps.end() && swap->second.m_lock_build_id != 0) {
        return 0;
    }
    ViewKeyLockStatus status;
    if (0 != withViewKeyChain(coin_type, [&](ViewKeyChain &chain) {
            status = chain.lockStatus(id);
            return 0;
        })) {
        return ReturnTypes::RETRY;
    }
    if (status.m_state == ViewKeyLockStates::SCANNING) {
        return ReturnTypes::RETRY;
    }
    if (status.m_state != ViewKeyLockStates::MISSING) {
        return 1;
    }
    DepositInfo deposit;
    int64_t deposit_watch{0};
    secure_bytes spend_key, view_key;
    if (0 != loadSwapDeposit(deposit, swap_info) ||
        0 != depositViewKeyId(deposit_watch, deposit.m_deposit_id) ||
        0 != viewKeyDepositKeys(spend_key, view_key, deposit)) {
        return 1;
    }
    RecoveryLockB &check = m_recovery_lock_b[swap_info.m_swap_id];
    ViewKeySpentCheck spent;
    withViewKeyChain(coin_type, [&](ViewKeyChain &chain) {
        if (check.m_watched_id != deposit_watch) {
            chain.startSpentCheck(deposit_watch, spend_key);
            check.m_watched_id = deposit_watch;
        }
        spent = chain.spentCheck(deposit_watch);
        return 0;
    });
    if (spent.m_state == ViewKeySearchStates::SEARCHING) {
        return ReturnTypes::RETRY;
    }
    if (spent.m_state != ViewKeySearchStates::FOUND) {
        check.m_watched_id = -1;
        return ReturnTypes::RETRY;
    }
    m_recovery_lock_b.erase(swap_info.m_swap_id);
    if (!spent.m_spent.empty() || spent.m_unspent.empty()) {
        return 1;
    }
    LOGI("Swap recovery: swap %s has no lock tx b on chain, sending it",
         hex_str(swap_info.m_swap_id).c_str());
    return 0;
}

int BSXModule::processRecoveryLockBHistory(std::shared_ptr<ElectrumResponse> response)
{
    for (auto &[swap_id, check] : m_recovery_lock_b) {
        if (check.m_watched_id != response->m_request.m_watched_id) {
            continue;
        }
        const auto &jdata = response->m_jdata;
        if (!jdata.contains("result") || !jdata["result"].is_array()) {
            LOGW("Swap recovery: malformed lock tx b history for swap %s",
                 hex_str(swap_id).c_str());
            return 0;
        }
        check.m_answered = true;
        check.m_found = !jdata["result"].empty();
        return 0;
    }
    return 0;
}

int BSXModule::sendSwapLockBTx(Action &action)
{
    const std::vector<unsigned char> &swap_id = action.m_linked_id;
    LOGI("sendSwapLockBTx %s", hex_str(swap_id).c_str());

    int rv{0};
    std::string str_error;
    SwapInfo swap_info;
    SwapTx swap_txb;
    std::vector<SwapInput> outputs_from;
    std::vector<SwapFeeOutput> fee_outputs;
    int64_t spend_all_fee_rate{0};
    {
        BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
        if (0 != openDB()) {
            return 1;
        }

        rv = loadSwapInfo(swap_info, swap_id);
        if (0 != rv) {
            LOGE("loadSwapInfo failed.");
            closeDB();
            return ReturnTypes::RETRY;
        }
        if (0 != loadSwapFees(fee_outputs, swap_info)) {
            str_error = "No platform fees fixed at setup, lock tx b not sent";
            logEvent(swap_info.m_swap_id, EventLogTypes::ERROR, str_error);
            closeDB();
            return ReturnTypes::REMOVE;
        }

        if (!swap_info.m_participating) {
            str_error = strprintf("Invalid swap role to send lock tx b");
            logEvent(swap_info.m_swap_id, EventLogTypes::WARNING, str_error);
        }
        if (swap_info.m_state != SwapStates::SCRIPT_COIN_LOCKED) {
            // Don't end the swap, keep going to try swipe the lock a pre-refund tx
            str_error = strprintf("Invalid swap state to send lock tx b: %s",
                                  SwapStates::to_str(swap_info.m_state));
            logEvent(swap_info.m_swap_id, EventLogTypes::WARNING, str_error);
        }
        if (str_error.size()) {
            closeDB();
            return ReturnTypes::REMOVE;
        }
        if (m_settings.m_debug && haveDebugFlag(swap_id, DebugTypes::DONT_SEND_COIN_B_LOCK)) {
            str_error = "Stalling for debug DONT_SEND_COIN_B_LOCK";
            logEvent(swap_id, EventLogTypes::WARNING, str_error);
            closeDB();
            return ReturnTypes::RETRY;
        }
        auto ci_b = ci(swap_info.m_coin_to);
        std::vector<FilterData> filters = {FilterData("swap_id", swap_id),
                                           FilterData("tx_type", int(TxTypes::B_LOCK))};
        const bool lock_b_exists = 0 == loadSwapTx(swap_txb, filters);
        if (!lock_b_exists || swap_txb.m_state < TxStates::PUBLISHING) {
            int64_t recovered{0};
            std::vector<FilterData> recovered_filters = {
                FilterData("swap_id", swap_id),
                FilterData("event_type", EventLogTypes::SWAP_RECOVERED)};
            if (0 != countEvents(recovered, recovered_filters)) {
                closeDB();
                return ReturnTypes::RETRY;
            }
            // A script coin's rebuilt lock tx b spends the same inputs, so one server's word will do
            const int seen = recovered == 0 || !ci_b ? (int)recovered
                             : ci_b->viewKeyChain()  ? recoveredViewKeyLockBSeen(swap_info)
                                                     : recoveredLockBSeen(swap_info, *ci_b);
            if (seen == ReturnTypes::RETRY && ci_b && ci_b->viewKeyChain()) {
                action.m_num_tries++;
                action.m_trigger_at = getTime() + getActionInterval(action.m_action_type);
                std::vector<std::string> fields = {"num_tries", "trigger_at"};
                updateAction(action, &fields);
                closeDB();
                return ReturnTypes::SUCCESS;
            }
            if (seen == ReturnTypes::RETRY) {
                closeDB();
                return ReturnTypes::RETRY;
            }
            if (seen != 0) {
                str_error = "Lock tx b not sent: the swap was recovered, and the app before the "
                            "restore sent one or spent its coins";
                logEvent(swap_id, EventLogTypes::WARNING, str_error);
                closeDB();
                return ReturnTypes::REMOVE;
            }
            // A recovered swap's created_at is its accept's time, which the replay doesn't reset
            if (recovered != 0 &&
                getTime() - swap_info.m_created_at > m_settings.m_lock_tx_a_long_timeout) {
                str_error = "Lock tx b not sent: the swap was recovered, and its offer was "
                            "accepted too long ago";
                logEvent(swap_id, EventLogTypes::WARNING, str_error);
                closeDB();
                return ReturnTypes::REMOVE;
            }
        }
        bool lock_close{false};
        bool margin_unknown{false};
        if (ci_b && (!lock_b_exists || swap_txb.m_state < TxStates::IN_CHAIN) &&
            0 != lockARefundClose(lock_close, swap_info, lockBMinMargin(*ci_b))) {
            LOGW("Can't determine the chain A lock refund timelock for swap %s",
                 hex_str(swap_id).c_str());
            lock_close = false;
            margin_unknown = true;
        }
        if (margin_unknown && !lock_b_exists) {
            closeDB();
            return ReturnTypes::RETRY;
        }
        if (lock_close && !(lock_b_exists && swap_txb.m_state >= TxStates::PUBLISHING)) {
            LOGE("Not sending the lock tx b for swap %s: refund timelock too close",
                 hex_str(swap_id).c_str());
            logEvent(swap_id, EventLogTypes::LOCK_TX_B_ABANDONED_LOCK_CLOSE);
            closeDB();
            return ReturnTypes::REMOVE;
        }
        if (ci_b && ci_b->viewKeyChain()) {
            rv = sendViewKeyLockB(action, swap_info, fee_outputs, !lock_close && !margin_unknown);
            closeDB();
            return rv;
        }

        if (lock_b_exists) {
            LOGW("B lock tx exists, state %d", swap_txb.m_state);
            if (swap_txb.m_state >= TxStates::PUBLISHED) {
                closeDB();
                return ReturnTypes::REMOVE;
            }
            if (lock_close) {
                LOGW("Not resending the lock tx b for swap %s: refund timelock too close",
                     hex_str(swap_id).c_str());
                removeWatchedScript(swap_id, TxTypes::B_LOCK);
                if (!haveWatchedTx(swap_txb.m_txid)) {
                    WatchedTxn wtx;
                    wtx.m_coin_type = swap_txb.m_coin_type;
                    wtx.m_tx_type = TxTypes::B_LOCK;
                    wtx.m_swap_id = swap_id;
                    wtx.m_txid = swap_txb.m_txid;
                    addWatchedTransaction(wtx);
                }
                closeDB();
                return ReturnTypes::REMOVE;
            }
            if (margin_unknown) {
                closeDB();
                return ReturnTypes::RETRY;
            }
            if (!canBroadcast(swap_info.m_coin_to)) {
                LOGW("sendSwapLockBTx: No connected server for coin %s",
                     Coins::to_str(swap_info.m_coin_to));
                closeDB();
                return ReturnTypes::RETRY;
            }
            if (broadcastWaiting(swap_info.m_coin_to, action.m_action_id, getTime())) {
                LOGW("sendSwapLockBTx: Waiting for electrum response");
                closeDB();
                return ReturnTypes::RETRY;
            }
            const bool held = swap_txb.m_state == TxStates::CREATED;
            if (0 != recordPublishing(swap_txb)) {
                closeDB();
                return ReturnTypes::RETRY;
            }
            if (0 != broadcastTx(swap_info.m_coin_to, action.m_action_id, swap_txb.m_tx_data)) {
                str_error = "Submit transaction failed";
                logEvent(swap_info.m_swap_id, EventLogTypes::WARNING, str_error);
            }
            if (held) {
                // A first send, as a newly built lock tx b's below: no retry event
                action.m_num_tries++;
                action.m_trigger_at += getActionInterval(action.m_action_type);
                std::vector<std::string> fields = {"num_tries", "trigger_at"};
                updateAction(action, &fields);
                closeDB();
                return ReturnTypes::SUCCESS;
            }
            closeDB();
            return ReturnTypes::RETRY;
        }

        if (0 != loadLockBFunding(outputs_from, spend_all_fee_rate, swap_info)) {
            closeDB();
            return 1;
        }
        closeDB();
    }

    rv =
        buildLockBTx(swap_txb, str_error, swap_info, outputs_from, fee_outputs, spend_all_fee_rate);
    if (rv != 0) {
        BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
        if (0 != openDB()) {
            return 1;
        }
        if (rv == BaseWallet::SIGN_LATER) {
            // Asked again until the lock close check above gives up on lock tx b
            int64_t remaining{0}, seconds_left{0};
            const auto ci_to = ci(swap_info.m_coin_to);
            if (ci_to && swap_info.m_lock_type == TxLockTypes::SEQUENCE_LOCK_TIME &&
                0 == lockARefundRemaining(remaining, swap_info)) {
                seconds_left = remaining - lockBMinMargin(*ci_to);
            }
            waitingForHostSignature(swap_info.m_swap_id, seconds_left, str_error);
            closeDB();
            return ReturnTypes::RETRY;
        }
        setSwapError(swap_info, "sendSwapLockBTx failed", str_error);
        closeDB();
        return ReturnTypes::REMOVE;
    }
    {
        BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
        if (0 != openDB()) {
            return 1;
        }

        // Built outside the lock, so the refund may have started meanwhile
        SwapInfo current;
        std::vector<std::string> state_field = {"state"};
        if (0 != loadSwapInfo(current, swap_info.m_swap_id, &state_field)) {
            closeDB();
            return ReturnTypes::RETRY;
        }
        if (current.m_state != SwapStates::SCRIPT_COIN_LOCKED) {
            str_error = strprintf("Invalid swap state to send lock tx b: %s",
                                  SwapStates::to_str(current.m_state));
            logEvent(swap_info.m_swap_id, EventLogTypes::WARNING, str_error);
            closeDB();
            return ReturnTypes::REMOVE;
        }
        Savepoint step(*this, "swap_step");
        if (!step.isOpen()) {
            LOGE("sendSwapLockBTx: savepoint failed.");
            closeDB();
            return ReturnTypes::RETRY;
        }
        int64_t rowid;
        if (0 != saveSwapTx(rowid, swap_txb)) {
            step.rollback();
            setSwapError(swap_info, "Failed to save tx to db", str_error);
            closeDB();
            return ReturnTypes::REMOVE;
        }

        // Increase action tries here, to avoid retry event
        action.m_num_tries++;
        action.m_trigger_at += getActionInterval(action.m_action_type);
        std::vector<std::string> fields = {"num_tries", "trigger_at"};
        updateAction(action, &fields);
        if (0 != step.release()) {
            LOGE("sendSwapLockBTx: release failed.");
            closeDB();
            return ReturnTypes::RETRY;
        }

        if (!canBroadcast(swap_info.m_coin_to)) {
            LOGW("sendSwapLockBTx: No connected server for coin %s",
                 Coins::to_str(swap_info.m_coin_to));
            closeDB();
            return ReturnTypes::SUCCESS;
        }
        if (0 != recordPublishing(swap_txb)) {
            closeDB();
            return ReturnTypes::RETRY;
        }
        if (0 != broadcastTx(swap_info.m_coin_to, action.m_action_id, swap_txb.m_tx_data)) {
            str_error = "Submit transaction failed";
            logEvent(swap_info.m_swap_id, EventLogTypes::WARNING, str_error);
        }
        closeDB();
    }
    return ReturnTypes::SUCCESS;
}

int BSXModule::loadLockBFunding(std::vector<SwapInput> &outputs_from, int64_t &spend_all_fee_rate,
                                const SwapInfo &swap_info)
{
    if (0 != loadSwapRequestOutputs(outputs_from, swap_info.m_request_id)) {
        LOGE("loadSwapRequestOutputs failed.");
        return 1;
    }
    spend_all_fee_rate = 0;
    std::vector<SwapRequestInfo> requests;
    if (0 == getSwapRequestList(requests, &swap_info.m_request_id) && requests.size() == 1 &&
        requests[0].m_spend_all) {
        spend_all_fee_rate = requests[0].m_fee_rate_from;
    }
    return 0;
}

int BSXModule::buildLockBTx(SwapTx &swap_txb, std::string &str_error, const SwapInfo &swap_info,
                            const std::vector<SwapInput> &outputs_from,
                            const std::vector<SwapFeeOutput> &fee_outputs,
                            int64_t spend_all_fee_rate)
{
    int rv{0};
    bool sign_later{false};
    try {
        auto coin_to = Coins::Coins(swap_info.m_coin_to);
        auto ci_to = ci(coin_to);
        if (!ci_to) {
            throw std::runtime_error("Invalid coin to");
        }
        swap_txb.m_swap_id = swap_info.m_swap_id;
        swap_txb.m_coin_type = coin_to;
        swap_txb.m_tx_type = TxTypes::B_LOCK;
        swap_txb.m_state = TxStates::CREATED;
        swap_txb.m_txout_value = swap_info.m_amount_to;

        auto txb = ci_to->getTransaction();

        if (0 != lockBScript(swap_txb.m_txout_script, *ci_to, swap_info)) {
            throw std::runtime_error("Pubkey sum to script failed");
        }
        auto random_position = [](size_t size) {
            int pos;
            if (0 != get_strong_random_int(pos, 0, (int)size)) {
                throw std::runtime_error("No strong random position");
            }
            return pos;
        };
        int64_t total_out = swap_info.m_amount_to;
        int64_t total_in{0};
        auto txout = txb->makeOutput();
        txout->setValue(swap_info.m_amount_to);
        *txout->script() = swap_txb.m_txout_script;
        txb->m_vout.push_back(std::move(txout));

        for (const auto &fee_output : fee_outputs) {
            auto txout = txb->makeOutput();
            txout->setValue(fee_output.m_value);
            *txout->script() = fee_output.m_script;
            txb->m_vout.insert(txb->m_vout.begin() + random_position(txb->m_vout.size()),
                               std::move(txout));
            total_out += fee_output.m_value;
        }

        int change_pos = random_position(txb->m_vout.size());
        auto txout_change = txb->makeOutput();
        if (swap_info.m_change_as_given) {
            *txout_change->script() = swap_info.m_change_script;
        } else if (0 != ci_to->convertScriptForThisChain(*txout_change->script(),
                                                         swap_info.m_change_script)) {
            throw std::runtime_error("Change script not for the chain b wallet");
        }
        txb->m_vout.insert(txb->m_vout.begin() + change_pos, std::move(txout_change));

        swap_txb.m_txout_n = -1;
        for (size_t i = 0; i < txb->m_vout.size(); i++) {
            if (*txb->m_vout[i]->script() == swap_txb.m_txout_script) {
                swap_txb.m_txout_n = i;
                break;
            }
        }
        if (swap_txb.m_txout_n == -1) {
            throw std::runtime_error("find swap txb txout n failed");
        }

        bool funded_txb{false};
        for (const auto &prevout : outputs_from) {
            auto txin = txb->makeInput();
            if (0 != txin->setPrevout(prevout.m_outpoint.get())) {
                LOGW("setPrevout failed");
                continue;
            }
            txb->m_vin.insert(txb->m_vin.begin() + random_position(txb->m_vin.size()),
                              std::move(txin));

            total_in += prevout.m_output->value();
            if (total_in < total_out) {
                continue;
            }
            txb->m_vout[change_pos]->setValue(total_in - total_out);

            std::vector<std::vector<std::vector<unsigned char>>> dummy_witness_stacks;
            for (size_t i = 0; i < txb->m_vin.size(); i++) {
                std::vector<std::vector<unsigned char>> witness_stack;
                ci_to->getP2WPKHDummyWitness(witness_stack);
                dummy_witness_stacks.push_back(witness_stack);
            }

            int64_t witness_bytes = ci_to->getWitnessStackSerialisedLength(dummy_witness_stacks);
            int64_t vsize = ci_to->getTxVSize(txb.get(), 0, witness_bytes);

            // Match core fee calc
            int64_t fee_rate =
                spend_all_fee_rate > 0 ? spend_all_fee_rate : swap_info.m_fee_rate_to;
            int64_t pay_fee{CoinInterface::feeForVSize(fee_rate, vsize)};
            int64_t change_amount = total_in - (total_out + pay_fee);
            if (change_amount < ci_to->dustThreshold()) {
                // Left to the miners: the counterparty accepts an absent
                // change output when it would have held dust.
                auto txout_change = std::move(txb->m_vout[change_pos]);
                txb->m_vout.erase(txb->m_vout.begin() + change_pos);
                vsize = ci_to->getTxVSize(txb.get(), 0, witness_bytes);
                pay_fee = CoinInterface::feeForVSize(fee_rate, vsize);
                if (total_in < total_out + pay_fee) {
                    txb->m_vout.insert(txb->m_vout.begin() + change_pos, std::move(txout_change));
                    // Add another txin
                    continue;
                }
                swap_txb.m_txout_n = -1;
                for (size_t i = 0; i < txb->m_vout.size(); i++) {
                    if (*txb->m_vout[i]->script() == swap_txb.m_txout_script) {
                        swap_txb.m_txout_n = i;
                        break;
                    }
                }
                if (swap_txb.m_txout_n == -1) {
                    throw std::runtime_error("find swap txb txout n failed");
                }
            } else {
                txb->m_vout[change_pos]->setValue(change_amount);
            }

            LOGD("buildLockBTx fee_rate, vsize, fee: %" PRId64 ", %" PRId64 ", %" PRId64, fee_rate,
                 vsize, pay_fee);
            funded_txb = true;
            break;
        }
        if (!funded_txb) {
            throw std::runtime_error("Failed to fund lock tx B");
        }
        swap_txb.m_txid.resize(32);
        rv = txb->getTxid(swap_txb.m_txid.data());
        if (rv != 0) {
            throw std::runtime_error("getTxid failed");
        }
        LOGD("Signing lock tx b: %s", hex_str(swap_txb.m_txid).c_str());

        rv = txb->to_bytes(swap_txb.m_tx_data, false, /* with_witness */ true);
        if (rv <= 0) {
            throw std::runtime_error("txb to_bytes failed");
        }

        rv = signTxDebug(swap_txb.m_tx_data, swap_info.m_coin_to, swap_info, str_error);
        sign_later = rv == BaseWallet::SIGN_LATER;
        if (rv != 0) {
            throw std::runtime_error(strprintf("Failed to sign lock tx b: %s", str_error));
        }
        if (0 != ci_to->getTxid(swap_txb.m_txid, swap_txb.m_tx_data)) {
            throw std::runtime_error("getTxid failed");
        }
    } catch (const std::exception &e) {
        str_error = e.what();
        return sign_later ? BaseWallet::SIGN_LATER : 1;
    }
    return 0;
}

bool BSXModule::lockBPresignWanted(const SwapInfo &swap_info)
{
    if (swap_info.m_state != SwapStates::ACCEPTED &&
        swap_info.m_state != SwapStates::SCRIPT_COIN_LOCKED) {
        return false;
    }
    SwapTx lock_b_tx;
    std::vector<std::string> fields = {"state"};
    return 2 == loadSwapTx(lock_b_tx,
                           {FilterData("swap_id", swap_info.m_swap_id),
                            FilterData("tx_type", int(TxTypes::B_LOCK))},
                           &fields);
}

int BSXModule::signSwapLockBTx(Action &action)
{
    const SwapId &swap_id = action.m_linked_id;
    LOGI("signSwapLockBTx %s", hex_str(swap_id).c_str());
    std::string str_error;
    SwapInfo swap_info;
    SwapTx swap_txb;
    std::vector<SwapInput> outputs_from;
    std::vector<SwapFeeOutput> fee_outputs;
    int64_t spend_all_fee_rate{0};
    {
        BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
        if (0 != openDB()) {
            return ReturnTypes::RETRY;
        }
        if (0 != loadSwapInfo(swap_info, swap_id)) {
            LOGE("loadSwapInfo failed.");
            closeDB();
            return ReturnTypes::RETRY;
        }
        if (!lockBPresignWanted(swap_info) || 0 != loadSwapFees(fee_outputs, swap_info) ||
            0 != loadLockBFunding(outputs_from, spend_all_fee_rate, swap_info)) {
            closeDB();
            return ReturnTypes::REMOVE;
        }
        closeDB();
    }

    const int rv =
        buildLockBTx(swap_txb, str_error, swap_info, outputs_from, fee_outputs, spend_all_fee_rate);
    if (rv == BaseWallet::SIGN_LATER) {
        return ReturnTypes::RETRY;
    }
    BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
    if (0 != openDB()) {
        return ReturnTypes::RETRY;
    }
    if (rv != 0) {
        // The send action builds it again, and a refusal there ends the swap
        str_error = "Lock tx b not signed ahead: " + str_error;
        logEvent(swap_id, EventLogTypes::WARNING, str_error);
        closeDB();
        return ReturnTypes::REMOVE;
    }
    // Built outside the lock: the swap may have moved on, or the send action built its own
    SwapInfo current;
    std::vector<std::string> state_field = {"state"};
    if (0 != loadSwapInfo(current, swap_id, &state_field)) {
        closeDB();
        return ReturnTypes::RETRY;
    }
    swap_info.m_state = current.m_state;
    int64_t rowid;
    if (lockBPresignWanted(swap_info) && 0 != saveSwapTx(rowid, swap_txb)) {
        LOGE("signSwapLockBTx: saveSwapTx failed.");
        closeDB();
        return ReturnTypes::RETRY;
    }
    closeDB();
    return ReturnTypes::REMOVE;
}

int BSXModule::signSwapLockBSpendTx(SwapTx &lock_b_spend_tx, SwapInfo swap_info,
                                    const SwapId &swap_id)
{
    LOGI("signSwapLockBSpendTx %s", hex_str(swap_id).c_str());

    int rv{0};
    std::string str_error;
    SwapTx lock_b_tx;
    std::vector<FilterData> filters = {FilterData("swap_id", swap_id),
                                       FilterData("tx_type", int(TxTypes::B_LOCK))};

    std::vector<unsigned char> key_id_bl(20);
    secure_bytes kbsl, kbsf;

    // getSigningKey must run with no locks
    // TODO: Should kbsl always be stored internally?
    if (swap_info.m_Kbl.size() != 33 ||
        0 != get_pubkeyid(key_id_bl.data(), swap_info.m_Kbl.data()) ||
        0 != getSigningKeySL(kbsl, swap_info.m_coin_to, key_id_bl)) {
        rv = 1;
        // Set swap error later when db is open
    }
    {
        BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
        openDB();
        if (rv != 0) {
            reportSwapError(swap_id, "Failed to load kbsl signing key", str_error);
            closeDB();
            return rv;
        }

        std::vector<unsigned char> kbsf_sealed;
        rv = loadSwapKey(kbsf_sealed, swap_id, KeyTypes::KBSF);
        if (0 == rv) {
            rv = unsealSwapKey(kbsf, kbsf_sealed, swap_id, KeyTypes::KBSF);
        }
        if (0 != rv) {
            reportSwapError(swap_id, "Failed to load kbsf signing key", str_error);
            closeDB();
            return 1;
        }

        if (0 != loadSwapTx(lock_b_tx, filters)) {
            reportSwapError(swap_id, "Failed to load swap lock b tx", str_error);
            closeDB();
            return 1;
        }
        const std::vector<std::span<const unsigned char>> vkeys = {kbsl, kbsf};

        std::vector<SwapFeeOutput> spend_fee_outputs;
        if (!swap_info.m_lock_spend_b_fee_outputs.empty() &&
            0 != decodeFeeOutputs(spend_fee_outputs, swap_info.m_lock_spend_b_fee_outputs)) {
            reportSwapError(swap_id, "Failed to decode the lock tx b spend's fee outputs", "");
            closeDB();
            return 1;
        }
        auto ci_to = ci(swap_info.m_coin_to);
        rv = ci_to->createBLockSpendTx(lock_b_spend_tx, swap_info, lock_b_tx, vkeys, str_error,
                                       false, spend_fee_outputs);
        if (rv != 0) {
            reportSwapError(swap_id, "createBLockSpendTx Failed", str_error);
            closeDB();
            return 1;
        }

        int64_t rowid;
        if (0 != saveSwapTx(rowid, lock_b_spend_tx)) {
            reportSwapError(swap_id, "Failed to save lock tx b spend tx to db", str_error);
            closeDB();
            return 1;
        }
        closeDB();
    }
    return 0;
}

bool BSXModule::lockBByViewKey(const SwapId &swap_id)
{
    BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
    if (0 != openDB()) {
        return false;
    }
    SwapInfo swap_info;
    std::vector<std::string> fields = {"coin_to"};
    const bool loaded = 0 == loadSwapInfo(swap_info, swap_id, &fields);
    closeDB();
    auto ci_to = loaded ? ci(swap_info.m_coin_to) : nullptr;
    return ci_to && ci_to->viewKeyChain();
}

int BSXModule::endSweptLockB(const SwapId &swap_id, int coin_type, int tx_type)
{
    LOGI("Swap %s's lock tx b is already swept", hex_str(swap_id).c_str());
    SwapTx swept;
    swept.m_swap_id = swap_id;
    swept.m_coin_type = coin_type;
    swept.m_tx_type = tx_type;
    return tx_type == TxTypes::B_LOCK_SPEND ? swapLockBSpendTxConfirmed(swept)
                                            : swapLockBRefundTxConfirmed(swept);
}

int BSXModule::sendSwapLockBSpendTx(Action &action)
{
    const auto &swap_id = action.m_linked_id;
    LOGI("sendSwapLockBSpendTx %s", hex_str(swap_id).c_str());
    if (lockBByViewKey(swap_id)) {
        return sendLockBSweepTx(action, TxTypes::B_LOCK_SPEND);
    }

    int rv;
    SwapInfo swap_info; // Only loaded if signing tx
    SwapTx lock_b_spend_tx;
    std::vector<FilterData> filters = {FilterData("swap_id", swap_id),
                                       FilterData("tx_type", int(TxTypes::B_LOCK_SPEND))};
    bool have_spend_tx{true};
    {
        BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
        openDB();
        if (0 != loadSwapTx(lock_b_spend_tx, filters)) {
            // setSwapError(swap_info, "Failed to load swap lock b spend tx",
            // str_error);
            LOGD("sendSwapLockBSpendTx: Failed to load swap lock b spend tx");
            have_spend_tx = false;
            rv = loadSwapInfo(swap_info, swap_id);
            if (0 != rv) {
                LOGE("loadSwapInfo failed.");
                closeDB();
                return ReturnTypes::RETRY;
            }
        }
        closeDB();
    }

    if (!have_spend_tx) {
        if (0 != signSwapLockBSpendTx(lock_b_spend_tx, swap_info, swap_id)) {
            //setSwapError(swap_info, "Failed to sign lock tx b spend tx", str_error);
            return ReturnTypes::RETRY;
        }
    }

    LOGD("LockBSpendTxid %s", hex_str(lock_b_spend_tx.m_txid).c_str());

    // Increase action tries here, to avoid retry event
    action.m_num_tries++;
    action.m_trigger_at += getActionInterval(action.m_action_type);
    std::vector<std::string> fields = {"num_tries", "trigger_at"};
    {
        BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
        openDB();
        updateAction(action, &fields);
        closeDB();
    }

    auto coin_type = Coins::Coins(lock_b_spend_tx.m_coin_type);
    if (!canBroadcast(coin_type)) {
        LOGW("sendSwapLockBSpendTx: No connected server for coin %s", Coins::to_str(coin_type));
        return ReturnTypes::SUCCESS;
    }
    {
        BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
        if (0 == openDB()) {
            const bool recorded = 0 == recordPublishing(lock_b_spend_tx);
            closeDB();
            if (recorded) {
                broadcastTx(coin_type, action.m_action_id, lock_b_spend_tx.m_tx_data);
            }
        }
    }
    return ReturnTypes::SUCCESS;
}

int BSXModule::sendSwapLockBRefundTx(Action &action)
{
    const auto &swap_id = action.m_linked_id;
    LOGI("sendSwapLockBRefundTx %s", hex_str(swap_id).c_str());
    if (lockBByViewKey(swap_id)) {
        return sendLockBSweepTx(action, TxTypes::B_LOCK_REFUND);
    }
    BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);

    SwapTx lock_b_refund_tx;
    std::vector<FilterData> filters;
    filters.emplace_back("swap_id", swap_id);
    filters.emplace_back("tx_type", int(TxTypes::B_LOCK_REFUND));

    openDB();
    if (0 != loadSwapTx(lock_b_refund_tx, filters)) {
        // setSwapError(swap_info, "Failed to load swap lock b spend tx", str_error);
        // closeDB();
        // return ReturnTypes::REMOVE;
        LOGW("sendSwapLockBRefundTx: Failed to load swap lock b refund tx");
        closeDB();
        return ReturnTypes::RETRY;
    }
    LOGD("LockBRefundTxid %s", hex_str(lock_b_refund_tx.m_txid).c_str());

    // Increase action tries here, to avoid retry event
    action.m_num_tries++;
    action.m_trigger_at += getActionInterval(action.m_action_type);
    std::vector<std::string> fields = {"num_tries", "trigger_at"};
    updateAction(action, &fields);

    closeDB();

    auto coin_type = Coins::Coins(lock_b_refund_tx.m_coin_type);
    if (!canBroadcast(coin_type)) {
        LOGW("sendSwapLockBRefundTx: No connected server for coin %s", Coins::to_str(coin_type));
        return ReturnTypes::SUCCESS;
    }
    if (0 == openDB()) {
        const bool recorded = 0 == recordPublishing(lock_b_refund_tx);
        closeDB();
        if (recorded) {
            broadcastTx(coin_type, action.m_action_id, lock_b_refund_tx.m_tx_data);
        }
    }
    return ReturnTypes::SUCCESS;
}

int BSXModule::requestBlockHeader(int coin_type, const std::vector<unsigned char> &block_hash)
{
    LOGD("requestBlockHeader %s %s", Coins::to_str(coin_type), hex_str(block_hash).c_str());

    auto it = m_headers_requested.find(block_hash);

    if (it != m_headers_requested.end()) {
        if (it->second + m_header_request_timeout_seconds < getTime()) {
            LOGW("requestBlockHeader %s %s request timed out", Coins::to_str(coin_type),
                 hex_str(block_hash).c_str());
        } else {
            LOGW("requestBlockHeader %s %s already requested", Coins::to_str(coin_type),
                 hex_str(block_hash).c_str());
            return 1;
        }
    }
    npb::BlockHeader header_msg;
    header_msg.coin_type = coin_type;
    header_msg.block_hash = block_hash;
    header_msg.block_height = 0;
    if (0 != sendMessage(header_msg)) {
        LOGE("sendMessage failed.");
        return 1;
    }
    m_headers_requested[block_hash] = getTime();
    return 0;
}

void BSXModule::expireHeaderRequests(std::map<std::vector<unsigned char>, int64_t> &requested,
                                     int64_t now)
{
    std::erase_if(requested, [now](const auto &request) {
        return request.second + m_header_request_timeout_seconds < now;
    });
}

void BSXModule::requestHeaderRoots(int64_t now)
{
    for (auto &c_i : coinInterfaces()) {
        const int coin_type = c_i->coinType();
        if (!c_i->m_bridge_supported || !c_i->verifiesStake()) {
            continue;
        }
        auto it = m_header_roots_requested.find(coin_type);
        if (it != m_header_roots_requested.end() &&
            now - it->second < m_settings.m_resend_msg_seconds) {
            continue;
        }
        const int anchor_height = c_i->anchorHeight();
        c_i->assertDbLockHeld();
        if (m_commitment_checks.count(coin_type) || !c_i->needsChainCommitment(anchor_height)) {
            continue;
        }
        npb::HeaderRootRequest request;
        request.coin_id = coin_type;
        request.height = anchor_height;
        if (0 != sendMessage(request)) {
            LOGW("requestHeaderRoots: %s header root request not sent", c_i->coinTicker());
            continue;
        }
        LOGI("Requested %s header root at height %d", c_i->coinTicker(), anchor_height);
        m_header_roots_requested[coin_type] = now;
    }
}

int BSXModule::nostrKey(secure_bytes &key)
{
    if (m_nostr_key.empty()) {
        secure_bytes made(32);
        int rv = 0;
        do {
            rv = get_strong_random_bytes(made.data(), made.size());
        } while (rv == 0 && !secp256k1_ec_seckey_verify(m_ctx, made.data()));
        if (rv != 0) {
            return 1;
        }
        m_nostr_key = made;
    }
    key = m_nostr_key;
    return 0;
}

int BSXModule::configureNostrBridge(nostr::NostrTransport &link, const CertVerifier &cert_verifier)
{
    if (m_settings.m_bridge_pubkey.size() != 33) {
        LOGE("Bridge pubkey is not set");
        return 1;
    }
    nostr::TransportOptions options;
    options.relays = m_settings.m_nostr_relays;
    options.proxy = m_settings.m_proxy;
    options.cert_verifier = cert_verifier;
    options.prepare_tls = [this](const std::string &host, uint16_t port, TlsOptions &tls) {
        return applyTrustAnchors(host, port, tls);
    };
    if (0 != nostr::derivedXonlyPubkey(options.peer_pubkey, m_ctx,
                                       m_settings.m_bridge_pubkey.data()) ||
        0 != nostrKey(options.seckey)) {
        return 1;
    }
    return link.configure(options);
}

void BSXModule::updateBridge(int64_t now)
{
    if (!m_bridge_enabled) {
        return;
    }
    if (m_running && !m_bridge->isConnected()) {
        if (m_bridge->maintain(now)) {
            endBridgeStartup();
        }
        return;
    }
    while (m_running && m_bridge->hasReceived()) {
        BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
        try {
            processMessage();
        } catch (const std::exception &e) {
            LOGE("processMessage: dropped malformed message: %s", e.what());
        }
    }
    if (!m_running) {
        return;
    }
    if (m_bridge->m_state != 0) {
        {
            BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
            retryHeldSwapSetups(now);
        }
        sendKeepAlive(now);
        return;
    }
    // The reply is a round trip away, and older glues score a repeat handshake
    if (now - m_bridge->m_last_handshake < HANDSHAKE_RESEND_SECONDS) {
        return;
    }
    npb::Handshake msg;
    if (0 != initHandshake(msg)) {
        LOGE("initHandshake failed.");
        return;
    }
    msg.version = MBSX_PROTOCOL_VERSION;
    {
        BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
        if (0 != openDB()) {
            return;
        }
        const int rv = serverSettingsHash(msg.server_settings_hash);
        closeDB();
        if (rv != 0) {
            LOGE("serverSettingsHash failed.");
            return;
        }
    }

    if (0 != sendMessage(msg)) {
        LOGE("sendMessage failed.");
        return;
    }
    m_bridge->m_last_handshake = now;
    m_last_keepalive = now;
}

void BSXModule::sendKeepAlive(int64_t now)
{
    if (!m_bridge->wantsKeepalive() || now - m_last_keepalive < m_settings.m_keepalive_seconds) {
        return;
    }
    npb::KeepAlive msg;
    if (0 != sendMessage(msg)) {
        LOGW("sendKeepAlive: not sent");
        return;
    }
    m_last_keepalive = now;
}

void BSXModule::update()
{
#if defined(__EMSCRIPTEN__) && !defined(__EMSCRIPTEN_PTHREADS__)
    m_update_fiber = CoopThread::this_id().value();
#else
    m_update_thread = std::this_thread::get_id();
#endif
    int64_t now = getTime();

    // Here rather than where the anchors changed: reset() joins the listener
    // thread and this loop reconnects on its own, so two threads doing it to one
    // client would double join and race the transport swap.
    if (m_reload_anchors.exchange(false)) {
        for (auto &ci : coinInterfaces()) {
            for (auto &client : ci->electrumServers()) {
                if (!client->active()) {
                    continue;
                }
                if (0 != loadServerAnchors(*client)) {
                    LOGW("Unable to reload trust anchors: %s %s", ci->coinTicker(),
                         client->m_host.c_str());
                    continue;
                }
                if (!client->usesAnchors()) {
                    continue;
                }
                LOGI("Reconnecting %s %s for new trust anchors", ci->coinTicker(),
                     client->m_host.c_str());
                client->clearPending();
                client->reset(now);
            }
        }
    }
    // The chain work below never waits on the glue: refunds and redeems don't need it
    updateBridge(now);

    if (m_running && now - m_last_checked_watched > m_settings.m_check_update_seconds) {
        m_last_checked_watched = now;
        const bool poll = now - m_last_polled >= m_settings.m_electrum_poll_seconds;
        if (poll) {
            m_last_polled = now;
        }
        checkActions(now);
        checkDeposits(now);
        {
            BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
            if (poll) {
                checkWatched(now);
            }
            checkViewKeyLocks();
            checkXmrWallets(now);
            checkSwapRecoveryAsk();
            if (poll) {
                checkDepositWatches(now);
                checkAccountWallets(now);
            }
            for (auto &ci : coinInterfaces()) {
                ci->checkBlockRequests(now);
            }
            checkChainAnchors(now);
            checkChainCommitments(now);
            std::erase_if(m_broadcasts, [&](const auto &entry) {
                return now - entry.second.m_started > m_broadcast_expiry;
            });
            for (auto it = m_pending_sends.begin(); it != m_pending_sends.end();) {
                it = m_broadcasts.count(it->first) ? std::next(it) : m_pending_sends.erase(it);
            }
            expireHeaderRequests(m_headers_requested, now);
            requestHeaderRoots(now);
            checkActiveSwaps(now);
            expireSwapData(now);
        }
        revokeDeadRequests(now);
    }

    if (m_running && m_settings.m_expire_data && now - m_last_expired > m_expire_check_seconds) {
        expireData(now);
        m_last_expired = now;
    }

    for (auto &ci : coinInterfaces()) {
        if (!m_running) {
            return;
        }
        rotateElectrumServers(*ci, now);
        if (auto node = ci->nodeClient()) {
            storeNodeScan(*ci, *node);
        }
        for (auto &client : ci->chainClients()) {
            if (!m_running) {
                return;
            }
            if (!client->active()) {
                continue;
            }
            client->update(now);
            for (size_t i = 0; i < 9999; ++i) {
                if (!m_running) {
                    return;
                }
                std::shared_ptr<ElectrumResponse> electrum_response;
                {
                    BSX_SCOPED_LOCK lock(client->m_mtx_response);
                    if (client->m_responses.empty()) {
                        break;
                    }
                    electrum_response = client->m_responses.front();
                    client->m_responses.pop_front();
                }
                try {
                    processElectrumResponse(electrum_response);
                } catch (const std::exception &e) {
                    LOGE("processElectrumResponse %s: dropped malformed reply: %s",
                         Coins::to_str(electrum_response->m_coin_type), e.what());
                }
            }
        }
    }
    std::vector<std::pair<const char *, std::string>> anchor_messages;
    bool responses_queued = false;
    {
        BSX_SCOPED_LOCK lock(m_mtx_view_key_chains);
        for (auto &[coin_type, chain] : m_view_key_chains) {
            chain->update(now);
            publishViewKeyInfo(coin_type, *chain);
            responses_queued = responses_queued || chain->responsesQueued();
            const int state = chain->anchorState();
            int &logged = m_view_key_anchor_logged[coin_type];
            if (logged != state) {
                LOGD("Coin %s anchor at %llu %s", Coins::to_str(coin_type),
                     (unsigned long long)chain->anchorHeight(), ViewKeyAnchorStates::to_str(state));
                logged = state;
            }
            int &shown = m_view_key_anchor_states[coin_type];
            if (state == ViewKeyAnchorStates::DISPUTED && shown != state) {
                anchor_messages.emplace_back(
                    "warning",
                    strprintf("The %s daemons have a different block %llu than the "
                              "swap server. They are not trusted until they agree; "
                              "check the daemons.",
                              Coins::to_str(coin_type), (unsigned long long)chain->anchorHeight()));
                shown = state;
            } else if (state == ViewKeyAnchorStates::VERIFIED &&
                       shown == ViewKeyAnchorStates::DISPUTED) {
                anchor_messages.emplace_back(
                    "info",
                    strprintf("The %s daemons agree with the swap server again about "
                              "block %llu",
                              Coins::to_str(coin_type), (unsigned long long)chain->anchorHeight()));
                shown = state;
            } else if (state == ViewKeyAnchorStates::VERIFIED) {
                shown = state;
            }
        }
    }
    if (responses_queued) {
        std::lock_guard<std::mutex> lk(m_mtx_cv);
        m_data_woken = true;
    }
    for (const auto &[type, message] : anchor_messages) {
        if (0 == strcmp(type, "warning")) {
            LOGW("%s", message.c_str());
        } else {
            LOGI("%s", message.c_str());
        }
        notifyMessage(type, message);
    }
    if (m_running) {
        BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
        checkDepositScans(now);
        checkViewKeyDepositScans(now);
    }
    saveViewKeyChainCaches();
    notifyBalances();
}

void BSXModule::mainLoop()
{
    LOGD("mainLoop, thread %s: Starting", thread_id_str().c_str());

    while (m_running) {
        const auto started = std::chrono::steady_clock::now();
        update();

        std::unique_lock<std::mutex> lk(m_mtx_cv);
        // A stream of replies still leaves this much between updates for everything else
        coopWait(lk, m_cv, UPDATE_MIN_GAP_MS, [this] { return !m_running.load(); });
        const auto left =
            std::chrono::duration_cast<std::chrono::milliseconds>(
                started + std::chrono::milliseconds(1000) - std::chrono::steady_clock::now())
                .count();
        coopWait(lk, m_cv, (int)std::max<int64_t>(left, 0),
                 [this] { return !m_running.load() || m_data_woken.load(); });
        m_data_woken = false;
        if (!m_running) {
            LOGD("mainLoop, thread %s: Shutdown detected.", thread_id_str().c_str());
        }
    }
}

// The glue drops anything that arrives before it has processed our handshake,
// so nothing but the handshake goes out until its reply is in.  m_state is
// reset on every reconnect.
bool BSXModule::handshakeReady(int wait_ms)
{
    if (!m_bridge_enabled) {
        return true;
    }
    // The reply is processed by update(), which a wait on its own thread would hold up
#if defined(__EMSCRIPTEN__) && !defined(__EMSCRIPTEN_PTHREADS__)
    if (CoopThread::this_id().value() == m_update_fiber.load()) {
        wait_ms = 0;
    }
#else
    if (std::this_thread::get_id() == m_update_thread.load()) {
        wait_ms = 0;
    }
#endif
    for (int waited = 0; waited < wait_ms && m_running && m_bridge->m_state == 0; waited += 100) {
        coopPause(100);
    }
    return m_bridge->m_state != 0;
}

int BSXModule::connectionProtocolVersion() const
{
    const int version = m_glue_protocol_version;
    return version > 0 ? version : MBSX_PROTOCOL_VERSION;
}

int BSXModule::encryptToGlue(std::vector<unsigned char> &smsg_msg,
                             const std::vector<unsigned char> &payload, int64_t timestamp)
{
    bsx::smsg::EncryptOptions encrypt_options;
    encrypt_options.timestamp = timestamp;
    encrypt_options.difficulty_target = 0x2100ffff;
    return smsg::encrypt(smsg_msg, identityKey(), m_settings.m_bridge_pubkey, payload, this,
                         &encrypt_options);
}

int BSXModule::sendMessage(const npb::NonProtobuf &msg, std::vector<unsigned char> *smsg_id,
                           int64_t timestamp)
{
    if (msg.messageType() != npb::GLUE_HANDSHAKE && !handshakeReady(0)) {
        LOGW("sendMessage: type %d held back, server handshake pending", msg.messageType());
        return 1;
    }

    std::vector<unsigned char> vec_message, smsg_msg;
    vec_message.push_back(msg.messageType());
    if (0 != msg.to_bytes(vec_message, true)) {
        LOGE("sendMessage failed to encode message type %d", msg.messageType());
        return 1;
    }

    int rv = encryptToGlue(smsg_msg, vec_message, timestamp > 0 ? timestamp : getTime());
    if (rv != 0) {
        LOGE("sendMessage failed to encrypt message");
        return rv;
    }

    unsigned char sent_id[smsg::SMSG_ID_LEN];
    if (0 != smsg::getID(sent_id, smsg_msg.data(), smsg_msg.size())) {
        LOGE("sendMessage failed to read the message id");
        return 1;
    }
    if (smsg_id) {
        smsg_id->assign(sent_id, sent_id + sizeof(sent_id));
    }
    if (m_settings.m_debug) {
        LOGD("Sending SMSG type: %d, id: %s", msg.messageType(),
             hex_str(sent_id, sizeof(sent_id)).c_str());
    }

    return msg.messageType() == npb::GLUE_HANDSHAKE ? m_bridge->sendHandshake(smsg_msg)
                                                    : m_bridge->send(smsg_msg);
}

// How far this device's clock may run ahead of the glue's before a message counts as expired
static const int64_t SMSG_CLOCK_SKEW_SECONDS = 10 * 60;

int BSXModule::decodeGlueMessage(std::vector<unsigned char> &msg_id,
                                 std::vector<unsigned char> &data,
                                 const std::vector<unsigned char> &encoded_data, bool check_expiry)
{
    std::vector<unsigned char> pk_from;
    int rv = smsg::decrypt(data, pk_from, identityKey(), encoded_data, this);
    if (rv != 0) {
        LOGE("BSXModule::processMessage decrypt failed.");
        return 1;
    }
    if (pk_from != m_settings.m_bridge_pubkey) {
        LOGE("BSXModule::processMessage unknown pubkey.");
        return 2;
    }
    if (check_expiry && smsg::expired(encoded_data.data(), encoded_data.size(), getTime(),
                                      SMSG_CLOCK_SKEW_SECONDS)) {
        LOGE("BSXModule::processMessage expired message.");
        return 5;
    }

    msg_id.resize(28);
    if (0 != bsx::smsg::getID(msg_id.data(), encoded_data.data(), encoded_data.size())) {
        LOGE("BSXModule::processMessage smsg::getID failed.");
        return 3;
    }
    return 0;
}

int BSXModule::processMessage()
{
    std::vector<unsigned char> msg_id, data, encoded_data;
    if (!m_bridge->popReceived(encoded_data)) {
        return 1;
    }
    int rv = decodeGlueMessage(msg_id, data, encoded_data, true);
    if (rv != 0) {
        return rv;
    }
    if (!data.empty() && data[0] != npb::GLUE_HANDSHAKE && !handshakeReady(0)) {
        LOGW("processMessage: type %d dropped, server handshake pending", data[0]);
        return 4;
    }
    return dispatchMessage(msg_id, data);
}

int BSXModule::readOwnMessage(int64_t &sent_at, std::vector<unsigned char> &payload,
                              const std::vector<unsigned char> &received, int msg_type)
{
    constexpr size_t SIG_LEN = 65;
    if (received.size() < 8 + SIG_LEN + 1 || received[8 + SIG_LEN] != msg_type ||
        m_settings.m_bridge_pubkey.size() != 33) {
        return 1;
    }
    sent_at = 0;
    for (size_t i = 0; i < 8; i++) {
        sent_at = (sent_at << 8) | received[i];
    }
    payload.assign(received.begin() + 8 + SIG_LEN, received.end());
    std::vector<unsigned char> signer, own;
    if (0 != smsg::recoverSender(signer, received.data() + 8, sent_at,
                                 m_settings.m_bridge_pubkey.data(), payload.data(), payload.size(),
                                 this) ||
        0 != getIdentityPubkey(own) || signer != own) {
        return 1;
    }
    return 0;
}

template <typename T> static void readAcceptFields(OfferData &offer, const T &accept)
{
    offer.m_pubkey_a = accept.pubkey_a;
    offer.m_pubkey_b = accept.pubkey_b;
    offer.m_kbs_dleag = accept.kbs_dleag;
    offer.m_kbv = accept.kbv;
    offer.m_accept_utxos = accept.utxos;
    offer.m_change_script = accept.change_script;
    offer.m_coin_to_dest = accept.coin_to_dest;
}

int BSXModule::readRecoveredSwap(RecoveredSwap &out, const npb::SwapRecovery &entry)
{
    if (0 != readOwnMessage(out.m_request_at, out.m_request_payload, entry.request,
                            npb::GLUE_SWAP_REQUEST) ||
        0 != out.m_request.from_bytes(out.m_request_payload.data() + 1,
                                      out.m_request_payload.size() - 1)) {
        LOGE("Swap recovery: the request is not this app's");
        return 1;
    }
    // payloadId reads only the smsg id's time, which leads it big-endian
    std::vector<unsigned char> request_time(8);
    for (size_t i = 0; i < 8; i++) {
        request_time[i] = (unsigned char)(out.m_request_at >> (56 - 8 * i));
    }
    if (0 != npb::payloadId(out.m_request_id, npb::GLUE_SWAP_REQUEST, request_time,
                            out.m_request_payload.data() + 1, out.m_request_payload.size() - 1)) {
        return 1;
    }

    std::vector<unsigned char> offer_msg_id, offer_id;
    if (0 != decodeGlueMessage(offer_msg_id, out.m_offer_payload, entry.offer, false) ||
        out.m_offer_payload.empty() ||
        (out.m_offer_payload[0] != npb::GLUE_PRIVATE_OFFER &&
         out.m_offer_payload[0] != npb::GLUE_BRIDGED_OFFER) ||
        0 != npb::payloadId(offer_id, out.m_offer_payload[0], offer_msg_id,
                            out.m_offer_payload.data() + 1, out.m_offer_payload.size() - 1)) {
        LOGE("Swap recovery: the offer is not the server's");
        return 1;
    }

    const bool bridged = out.m_offer_payload[0] == npb::GLUE_BRIDGED_OFFER;
    std::vector<unsigned char> accept_payload, accepted_offer_id;
    OfferData &accepted = out.m_accepted;
    if (0 != readOwnMessage(accepted.m_accepted_at, accept_payload, entry.accept,
                            bridged ? npb::GLUE_BRIDGE_ACCEPT : npb::GLUE_PRIVATE_ACCEPT)) {
        LOGE("Swap recovery: the accept is not this app's");
        return 1;
    }
    if (bridged) {
        npb::BridgeAccept accept;
        if (0 != accept.from_bytes(accept_payload.data() + 1, accept_payload.size() - 1)) {
            return 1;
        }
        accepted_offer_id = accept.bridged_offer_id;
        readAcceptFields(accepted, accept);
    } else {
        npb::PrivateAccept accept;
        if (0 != accept.from_bytes(accept_payload.data() + 1, accept_payload.size() - 1)) {
            return 1;
        }
        accepted_offer_id = accept.private_offer_id;
        readAcceptFields(accepted, accept);
    }
    if (accepted_offer_id != offer_id) {
        LOGE("Swap recovery: the accept names another offer");
        return 1;
    }

    // The offer's time checks are the ones it passed when the app accepted it
    if (0 != readOffer(out.m_offer, offer_id, out.m_offer_payload, accepted.m_accepted_at)) {
        LOGE("Swap recovery: the offer was not open at the accept");
        return 1;
    }
    if (out.m_offer.m_request_id != out.m_request_id) {
        LOGE("Swap recovery: the offer answers another request");
        return 1;
    }
    int64_t sent_at{0};
    if (!entry.sign.empty() &&
        0 != readOwnMessage(sent_at, out.m_sign_payload, entry.sign, npb::GLUE_SWAP_SIGN)) {
        LOGE("Swap recovery: the sign is not this app's");
        return 1;
    }
    if (!entry.release.empty() && 0 != readOwnMessage(sent_at, out.m_release_payload, entry.release,
                                                      npb::GLUE_SWAP_RELEASE)) {
        LOGE("Swap recovery: the release is not this app's");
        return 1;
    }

    for (size_t o = 0; o < entry.smsgs.size();) {
        int64_t len{0};
        const int lv = decode_varint(len, entry.smsgs.data() + o, entry.smsgs.size() - o);
        if (lv < 1 || len <= 0 || (uint64_t)len > entry.smsgs.size() - o - lv) {
            LOGE("Swap recovery: the server's messages are malformed");
            return 1;
        }
        o += lv;
        const std::vector<unsigned char> encoded(entry.smsgs.begin() + o,
                                                 entry.smsgs.begin() + o + len);
        o += len;
        std::vector<unsigned char> msg_id, data;
        if (0 != decodeGlueMessage(msg_id, data, encoded, false) || data.empty()) {
            LOGE("Swap recovery: a cached message is not the server's");
            return 1;
        }
        if (data[0] == npb::GLUE_SWAP_SETUP && out.m_setup_at == 0 &&
            0 != smsg::getTimestamp(out.m_setup_at, encoded.data(), encoded.size())) {
            return 1;
        }
        out.m_glue_messages.emplace_back(std::move(msg_id), std::move(data));
    }
    return 0;
}

int BSXModule::processSwapRecovery(const std::vector<unsigned char> &msg_id,
                                   const std::vector<unsigned char> &data)
{
    npb::SwapRecovery entry;
    if (0 != entry.from_bytes(data.data() + 1, data.size() - 1)) {
        LOGE("processSwapRecovery: failed to decode SwapRecovery");
        return 4;
    }
    if (!m_swap_recovery_requested) {
        LOGW("Swap recovery: entry %d of %d refused, no recovery was asked for", entry.index + 1,
             entry.count);
        return 4;
    }
    if (0 != noteSwapRecoveryEntry(entry.index, entry.count)) {
        LOGE("processSwapRecovery: recording the answer failed");
    }
    if (entry.count == 0) {
        LOGI("Swap recovery: the server holds no open swaps");
        return 0;
    }
    RecoveredSwap recovered;
    if (0 != readRecoveredSwap(recovered, entry)) {
        LOGE("Swap recovery: entry %d of %d refused", entry.index + 1, entry.count);
        return 4;
    }
    const std::string request_hex = hex_str(recovered.m_request_id);
    if (0 != openDB()) {
        return 1;
    }
    std::vector<SwapRequestInfo> requests;
    std::vector<Action> queued;
    const std::vector<FilterData> filters = {
        FilterData("linked_id", recovered.m_request_id),
        FilterData("action_type", (int64_t)ActionTypes::RECOVER_SWAP)};
    if (0 != getSwapRequestList(requests, &recovered.m_request_id) ||
        0 != getActions(queued, filters)) {
        closeDB();
        return 1;
    }
    if (!requests.empty() || !queued.empty()) {
        LOGI("Swap recovery: request %s is already here", request_hex.c_str());
        closeDB();
        return ReturnTypes::DUPLICATE;
    }
    Action new_action =
        initAction(Concepts::SWAP_REQUEST, recovered.m_request_id, ActionTypes::RECOVER_SWAP);
    new_action.m_action_data = data;
    int64_t rowid;
    int rv = saveAction(rowid, new_action);
    closeDB();
    if (0 != rv) {
        LOGE("processSwapRecovery: saveAction failed.");
        return 1;
    }
    LOGI("Swap recovery: recovering request %s", request_hex.c_str());
    return 0;
}

int BSXModule::recoverSwap(Action &action)
{
    npb::SwapRecovery entry;
    RecoveredSwap recovered;
    if (action.m_action_data.size() < 2 ||
        0 != entry.from_bytes(action.m_action_data.data() + 1, action.m_action_data.size() - 1) ||
        0 != readRecoveredSwap(recovered, entry)) {
        LOGE("recoverSwap: unreadable entry");
        return ReturnTypes::REMOVE;
    }
    npb::SwapRequest &sr = recovered.m_request;
    OfferData &accepted = recovered.m_accepted;
    const std::string request_hex = hex_str(recovered.m_request_id);
    if (sr.protocol_version < MBSX_MIN_PROTOCOL_VERSION ||
        sr.protocol_version > MBSX_PROTOCOL_VERSION) {
        LOGE("recoverSwap: request %s's version %d is outside %d to %d", request_hex.c_str(),
             sr.protocol_version, MBSX_MIN_PROTOCOL_VERSION, MBSX_PROTOCOL_VERSION);
        return ReturnTypes::REMOVE;
    }
    const bool leads = recovered.m_offer.m_coin_from == sr.coin_type_from;

    // Unlocked, as recordAccept derives them: the day key count is found from pubkey_a
    OfferData derived = recovered.m_offer;
    derived.m_accepted_at = accepted.m_accepted_at;
    derived.m_kbv = accepted.m_kbv;
    bool found{false};
    for (int count = 1; count <= MAX_RECOVERY_DAY_KEY_COUNT; count++) {
        std::vector<unsigned char> pubkey_a;
        if (0 != getSwapPathKey(nullptr, pubkey_a, derived.m_coin_from,
                                swapKeyPath(derived.m_accepted_at, count,
                                            leads ? KeyTypes::KAL : KeyTypes::KAF))) {
            LOGE("recoverSwap: getSwapPathKey failed");
            return ReturnTypes::RETRY;
        }
        if (pubkey_a == accepted.m_pubkey_a) {
            derived.m_day_key_count = count;
            found = true;
            break;
        }
    }
    if (!found) {
        LOGE("recoverSwap: request %s's accept keys are not this app's", request_hex.c_str());
        return ReturnTypes::REMOVE;
    }
    secure_bytes key_b;
    std::string str_error;
    if (0 != deriveAcceptKeys(derived, leads, key_b, str_error)) {
        LOGE("recoverSwap: %s", str_error.c_str());
        return ReturnTypes::RETRY;
    }
    if (derived.m_pubkey_b != accepted.m_pubkey_b || derived.m_kbv != accepted.m_kbv) {
        LOGE("recoverSwap: request %s's accept keys are not this app's", request_hex.c_str());
        return ReturnTypes::REMOVE;
    }

    auto ci_to = ci(sr.coin_type_to);
    if (!ci_to) {
        LOGE("recoverSwap: coin %d is not enabled", sr.coin_type_to);
        return ReturnTypes::REMOVE;
    }
    // The accept reduces a script to its pubkey hash only where the coin can rebuild it
    std::vector<unsigned char> script_to = accepted.m_coin_to_dest;
    if (script_to.size() == 20 &&
        0 != ci_to->getScriptForPubkeyHash(script_to, accepted.m_coin_to_dest)) {
        LOGE("recoverSwap: request %s's coin_to_dest has no script", request_hex.c_str());
        return ReturnTypes::REMOVE;
    }

    std::vector<unsigned char> swap_id;
    int rv;
    {
        BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
        rv = recoveredSignPending(swap_id, recovered)
                 ? ReturnTypes::REMOVE
                 : rebuildRecoveredSwap(swap_id, recovered, derived, script_to);
    }
    if (rv == ReturnTypes::REMOVE && !swap_id.empty() &&
        replayRecoveredSwap(swap_id, recovered) == BaseWallet::SIGN_LATER) {
        return ReturnTypes::RETRY;
    }
    return rv;
}

int BSXModule::rebuildRecoveredSwap(std::vector<unsigned char> &swap_id, RecoveredSwap &recovered,
                                    const OfferData &derived,
                                    const std::vector<unsigned char> &script_to)
{
    npb::SwapRequest &sr = recovered.m_request;
    OfferData &accepted = recovered.m_accepted;
    const std::string request_hex = hex_str(recovered.m_request_id);
    std::vector<SwapInput> inputs;
    const int fetched =
        recoveryInputs(inputs, recovered.m_request_id, sr.coin_type_from, accepted.m_accept_utxos);
    if (fetched == ReturnTypes::RETRY) {
        return ReturnTypes::RETRY;
    }
    if (fetched != 0) {
        LOGE("recoverSwap: request %s's inputs are not readable", request_hex.c_str());
        forgetRecovery(recovered.m_request_id);
        return ReturnTypes::REMOVE;
    }
    int64_t height_from{-1}, height_to{-1};
    if (recovered.m_setup_at > 0) {
        // Only the server vouches for the setup's time; the app's own accept came before it
        const int64_t scan_from =
            std::min(recovered.m_setup_at, recovered.m_accepted.m_accepted_at);
        const int searched_from = recoveryStartHeight(height_from, recovered.m_request_id,
                                                      recovered.m_offer.m_coin_from, scan_from);
        const int searched_to = recoveryStartHeight(height_to, recovered.m_request_id,
                                                    recovered.m_offer.m_coin_to, scan_from);
        if (searched_from == ReturnTypes::RETRY || searched_to == ReturnTypes::RETRY) {
            return ReturnTypes::RETRY;
        }
        if (searched_from != 0 || searched_to != 0) {
            LOGE("recoverSwap: request %s has no start heights", request_hex.c_str());
            forgetRecovery(recovered.m_request_id);
            return ReturnTypes::REMOVE;
        }
        LOGI("Swap recovery: request %s scans from %s height %" PRId64 " and %s height %" PRId64,
             request_hex.c_str(), Coins::to_str(recovered.m_offer.m_coin_from), height_from,
             Coins::to_str(recovered.m_offer.m_coin_to), height_to);
        const int filled_from = recoveryBackfill(recovered.m_offer.m_coin_from, height_from);
        const int filled_to = recoveryBackfill(recovered.m_offer.m_coin_to, height_to);
        if (filled_from == ReturnTypes::RETRY || filled_to == ReturnTypes::RETRY) {
            return ReturnTypes::RETRY;
        }
        // The search read unchecked header times; the chain's own must not be after scan_from
        for (const auto &[coin_type, height] :
             {std::pair{recovered.m_offer.m_coin_from, height_from},
              std::pair{recovered.m_offer.m_coin_to, height_to}}) {
            auto c_i = ci(coin_type);
            BlockIndex *index = c_i ? c_i->getBlockIndexAtHeight((int)height) : nullptr;
            if (index && index->m_header && index->m_header->getBlockTime() > scan_from) {
                LOGE("Swap recovery: %s block %" PRId64 " is after the setup, searching again",
                     c_i->coinTicker(), height);
                forgetRecovery(recovered.m_request_id);
                return ReturnTypes::RETRY;
            }
        }
    }
    forgetRecovery(recovered.m_request_id);
    if (0 != openDB()) {
        return ReturnTypes::RETRY;
    }
    std::vector<SwapRequestInfo> requests;
    if (0 != getSwapRequestList(requests, &recovered.m_request_id)) {
        closeDB();
        return ReturnTypes::RETRY;
    }
    if (!requests.empty()) {
        closeDB();
        return ReturnTypes::REMOVE;
    }

    db::SwapRequestData request_data;
    request_data.m_protocol_version = sr.protocol_version;
    request_data.m_created_at = recovered.m_request_at;
    request_data.m_request_id = recovered.m_request_id.data();
    request_data.m_state = SwapRequestStates::SENT;
    request_data.m_script_to = script_to;
    request_data.m_change_script = accepted.m_change_script;
    request_data.m_min_reputation = sr.min_reputation;
    request_data.m_min_lock_time = sr.min_lock_time;

    Savepoint step(*this, "recover_swap");
    int64_t rowid{0};
    OfferData stored;
    int rv = step.isOpen() ? 0 : 1;
    if (rv == 0) {
        rv = saveSwapRequest(rowid, request_data, sr, inputs);
    }
    if (rv == 0) {
        const int64_t pay_in_height = recovered.m_offer.m_coin_from == sr.coin_type_from
                                          ? height_from
                                      : recovered.m_offer.m_coin_to == sr.coin_type_from ? height_to
                                                                                         : -1;
        rv = claimRecoveredDeposit(sr, recovered.m_request_id, inputs, script_to, pay_in_height);
    }
    if (rv == 0) {
        rv = checkAndSaveOffer(recovered.m_offer, accepted.m_accepted_at, true);
    }
    if (rv == 0) {
        rv = loadOffer(stored, recovered.m_offer.m_offer_id);
    }
    if (rv == 0) {
        stored.m_accepted_at = accepted.m_accepted_at;
        stored.m_day_key_count = derived.m_day_key_count;
        stored.m_pubkey_a = accepted.m_pubkey_a;
        stored.m_pubkey_b = accepted.m_pubkey_b;
        stored.m_kbs_dleag = accepted.m_kbs_dleag;
        stored.m_kbv = accepted.m_kbv;
        stored.m_accept_utxos = accepted.m_accept_utxos;
        stored.m_change_script = accepted.m_change_script;
        stored.m_coin_to_dest = accepted.m_coin_to_dest;
        rv = saveOfferAccept(stored);
    }
    if (rv == 0) {
        rv = setSwapRequestState(recovered.m_request_id, SwapRequestStates::ACCEPT_SENT);
    }
    if (rv == 0) {
        rv = step.release();
    }
    closeDB();
    if (rv == ReturnTypes::RETRY) {
        LOGI("Swap recovery: request %s waits for the deposit scan", request_hex.c_str());
        return ReturnTypes::RETRY;
    }
    if (rv != 0) {
        LOGE("recoverSwap: request %s not rebuilt: %d", request_hex.c_str(), rv);
        return ReturnTypes::REMOVE;
    }
    LOGI("Swap recovery: rebuilt request %s and its accepted offer", request_hex.c_str());
    return replayRecoveredSetup(swap_id, recovered, height_from, height_to);
}

int BSXModule::claimRecoveredDeposit(const npb::SwapRequest &sr, const RequestId &request_id,
                                     const std::vector<SwapInput> &inputs,
                                     const std::vector<unsigned char> &script_to,
                                     int64_t pay_in_height)
{
    bool claimed{false};
    int rv = claimRecoveredDepositRow(claimed, sr, request_id, inputs, script_to);
    auto c_i = ci(sr.coin_type_from);
    if (rv != 0 || claimed) {
        return rv;
    }
    // A view-key request names its pay-in; a utxo pay-in is found among the swap's inputs
    std::vector<std::string> addresses;
    if (c_i->viewKeyChain()) {
        addresses.emplace_back(sr.address_from.begin(), sr.address_from.end());
    } else {
        for (const auto &input : inputs) {
            std::string address;
            if (input.m_output &&
                0 == c_i->getAddressForScript(address, *input.m_output->script()) &&
                !address.empty()) {
                addresses.push_back(address);
            }
        }
    }
    for (const auto &address : addresses) {
        bool found{false};
        uint32_t index{0};
        std::vector<unsigned char> spent;
        rv = spentDepositIndex(found, index, spent, sr.coin_type_from, address);
        if (rv != 0) {
            return rv;
        }
        if (!found) {
            continue;
        }
        if (pay_in_height < 0) {
            LOGW("Swap recovery: request %s's spent deposit index %u has no start height",
                 hex_str(request_id).c_str(), index);
            return 0;
        }
        rv = recoverDeposit(sr.coin_type_from, index, (int)pay_in_height, spent);
        return rv != 0 ? rv : claimRecoveredDepositRow(claimed, sr, request_id, inputs, script_to);
    }
    if (!m_deposit_scans_started) {
        return ReturnTypes::RETRY;
    }
    for (const auto &scan : m_deposit_scans) {
        if (scan.m_coin_type == sr.coin_type_from) {
            return ReturnTypes::RETRY;
        }
    }
    return 0;
}

int BSXModule::claimRecoveredDepositRow(bool &claimed, const npb::SwapRequest &sr,
                                        const RequestId &request_id,
                                        const std::vector<SwapInput> &inputs,
                                        const std::vector<unsigned char> &script_to)
{
    claimed = false;
    auto c_i = ci(sr.coin_type_from);
    auto ci_to = ci(sr.coin_type_to);
    std::vector<DepositInfo> rows;
    if (!c_i || !ci_to || 0 != loadDeposits(rows)) {
        return 1;
    }
    for (const auto &deposit : rows) {
        if (deposit.m_state != DepositStates::RECOVERED ||
            deposit.m_coin_type != sr.coin_type_from) {
            continue;
        }
        bool funds{false};
        if (c_i->viewKeyChain()) {
            std::string address;
            funds = 0 == c_i->getAddressForScript(address, deposit.m_script) && !address.empty() &&
                    std::vector<unsigned char>(address.begin(), address.end()) == sr.address_from;
        } else {
            funds = std::any_of(inputs.begin(), inputs.end(), [&](const SwapInput &input) {
                return input.m_output && *input.m_output->script() == deposit.m_script;
            });
        }
        if (!funds) {
            continue;
        }
        std::string address_to;
        if (0 != ci_to->getAddressForScript(address_to, script_to)) {
            address_to.clear();
        }
        const int rv = updateDepositFrom(deposit, [&](DepositInfo &row) {
            row.m_state = DepositStates::REQUESTED;
            row.m_request_id = request_id;
            row.m_coin_to = sr.coin_type_to;
            row.m_min_amount_to = sr.min_amount_to;
            row.m_address_to = address_to;
        });
        if (rv == 0) {
            LOGI("Swap recovery: request %s claims deposit %s", hex_str(request_id).c_str(),
                 hex_str(deposit.m_deposit_id).c_str());
        }
        claimed = rv == 0 || rv == 2;
        return rv == 2 ? 0 : rv;
    }
    return 0;
}

int BSXModule::replayRecoveredSetup(std::vector<unsigned char> &swap_id,
                                    const RecoveredSwap &recovered, int64_t height_from,
                                    int64_t height_to)
{
    const auto setup =
        std::find_if(recovered.m_glue_messages.begin(), recovered.m_glue_messages.end(),
                     [](const auto &message) { return message.second[0] == npb::GLUE_SWAP_SETUP; });
    if (setup == recovered.m_glue_messages.end()) {
        return ReturnTypes::REMOVE;
    }
    if (0 != npb::payloadId(swap_id, npb::GLUE_SWAP_SETUP, setup->first, setup->second.data() + 1,
                            setup->second.size() - 1)) {
        swap_id.clear();
        return ReturnTypes::REMOVE;
    }
    SetupReplay replay;
    replay.m_at = recovered.m_accepted.m_accepted_at;
    replay.m_height_from = height_from;
    replay.m_height_to = height_to;
    replay.m_signed = !recovered.m_sign_payload.empty();
    const int rv = tryProcessSwapSetup(swap_id, setup->second, &replay);
    if (rv != 0) {
        LOGE("Swap recovery: swap %s's setup refused: %d", hex_str(swap_id).c_str(), rv);
    }
    if (rv != 0 || !replay.m_signed) {
        swap_id.clear();
    }
    return ReturnTypes::REMOVE;
}

bool BSXModule::recoveredSignPending(std::vector<unsigned char> &swap_id,
                                     const RecoveredSwap &recovered)
{
    if (recovered.m_sign_payload.empty()) {
        return false;
    }
    const auto setup =
        std::find_if(recovered.m_glue_messages.begin(), recovered.m_glue_messages.end(),
                     [](const auto &message) { return message.second[0] == npb::GLUE_SWAP_SETUP; });
    std::vector<unsigned char> setup_id;
    if (setup == recovered.m_glue_messages.end() ||
        0 != npb::payloadId(setup_id, npb::GLUE_SWAP_SETUP, setup->first, setup->second.data() + 1,
                            setup->second.size() - 1) ||
        0 != openDB()) {
        return false;
    }
    SwapInfo swap_info;
    std::vector<std::string> fields = {"state"};
    const bool pending = 0 == loadSwapInfo(swap_info, setup_id, &fields) &&
                         swap_info.m_state == SwapStates::RECEIVED;
    closeDB();
    if (pending) {
        swap_id = std::move(setup_id);
    }
    return pending;
}

int BSXModule::replayRecoveredSwap(const std::vector<unsigned char> &swap_id,
                                   const RecoveredSwap &recovered)
{
    const std::string swap_hex = hex_str(swap_id);
    SignReplay replay;
    replay.m_at = recovered.m_accepted.m_accepted_at;
    if (0 != replay.m_sign.from_bytes(recovered.m_sign_payload.data() + 1,
                                      recovered.m_sign_payload.size() - 1)) {
        LOGE("Swap recovery: swap %s's sign is unreadable", swap_hex.c_str());
        return 1;
    }
    if (!recovered.m_release_payload.empty()) {
        npb::SwapRelease release;
        if (0 != release.from_bytes(recovered.m_release_payload.data() + 1,
                                    recovered.m_release_payload.size() - 1) ||
            release.swap_id != swap_id) {
            LOGE("Swap recovery: swap %s's release is not its own", swap_hex.c_str());
            return 1;
        }
        replay.m_otves_l = release.lock_tx_a_spend_otves_l;
    }
    nlohmann::json ai;
    const int signed_rv = signSwapSetup(ai, swap_id, &replay);
    if (signed_rv == BaseWallet::SIGN_LATER) {
        return signed_rv;
    }
    if (signed_rv != 0) {
        LOGE("Swap recovery: swap %s not signed again: %s", swap_hex.c_str(),
             bsx::json_error(ai, "sign failed").c_str());
        return 1;
    }
    for (const auto &[msg_id, data] : recovered.m_glue_messages) {
        int rv{0};
        if (data[0] == npb::GLUE_SWAP_LOCK_SIGS) {
            {
                BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
                rv = tryProcessSwapLockSigs(msg_id, data);
            }
            if (rv == 0 || rv == ReturnTypes::DUPLICATE) {
                Action apply = initSwapAction(swap_id, ActionTypes::APPLY_LOCK_SIGS);
                rv = applyLockSigs(apply) == ReturnTypes::REMOVE ? 0 : 1;
            }
        } else if (data[0] == npb::GLUE_SWAP_RELEASE) {
            BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
            rv = holdRecoveredRelease(swap_id, data);
        }
        if (rv != 0) {
            LOGE("Swap recovery: swap %s's message type %d not replayed: %d", swap_hex.c_str(),
                 data[0], rv);
        }
    }
    LOGI("Swap recovery: swap %s resumed", swap_hex.c_str());
    return 0;
}

int BSXModule::holdRecoveredRelease(const std::vector<unsigned char> &swap_id,
                                    const std::vector<unsigned char> &data)
{
    npb::SwapRelease release;
    if (0 != release.from_bytes(data.data() + 1, data.size() - 1) || release.swap_id != swap_id) {
        return 1;
    }
    if (0 != openDB()) {
        return 1;
    }
    SwapInfo swap_info;
    int rv = loadSwapInfo(swap_info, swap_id);
    if (rv == 0 && (!swap_info.m_participating || !swap_info.m_lock_tx_spend_a_otves_l.empty())) {
        rv = 2;
    }
    if (rv == 0) {
        rv = verifySwapRelease(swap_info, release);
    }
    if (rv == 0) {
        swap_info.m_lock_tx_spend_a_otves_l = release.lock_tx_a_spend_otves_l;
        std::vector<std::string> fields = {"lock_tx_spend_a_otves_l"};
        rv = updateSwapInfo(swap_info, &fields);
    }
    closeDB();
    return rv;
}

int BSXModule::recoveryInputs(std::vector<SwapInput> &inputs, const RequestId &request_id,
                              int coin_type, const std::vector<unsigned char> &utxos)
{
    inputs.clear();
    auto c_i = ci(coin_type);
    if (!c_i) {
        return 1;
    }
    if (c_i->viewKeyChain() || utxos.empty()) {
        return 0;
    }
    const size_t outpoint_size = c_i->getOutpoint()->get_bytes_size();
    if (utxos.size() % outpoint_size != 0) {
        return 1;
    }
    RecoveryInputs &recovery = m_recovery_inputs[request_id];
    recovery.m_coin_type = coin_type;
    bool missing{false};
    for (size_t o = 0; o < utxos.size(); o += outpoint_size) {
        auto outpoint = c_i->getOutpoint();
        if ((int)outpoint_size != outpoint->from_bytes(utxos.data() + o, outpoint_size)) {
            m_recovery_inputs.erase(request_id);
            return 1;
        }
        std::vector<unsigned char> txid(outpoint->txid(), outpoint->txid() + 32);
        reverse_in_place(txid.data(), txid.size());
        auto fetched = recovery.m_txs.find(txid);
        if (fetched == recovery.m_txs.end()) {
            missing = true;
            const bool asked = std::any_of(recovery.m_fetching.begin(), recovery.m_fetching.end(),
                                           [&](const auto &f) { return f.second == txid; });
            if (!asked) {
                recovery.m_fetching[m_watched_count++] = txid;
            }
            continue;
        }
        const auto &vout = fetched->second->m_vout;
        if (outpoint->vout() < 0 || (size_t)outpoint->vout() >= vout.size() ||
            !vout[outpoint->vout()]->script()) {
            LOGE("recoveryInputs: tx %s has no output %d", hex_str(txid).c_str(), outpoint->vout());
            m_recovery_inputs.erase(request_id);
            return 1;
        }
        SwapInput input;
        input.m_outpoint = outpoint;
        input.m_output = c_i->getOutput();
        input.m_output->setValue(vout[outpoint->vout()]->value());
        *input.m_output->script() = *vout[outpoint->vout()]->script();
        inputs.push_back(input);
    }
    if (!missing) {
        return 0;
    }
    inputs.clear();
    auto ec = getElectrumClient(coin_type);
    if (ec && ec->live(getTime())) {
        for (const auto &[watched_id, txid] : recovery.m_fetching) {
            if (!ec->waitingForResponse(watched_id, ElectrumMessageTypes::RECOVERY_INPUT_TX)) {
                ec->getTransaction(watched_id, txid, ElectrumMessageTypes::RECOVERY_INPUT_TX);
            }
        }
    }
    return ReturnTypes::RETRY;
}

int BSXModule::processRecoveryInputTx(std::shared_ptr<ElectrumResponse> response)
{
    for (auto &[request_id, recovery] : m_recovery_inputs) {
        auto it = recovery.m_fetching.find(response->m_request.m_watched_id);
        if (it == recovery.m_fetching.end()) {
            continue;
        }
        const std::vector<unsigned char> txid = it->second;
        recovery.m_fetching.erase(it);
        auto c_i = ci(recovery.m_coin_type);
        if (auto tx = c_i ? replyTx(response->m_jdata, txid, *c_i) : nullptr) {
            recovery.m_txs[txid] = tx;
        } else {
            LOGW("Swap recovery: input tx %s not fetched", hex_str(txid).c_str());
        }
        return 0;
    }
    return 0;
}

int BSXModule::recoveryStartHeight(int64_t &height, const RequestId &request_id, int coin_type,
                                   int64_t at)
{
    auto c_i = ci(coin_type);
    if (!c_i || at <= 0) {
        return 1;
    }
    const auto key = std::make_pair(request_id, coin_type);
    auto it = m_recovery_heights.find(key);
    const bool start = it == m_recovery_heights.end();
    RecoveryHeight &recovery = m_recovery_heights[key];
    if (c_i->viewKeyChain()) {
        if (recovery.m_search.m_result.m_state == ViewKeySearchStates::NONE) {
            if (start) {
                recovery.m_view_key_id = m_next_view_key_id++;
            }
            const int64_t search_id = recovery.m_view_key_id;
            ViewKeyHeightSearch result;
            withViewKeyChain(coin_type, [&](ViewKeyChain &chain) {
                if (start) {
                    chain.startHeightSearch(search_id, (uint64_t)at);
                }
                result = chain.heightSearch(search_id);
                if (result.m_state != ViewKeySearchStates::SEARCHING) {
                    chain.forget(search_id);
                }
                return 0;
            });
            if (result.m_state == ViewKeySearchStates::SEARCHING) {
                return ReturnTypes::RETRY;
            }
            recovery.m_search.m_result = result;
        }
    } else if (start) {
        const int tip = c_i->getChainHeight();
        if (tip <= 0) {
            m_recovery_heights.erase(key);
            return ReturnTypes::RETRY;
        }
        recovery.m_search.m_result.m_state = ViewKeySearchStates::SEARCHING;
        recovery.m_search.m_target = (uint64_t)at;
        recovery.m_search.m_max = (uint64_t)tip;
    }
    if (recovery.m_search.m_result.m_state == ViewKeySearchStates::SEARCHING) {
        const std::vector<uint64_t> needed = stepHeightSearch(recovery.m_search);
        for (const uint64_t needed_height : needed) {
            const bool asked =
                std::any_of(recovery.m_asking.begin(), recovery.m_asking.end(),
                            [&](const auto &a) { return a.second == needed_height; });
            if (!asked) {
                recovery.m_asking[m_watched_count++] = needed_height;
            }
        }
        auto ec = getElectrumClient(coin_type);
        if (!needed.empty() && ec && ec->live(getTime())) {
            for (const auto &[watched_id, asked_height] : recovery.m_asking) {
                if (!ec->waitingForResponse(watched_id, ElectrumMessageTypes::RECOVERY_HEADER)) {
                    ec->getBlockHeader(watched_id, (int)asked_height,
                                       ElectrumMessageTypes::RECOVERY_HEADER);
                }
            }
        }
    }
    if (recovery.m_search.m_result.m_state == ViewKeySearchStates::SEARCHING) {
        return ReturnTypes::RETRY;
    }
    if (recovery.m_search.m_result.m_state != ViewKeySearchStates::FOUND) {
        LOGE("Swap recovery: no %s height at %s: %s", c_i->coinTicker(),
             unix_to_iso_date(at).c_str(), recovery.m_search.m_result.m_error.c_str());
        return 1;
    }
    height = (int64_t)recovery.m_search.m_result.m_height;
    return 0;
}

int BSXModule::processRecoveryHeader(std::shared_ptr<ElectrumResponse> response)
{
    for (auto &[key, recovery] : m_recovery_heights) {
        auto it = recovery.m_asking.find(response->m_request.m_watched_id);
        if (it == recovery.m_asking.end()) {
            continue;
        }
        const uint64_t height = it->second;
        recovery.m_asking.erase(it);
        auto c_i = ci(key.second);
        std::vector<unsigned char> header_data;
        auto header = c_i ? c_i->getBlockHeader() : nullptr;
        if (header && response->m_jdata.contains("result") &&
            response->m_jdata["result"].is_string() &&
            0 == decode_hex(header_data, response->m_jdata["result"].get<std::string>()) &&
            0 < header->from_bytes(header_data.data(), header_data.size())) {
            recovery.m_search.m_timestamps[height] = (uint64_t)header->getBlockTime();
        } else {
            LOGW("Swap recovery: no %s header at height %" PRIu64,
                 c_i ? c_i->coinTicker() : "unknown", height);
        }
        return 0;
    }
    return 0;
}

int BSXModule::recoveryBackfill(int coin_type, int64_t height)
{
    auto c_i = ci(coin_type);
    if (!c_i || c_i->viewKeyChain()) {
        return 0;
    }
    const int anchor = c_i->anchorHeight();
    if (anchor < 0) {
        return ReturnTypes::RETRY;
    }
    c_i->assertDbLockHeld();
    // A stake commitment only fits the anchor it was asked at
    if (c_i->needsChainCommitment(anchor)) {
        return ReturnTypes::RETRY;
    }
    // Down to where the median time a lock mined at height counts from can be worked out
    const int target = c_i->lowerAnchorHeight((int)height - (CoinInterface::MEDIAN_TIME_SPAN - 1));
    if (height > 0 && target > height) {
        LOGW("Swap recovery: %s height %" PRId64 " is below the pinned checkpoint",
             c_i->coinTicker(), height);
    }
    if (target >= anchor) {
        return 0;
    }
    RecoveryBackfill &fill = m_recovery_backfills[coin_type];
    if (fill.m_anchor != anchor || fill.m_target < 0 || target < fill.m_target) {
        fill.m_target = target;
        fill.m_anchor = anchor;
        fill.m_asking.clear();
    }
    bool missing{false};
    for (int h = fill.m_target - 1; h < fill.m_anchor;) {
        if (fill.m_headers.count(h)) {
            ++h;
            continue;
        }
        missing = true;
        const int start = h;
        while (h < fill.m_anchor && !fill.m_headers.count(h) && h - start < MAX_RECOVERY_HEADERS) {
            ++h;
        }
        const bool asked = std::any_of(fill.m_asking.begin(), fill.m_asking.end(),
                                       [&](const auto &a) { return a.second.first == start; });
        if (!asked) {
            fill.m_asking[m_watched_count++] = {start, h - start};
        }
    }
    if (missing) {
        auto ec = getElectrumClient(coin_type);
        if (ec && ec->live(getTime())) {
            for (const auto &[watched_id, range] : fill.m_asking) {
                if (!ec->waitingForResponse(watched_id, ElectrumMessageTypes::RECOVERY_HEADERS)) {
                    ec->getBlockHeaders(watched_id, range.first, range.second,
                                        ElectrumMessageTypes::RECOVERY_HEADERS);
                }
            }
        }
        return ReturnTypes::RETRY;
    }
    std::vector<std::shared_ptr<BlockHeader>> headers;
    for (int h = fill.m_target - 1; h < fill.m_anchor; ++h) {
        headers.push_back(fill.m_headers[h]);
    }
    const int lower = fill.m_target;
    m_recovery_backfills.erase(coin_type);
    c_i->assertDbLockHeld();
    if (0 != c_i->extendAnchorDown(lower, headers)) {
        LOGE("Swap recovery: %s headers from %d don't chain to the anchor at %d", c_i->coinTicker(),
             lower, anchor);
        return ReturnTypes::RETRY;
    }
    return 0;
}

int BSXModule::processRecoveryHeaders(std::shared_ptr<ElectrumResponse> response)
{
    for (auto &[coin_type, fill] : m_recovery_backfills) {
        auto it = fill.m_asking.find(response->m_request.m_watched_id);
        if (it == fill.m_asking.end()) {
            continue;
        }
        const int start = it->second.first;
        fill.m_asking.erase(it);
        auto c_i = ci(coin_type);
        const auto &jdata = response->m_jdata;
        const auto result = jdata.contains("result") ? jdata["result"] : nlohmann::json();
        std::vector<unsigned char> data;
        if (!c_i || !result.is_object() || !result.contains("count") ||
            !result["count"].is_number_integer() || !result.contains("hex") ||
            !result["hex"].is_string() || 0 != decode_hex(data, result["hex"].get<std::string>())) {
            LOGW("Swap recovery: malformed headers reply");
            return 0;
        }
        const int count = result["count"].get<int>();
        size_t o = 0;
        for (int i = 0; i < count && o < data.size(); ++i) {
            auto header = c_i->getBlockHeader();
            const int nb = header->from_bytes(data.data() + o, data.size() - o);
            if (nb <= 0) {
                LOGW("Swap recovery: undecodable %s header at %d", c_i->coinTicker(), start + i);
                break;
            }
            o += nb;
            fill.m_headers[start + i] = header;
        }
        return 0;
    }
    return 0;
}

void BSXModule::forgetRecovery(const RequestId &request_id)
{
    m_recovery_inputs.erase(request_id);
    std::erase_if(m_recovery_heights, [&](const auto &h) { return h.first.first == request_id; });
}

static constexpr const char *SWAP_RECOVERY_ANSWERED_KEY = "swap_recovery_answered";

int BSXModule::clearFailedBlocks(int coin_type)
{
    auto c_i = ci(coin_type);
    if (!c_i) {
        return 2;
    }
    BSX_SCOPED_LOCK lock(m_mtx_db);
    c_i->assertDbLockHeld();
    return c_i->clearFailedBlocks();
}

int BSXModule::swapRecoveryPending(bool &pending, size_t &queued)
{
    pending = false;
    queued = 0;
    int64_t birthday{0}, answered{0};
    const int rv_birthday = getKVInt(RESTORE_BIRTHDAY_KEY, birthday);
    const int rv_answered = getKVInt(SWAP_RECOVERY_ANSWERED_KEY, answered);
    if ((rv_birthday != 0 && rv_birthday != 2) || (rv_answered != 0 && rv_answered != 2)) {
        return 1;
    }
    std::vector<Action> actions;
    if (0 != getActions(actions, {FilterData("action_type", (int64_t)ActionTypes::RECOVER_SWAP)})) {
        return 1;
    }
    queued = actions.size();
    pending = (rv_birthday == 0 && rv_answered == 2) || queued > 0;
    return 0;
}

void BSXModule::checkSwapRecoveryAsk()
{
    if (!m_bridge_enabled || m_bridge->m_state == 0 ||
        m_swap_recovery_asked_for == m_bridge->m_last_handshake || !m_deposit_scans_started ||
        !m_deposit_scans.empty() || 0 != openDB()) {
        return;
    }
    int64_t birthday{0}, answered{0};
    const int rv_birthday = getKVInt(RESTORE_BIRTHDAY_KEY, birthday);
    const int rv_answered = getKVInt(SWAP_RECOVERY_ANSWERED_KEY, answered);
    closeDB();
    if (rv_birthday != 0 || rv_answered != 2) {
        m_swap_recovery_asked_for = m_bridge->m_last_handshake;
        return;
    }
    std::string str_error;
    if (0 != requestSwapRecovery(str_error)) {
        LOGW("Swap recovery: not asked: %s", str_error.c_str());
        return;
    }
    m_swap_recovery_asked_for = m_bridge->m_last_handshake;
    LOGI("Swap recovery: asked the server for this app's open swaps");
}

int BSXModule::recordSkippedRecovery()
{
    if (!m_skip_recovery) {
        return 0;
    }
    BSX_SCOPED_LOCK lock(m_mtx_db);
    if (0 != openDB()) {
        return 1;
    }
    const int64_t now = getTime();
    int rv = 0;
    for (const auto &c_i : coinInterfaces()) {
        const int coin_type = c_i->coinType();
        int64_t scanned_at{0};
        std::string saved;
        const int rv_scanned = getKVInt(depositScanKey(coin_type), scanned_at);
        // A scan done or under way stands
        if (rv_scanned == 2 && 0 != getKVString(depositScanStateKey(coin_type), saved)) {
            if (0 != setKVInt(depositScanKey(coin_type), now)) {
                rv = 1;
            }
        } else if (rv_scanned != 0 && rv_scanned != 2) {
            rv = 1;
        }
    }
    int64_t answered{0};
    const int rv_answered = getKVInt(SWAP_RECOVERY_ANSWERED_KEY, answered);
    if (rv_answered == 2) {
        if (0 != setKVInt(SWAP_RECOVERY_ANSWERED_KEY, now)) {
            rv = 1;
        }
    } else if (rv_answered != 0) {
        rv = 1;
    }
    closeDB();
    if (rv != 0) {
        LOGE("recordSkippedRecovery: recording the skipped scans and swap recovery failed.");
        return 1;
    }
    m_skip_recovery = false;
    LOGI("Skipping the restore's pay-in scans and swap recovery.");
    return 0;
}

int BSXModule::noteSwapRecoveryEntry(int index, int count)
{
    if (count != m_swap_recovery_count) {
        m_swap_recovery_count = count;
        m_swap_recovery_indices.clear();
    }
    if (count > 0 && index >= 0 && index < count) {
        m_swap_recovery_indices.insert(index);
    }
    if (count > 0 && (int)m_swap_recovery_indices.size() < count) {
        return 0;
    }
    m_swap_recovery_count = -1;
    m_swap_recovery_indices.clear();
    m_swap_recovery_requested = false;
    if (0 != openDB()) {
        return 1;
    }
    const int rv = setKVInt(SWAP_RECOVERY_ANSWERED_KEY, getTime());
    closeDB();
    return rv;
}

int BSXModule::requestSwapRecovery(std::string &str_error)
{
    npb::SwapRecoveryRequest request;
    request.protocol_version = connectionProtocolVersion();
    const bool requested = m_swap_recovery_requested.exchange(true);
    if (0 != sendMessage(request)) {
        m_swap_recovery_requested = requested;
        str_error = "Failed to send the swap recovery request";
        return 1;
    }
    return 0;
}

int BSXModule::dispatchMessage(const std::vector<unsigned char> &msg_id,
                               const std::vector<unsigned char> &data)
{
    if (data.size() < 2) {
        LOGE("BSXModule::processMessage data too short.");
        return 4;
    }
    if (data[0] == npb::GLUE_HANDSHAKE) {
        processHandshake(msg_id, data);
    } else if (data[0] == npb::GLUE_SWAP_SETUP) {
        processSwapSetup(msg_id, data);
    } else if (data[0] == npb::GLUE_SWAP_RELEASE) {
        processSwapRelease(msg_id, data);
    } else if (data[0] == npb::GLUE_BLOCK_HEADER) {
        processBlockHeader(msg_id, data);
    } else if (data[0] == npb::GLUE_COIN_PRICES) {
        processCoinPrices(msg_id, data);
    } else if (data[0] == npb::GLUE_CORE_TOKENS) {
        processCoreTokens(msg_id, data);
    } else if (data[0] == npb::GLUE_KEEPALIVE) {
        processKeepAlive(msg_id, data);
    } else if (data[0] == npb::GLUE_PRIVATE_OFFER || data[0] == npb::GLUE_BRIDGED_OFFER) {
        processOffer(msg_id, data);
    } else if (data[0] == npb::GLUE_HEADER_ROOT) {
        processHeaderRoot(msg_id, data);
    } else if (data[0] == npb::GLUE_OFFERS_ESTIMATE) {
        processOffersEstimate(msg_id, data);
    } else if (data[0] == npb::GLUE_BRIDGED_OFFER_REVOKE) {
        processBridgedOfferRevoke(msg_id, data);
    } else if (data[0] == npb::GLUE_SWAP_LOCK_SIGS) {
        processSwapLockSigs(msg_id, data);
    } else if (data[0] == npb::GLUE_ACK) {
        processAck(msg_id, data);
    } else if (data[0] == npb::GLUE_SWAP_RECOVERY) {
        processSwapRecovery(msg_id, data);
    } else {
        LOGE("BSXModule::processMessage - Unknown message type %d.", data[0]);
        return 6;
    }

    return 0;
}

std::string BSXModule::getPubkey(const std::string &vk)
{
    std::string pk_out;
    secure_bytes key_data;
    int rv;
    if (0 != (rv = bsx::decode_hex(key_data, vk))) {
        LOGE("Decode hex key failed.");
        return pk_out;
    }
    if (key_data.size() != 32) {
        LOGE("Decode hex key failed.");
        return pk_out;
    }

    std::vector<unsigned char> pk_data(33);
    secp256k1_pubkey pubkey;
    size_t outlen = 33;
    if (1 != (rv = secp256k1_ec_pubkey_create(m_ctx, &pubkey, key_data.data()))) {
        LOGE("secp256k1_ec_pubkey_create failed.");
        return pk_out;
    }
    if (1 != secp256k1_ec_pubkey_serialize(m_ctx, &pk_data[0], &outlen, &pubkey,
                                           SECP256K1_EC_COMPRESSED) ||
        outlen != 33) {
        LOGE("secp256k1_ec_pubkey_serialize failed.");
        return pk_out;
    }
    if (0 != (rv = bsx::encode_hex(pk_out, pk_data))) {
        LOGE("Encode pubkey to hex failed.");
        return pk_out;
    }
    return pk_out;
}

int BSXModule::getRandomKey(std::vector<unsigned char> &out)
{
    if (m_settings.m_chain_type != ChainParams::REGTEST) {
        LOGE("Error: Random keys only for debug mode");
        return 1;
    }

    out.clear();
    out.resize(32);

    for (size_t k = 0; k < 100; ++k) {
        if (0 != get_strong_random_bytes(out.data(), 32)) {
            LOGE("Failed to generate random bytes.");
            return 1;
        }
        if (secp256k1_ec_seckey_verify(m_ctx, out.data())) {
            return 0;
        }
    }

    LOGE("GetRandomKey failed.");
    return 2;
}

int BSXModule::storeKey(const std::vector<unsigned char> &key_data)
{
    BSX_SCOPED_LOCK lock(m_mtx_db);

    std::vector<unsigned char> key_id;
    int rv = getKeyId(key_id, key_data);
    if (rv != 0) {
        return rv;
    }

    unsigned char *k = (unsigned char *)key_data.data(); // strip const
    const db::DebugKey dk(key_id.data(), k);
    rv = save_debug_key(m_db_path, m_db_key, dk);
    return rv;
}

int BSXModule::getSigningKeySL(secure_bytes &key, int coin_type,
                               const std::vector<unsigned char> &key_id)
{
    // The wallet takes m_mtx_db itself, and a host wallet has to be able to drop
    // it before calling js, so it must not be held here.
    if (auto w = wallet(coin_type)) {
        return w->getKey(key, key_id);
    }

    BSX_SCOPED_LOCK lock(m_mtx_db);
    if (0 != openDB()) {
        return 1;
    }
    std::vector<unsigned char> stored;
    int rv = loadKey(stored, key_id);
    closeDB();
    key.assign(stored.begin(), stored.end());
    memory_cleanse(stored.data(), stored.size());
    return rv;
}

int BSXModule::getKbsl(secure_bytes &kbsl, const SwapInfo &swap_info)
{
    auto ci_to = ci(swap_info.m_coin_to);
    if (ci_to && ci_to->viewKeyChain()) {
        std::vector<unsigned char> pubkey;
        return getWalletlessSwapKey(kbsl, pubkey, swap_info.m_coin_to,
                                    swapKeyPath(swap_info.m_created_at, swap_info.m_day_key_count,
                                                KeyTypes::KBSL)) != 0 ||
               pubkey != swap_info.m_Kbl;
    }
    std::vector<unsigned char> key_id(20);
    if (swap_info.m_Kbl_a.size() != 33 ||
        0 != get_pubkeyid(key_id.data(), swap_info.m_Kbl_a.data())) {
        return 1;
    }
    return getSigningKeySL(kbsl, swap_info.m_coin_to, key_id);
}

int BSXModule::getKbsf(secure_bytes &kbsf, const SwapInfo &swap_info)
{
    auto ci_to = ci(swap_info.m_coin_to);
    if (ci_to && ci_to->viewKeyChain()) {
        std::vector<unsigned char> pubkey;
        return getWalletlessSwapKey(kbsf, pubkey, swap_info.m_coin_to,
                                    swapKeyPath(swap_info.m_created_at, swap_info.m_day_key_count,
                                                KeyTypes::KBSF)) != 0 ||
               pubkey != swap_info.m_Kbf;
    }
    std::vector<unsigned char> key_id(20);
    if (swap_info.m_Kbf.size() != 33 || 0 != get_pubkeyid(key_id.data(), swap_info.m_Kbf.data())) {
        return 1;
    }
    return getSigningKey(kbsf, swap_info.m_coin_to, key_id);
}

int BSXModule::getSigningKey(secure_bytes &key, int coin_type,
                             const std::vector<unsigned char> &key_id)
{
    if (auto w = wallet(coin_type)) {
        return w->getKeyLocked(key, key_id);
    }
    std::vector<unsigned char> stored;
    const int rv = loadKey(stored, key_id);
    key.assign(stored.begin(), stored.end());
    memory_cleanse(stored.data(), stored.size());
    return rv;
}

int BSXModule::getSwapPathKeyLocked(std::vector<unsigned char> &pubkey,
                                    std::vector<unsigned char> &key_id, int coin_type,
                                    const std::vector<uint32_t> &path)
{
    auto w = wallet(coin_type);
    if (!w) {
        LOGE("getSwapPathKeyLocked: no wallet for coin %d", coin_type);
        return 1;
    }
    return w->getPathKeyLocked(pubkey, key_id, path);
}

int BSXModule::recordDepositKeyLocked(int coin_type, uint32_t index)
{
    auto native = std::dynamic_pointer_cast<NativeWallet>(wallet(coin_type));
    if (!native) {
        LOGE("recordDepositKeyLocked: no native wallet for coin %d", coin_type);
        return 1;
    }
    return native->recordDepositKeyLocked(index);
}

int BSXModule::loadKeySL(std::vector<unsigned char> &key,
                         const std::vector<unsigned char> &key_hash)
{
    BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
    if (0 != openDB()) {
        return 1;
    }

    int rv = loadKey(key, key_hash);

    closeDB();
    return rv;
}

int64_t BSXModule::getActionInterval(int action_type)
{
    if (action_type == ActionTypes::SEND_SWAP_ENDED ||
        action_type == ActionTypes::SEND_REFUND_HANDOVER) {
        return m_settings.m_resend_msg_seconds;
    }
    int64_t min_interval{1};
    int64_t max_interval{4};

    if (action_type == ActionTypes::SEND_LOCK_TXA_SPEND_TX ||
        action_type == ActionTypes::SEND_LOCK_TXB || action_type == ActionTypes::SIGN_LOCK_TXB ||
        action_type == ActionTypes::SEND_LOCK_TXB_SPEND_TX ||
        action_type == ActionTypes::SEND_SWAP_SIGN) {
        min_interval += 30;
        max_interval += 30;
    }

    return m_random_context.randomInt64(min_interval, max_interval);
}

bool BSXModule::relativeLockExpired(std::shared_ptr<CoinInterface> c_i, int lock_type,
                                    int lock_time, const SwapTx &locked_tx)
{
    std::string str_error;
    int lock_value{0};
    uint32_t lock_sequence{0};
    if (0 != c_i->getExpectedSequence(lock_sequence, lock_type, lock_time, str_error)) {
        LOGE("getExpectedSequence failed %s", str_error.c_str());
        return false;
    }
    c_i->decodeSequence(lock_value, lock_sequence);

    if (lock_type == TxLockTypes::SEQUENCE_LOCK_BLOCKS) {
        int chain_height = c_i->getChainHeight();
        if (locked_tx.m_block_height < 1 || chain_height < locked_tx.m_block_height + lock_value) {
            LOGD("Retrying later: lock not expired %d, %d", chain_height,
                 locked_tx.m_block_height + lock_value);
            return false;
        }
        return true;
    }
    if (lock_type == TxLockTypes::SEQUENCE_LOCK_TIME) {
        // A relative timelock counts from the median time past at the height
        // below the confirming block, not from that block's own time.  Headers
        // reach back only to the anchor, so fall back to the stored block time,
        // which is never earlier and so only ever waits longer
        int64_t median_chain_time = c_i->getMedianChainTimePast();
        int64_t locked_tx_mtp = locked_tx.m_block_height < 2
                                    ? -1
                                    : c_i->getMedianChainTimePast(locked_tx.m_block_height - 1);
        if (locked_tx_mtp < 1) {
            locked_tx_mtp = locked_tx.m_block_time;
        }
        if (locked_tx_mtp < 1 || median_chain_time < locked_tx_mtp + lock_value) {
            LOGD("Retrying later: lock not expired %" PRId64 ", %" PRId64, median_chain_time,
                 locked_tx_mtp + lock_value);
            return false;
        }
        return true;
    }
    LOGE("Unknown lock type %d", lock_type);
    return false;
}

int BSXModule::lockARefundRemaining(int64_t &remaining, const SwapInfo &swap_info)
{
    auto c_i = ci(swap_info.m_coin_from);
    SwapTx lock_a_tx;
    std::vector<FilterData> filters = {FilterData("swap_id", swap_info.m_swap_id),
                                       FilterData("tx_type", int(TxTypes::A_LOCK))};
    if (!c_i || swap_info.m_lock_type != TxLockTypes::SEQUENCE_LOCK_TIME ||
        !c_i->chainSynced(getTime()) || 0 != loadSwapTx(lock_a_tx, filters) ||
        lock_a_tx.m_block_height < 2) {
        return 1;
    }
    int64_t lock_end{0};
    const int64_t median_chain_time = c_i->getMedianChainTimePast();
    if (0 != timeLockEnd(lock_end, *c_i, swap_info.m_lock_time_1, lock_a_tx.m_block_height) ||
        median_chain_time < 1) {
        return 1;
    }
    remaining = lock_end - std::max(median_chain_time, getTime());
    return 0;
}

int BSXModule::timeLockSeconds(int &seconds, const CoinInterface &c_i, int lock_time)
{
    std::string str_error;
    uint32_t lock_sequence{0};
    if (0 != c_i.getExpectedSequence(lock_sequence, TxLockTypes::SEQUENCE_LOCK_TIME, lock_time,
                                     str_error)) {
        LOGE("getExpectedSequence failed %s", str_error.c_str());
        return 1;
    }
    c_i.decodeSequence(seconds, lock_sequence);
    return 0;
}

int BSXModule::timeLockEnd(int64_t &lock_end, const CoinInterface &c_i, int lock_time,
                           int locked_height)
{
    int seconds{0};
    if (locked_height < 2 || 0 != timeLockSeconds(seconds, c_i, lock_time)) {
        return 1;
    }
    // No block time fallback: it is later than the lock's MTP, overstating what is left
    const int64_t locked_tx_mtp = c_i.getMedianChainTimePast(locked_height - 1);
    if (locked_tx_mtp < 1) {
        return 1;
    }
    lock_end = locked_tx_mtp + seconds;
    return 0;
}

void BSXModule::addRefundTimes(nlohmann::json &j, const SwapInfo &swap_info,
                               const std::vector<SwapTx> &swap_txs)
{
    auto c_i = ci(swap_info.m_coin_from);
    // Block count locks are regtest only and end at no known time
    if (!c_i || swap_info.m_lock_type != TxLockTypes::SEQUENCE_LOCK_TIME ||
        SwapStates::ended(swap_info.m_state)) {
        return;
    }
    int lock_height{-1}, refund_height{-1};
    for (const auto &stx : swap_txs) {
        if (stx.m_state < TxStates::IN_CHAIN) {
            continue;
        }
        switch (stx.m_tx_type) {
            case TxTypes::A_LOCK:
                lock_height = stx.m_block_height;
                break;
            case TxTypes::A_LOCK_REFUND:
                refund_height = stx.m_block_height;
                break;
            case TxTypes::A_LOCK_SPEND:
            case TxTypes::A_LOCK_REFUND_SPEND:
            case TxTypes::A_LOCK_REFUND_SWIPE:
                return;
            default:
                break;
        }
    }
    int64_t opens_at{0}, closes_at{0};
    const bool opens = 0 == timeLockEnd(opens_at, *c_i, swap_info.m_lock_time_1, lock_height);
    if (opens) {
        j["refund_opens_at"] = unix_to_iso(opens_at);
        const auto &swap_id = swap_info.m_swap_id;
        int64_t released{0}, gave_up{0};
        if (swap_info.m_initiating && 0 == countReleasesSent(released, swap_id) &&
            0 == countEvents(gave_up,
                             {FilterData("swap_id", swap_id),
                              FilterData("event_type",
                                         EventLogTypes::LOCK_RELEASE_ABANDONED_MISSING_FEES)}) &&
            released + gave_up == 0) {
            j["gives_up_at"] = unix_to_iso(opens_at - m_settings.m_sc_lock_release_min_margin);
        }
    }
    if (0 == timeLockEnd(closes_at, *c_i, swap_info.m_lock_time_2, refund_height)) {
        j["refund_closes_at"] = unix_to_iso(closes_at);
        return;
    }
    // The second lock starts once the refund is mined, which is no sooner than the first one ends
    int seconds{0};
    if (opens && 0 == timeLockSeconds(seconds, *c_i, swap_info.m_lock_time_2)) {
        j["refund_closes_at"] = unix_to_iso(opens_at + seconds);
    }
}

bool BSXModule::lockARefundStarted(const SwapId &swap_id)
{
    SwapTx refund_tx;
    std::vector<FilterData> filters = {FilterData("swap_id", swap_id),
                                       FilterData("tx_type", int(TxTypes::A_LOCK_REFUND))};
    return 0 == loadSwapTx(refund_tx, filters) && refund_tx.m_state != TxStates::CREATED;
}

int BSXModule::lockBMinMargin(const CoinInterface &ci_b) const
{
    return std::max(m_settings.m_sc_lock_release_min_margin,
                    m_settings.m_sc_lock_spend_min_margin) +
           (int)(ci_b.m_blocks_confirmed * ci_b.targetSpacing() * CONFIRM_INTERVAL_MULTIPLE);
}

int BSXModule::lockARefundClose(bool &close, const SwapInfo &swap_info, int margin)
{
    close = false;
    // Block count locks are regtest only and have no comparable margin
    if (swap_info.m_lock_type != TxLockTypes::SEQUENCE_LOCK_TIME) {
        return 0;
    }
    int64_t remaining{0};
    if (0 != lockARefundRemaining(remaining, swap_info)) {
        return 1;
    }
    close = remaining < margin;
    return 0;
}

bool BSXModule::updateChainState(SwapTx &swap_tx, bool on_best_chain)
{
    int new_state;
    if (on_best_chain && swap_tx.m_state < TxStates::IN_CHAIN) {
        new_state = TxStates::IN_CHAIN;
    } else if (!on_best_chain && swap_tx.m_state == TxStates::IN_CHAIN) {
        new_state = TxStates::IN_MEMPOOL;
    } else {
        return false;
    }
    logEvent(swap_tx.m_swap_id, Concepts::SWAP_TX, swap_tx.m_txid, EventLogTypes::TX_STATE_CHANGED,
             new_state, swap_tx.m_tx_type);
    swap_tx.m_state = new_state;
    return true;
}

void BSXModule::scheduleResubmit(Action &action)
{
    action.m_num_tries++;
    action.m_trigger_at = getTime() + m_settings.m_retry_submit_delay;
    std::vector<std::string> fields = {"num_tries", "trigger_at"};
    updateAction(action, &fields);
}

const WatchedTxn *BSXModule::findWatchedTx(const std::vector<unsigned char> &txid) const
{
    for (const auto &watched_txn : m_watched_txns) {
        if (watched_txn->m_txid == txid) {
            return watched_txn.get();
        }
    }
    return nullptr;
}

bool BSXModule::haveWatchedTx(const std::vector<unsigned char> &txid) const
{
    return findWatchedTx(txid) != nullptr;
}

void BSXModule::rejectSpender(const std::vector<unsigned char> &swap_id,
                              const std::vector<unsigned char> &txid)
{
    auto &rejected = m_rejected_spenders[swap_id];
    if (!rejected.m_txids.insert(txid).second) {
        return;
    }
    rejected.m_order.push_back(txid);
    if (rejected.m_order.size() > m_max_rejected_spenders) {
        rejected.m_txids.erase(rejected.m_order.front());
        rejected.m_order.pop_front();
    }
}

bool BSXModule::isRejectedSpender(const std::vector<unsigned char> &swap_id,
                                  const std::vector<unsigned char> &txid) const
{
    auto it = m_rejected_spenders.find(swap_id);
    return it != m_rejected_spenders.end() && it->second.m_txids.count(txid) > 0;
}

int BSXModule::addWatchedTransaction(WatchedTxn &wtx)
{
    // Deduped here rather than at each call site, several of which forget
    for (const auto &w : m_watched_txns) {
        if (w->m_swap_id == wtx.m_swap_id && w->m_tx_type == wtx.m_tx_type &&
            w->m_txid == wtx.m_txid) {
            LOGD("Transaction already being watched.");
            return 0;
        }
    }

    auto watched_tx = std::make_unique<WatchedTxn>(wtx);
    watched_tx->m_watched_id = m_watched_count++;
    const auto since = m_swap_since.find(wtx.m_swap_id);
    watched_tx->m_since = since != m_swap_since.end() ? since->second : 0;
    LOGD("addWatchedTransaction %s %s, wid: %" PRId64, hex_str(wtx.m_swap_id).c_str(),
         TxTypes::to_str(wtx.m_tx_type), watched_tx->m_watched_id);
    LOGD("txid %s", hex_str(wtx.m_txid).c_str());
    m_watched_txns.push_back(std::move(watched_tx));
    return 0;
}

int BSXModule::removeWatchedTransaction(int64_t watched_id)
{
    for (auto it = m_watched_txns.begin(); it != m_watched_txns.end(); ++it) {
        if ((*it)->m_watched_id == watched_id) {
            LOGI("Removing watched transaction %" PRId64 " for swap %s", (*it)->m_watched_id,
                 hex_str((*it)->m_swap_id).c_str());
            m_watched_txns.erase(it);
            break;
        }
    }
    return 0;
}

int BSXModule::addWatchedScript(WatchedScript &ws)
{
    for (const auto &w : m_watched_scripts) {
        if (w->m_swap_id == ws.m_swap_id && w->m_tx_type == ws.m_tx_type &&
            w->m_script == ws.m_script) {
            LOGD("Script already being watched.");
            return 0;
        }
    }

    auto watched_script = std::make_unique<WatchedScript>(ws);
    watched_script->m_watched_id = m_watched_count++;
    const auto since = m_swap_since.find(ws.m_swap_id);
    watched_script->m_since = since != m_swap_since.end() ? since->second : 0;
    LOGD("addWatchedScript %s %s, wid: %" PRId64, hex_str(ws.m_swap_id).c_str(),
         TxTypes::to_str(ws.m_tx_type), watched_script->m_watched_id);
    m_watched_scripts.push_back(std::move(watched_script));
    return 0;
}

int BSXModule::removeWatchedScript(const std::vector<unsigned char> &swap_id, int tx_type)
{
    for (auto it = m_watched_scripts.begin(); it != m_watched_scripts.end();) {
        auto &watched_script = *it;
        if (watched_script->m_swap_id == swap_id && watched_script->m_tx_type == tx_type) {
            LOGD("Removing watched script %" PRId64 " for swap %s", watched_script->m_watched_id,
                 hex_str(watched_script->m_swap_id).c_str());
            it = m_watched_scripts.erase(it);
            return 1;
        }
        ++it;
    }
    return 0;
}

void BSXModule::releaseWatchedScriptPin(int64_t watched_id)
{
    for (auto &watched_script : m_watched_scripts) {
        if (watched_script->m_watched_id == watched_id) {
            LOGI("Releasing txid pin on watched script %" PRId64 " for swap %s",
                 watched_script->m_watched_id, hex_str(watched_script->m_swap_id).c_str());
            watched_script->m_txid.clear();
            watched_script->m_txout_n = -1;
            watched_script->m_block_height = -1;
            return;
        }
    }
    LOGW("releaseWatchedScriptPin: No watched script for id %" PRId64, watched_id);
}

Action BSXModule::initAction(int linked_type, const std::vector<unsigned char> &linked_id,
                             int action_type) const
{
    Action new_action;
    new_action.m_linked_type = linked_type;
    new_action.m_linked_id = linked_id;
    new_action.m_created_at = getTime();
    new_action.m_trigger_at = new_action.m_created_at;
    new_action.m_action_type = action_type;
    // Compiler should use RVO
    return new_action;
}

Action BSXModule::initSwapAction(const std::vector<unsigned char> &swap_id, int action_type) const
{
    return initAction(Concepts::SWAP, swap_id, action_type);
}

ChainClient *BSXModule::getElectrumClient(int coin_type)
{
    auto c_i = ci(coin_type);
    if (!c_i) {
        LOGE("getElectrumClient: Unknown coin type %d", coin_type);
        return nullptr;
    }
    return c_i->getElectrumClient();
}

ChainClient *BSXModule::watchClient(int coin_type, size_t &turn)
{
    auto c_i = ci(coin_type);
    if (!c_i) {
        LOGE("watchClient: Unknown coin type %d", coin_type);
        return nullptr;
    }
    const auto servers = c_i->electrumServers();
    const int64_t now = getTime();
    for (size_t i = 0; i < servers.size(); i++) {
        const auto &client = servers[turn++ % servers.size()];
        if (client->active() && client->live(now)) {
            return client.get();
        }
    }
    return c_i->getElectrumClient();
}

// Each request type rotates on its own, so with two servers no type stays on one of them
ChainClient *BSXModule::watchClientFor(int coin_type, int64_t watched_id,
                                       ElectrumMessageTypes message_type)
{
    for (auto &watched_txn : m_watched_txns) {
        if (watched_txn->m_watched_id == watched_id) {
            return watchClient(coin_type, watched_txn->m_turns_by_type[message_type]);
        }
    }
    for (auto &watched_script : m_watched_scripts) {
        if (watched_script->m_watched_id == watched_id) {
            return watchClient(coin_type, watched_script->m_turns_by_type[message_type]);
        }
    }
    return getElectrumClient(coin_type);
}

int BSXModule::initHandshake(npb::Handshake &msg) const
{
    msg.version = MBSX_PROTOCOL_VERSION;
    msg.min_version = MBSX_MIN_PROTOCOL_VERSION;
    msg.chain = m_settings.m_chain_type;
    msg.client = m_settings.m_client;
    msg.coins.clear();
    unsigned char tmp_data[32];
    for (const auto &ci : coinInterfaces()) {
        uint32_t coin_type = (uint32_t)ci->coinType();
        int nb = encode_varint(tmp_data, coin_type);
        msg.coins.insert(msg.coins.end(), tmp_data, tmp_data + nb);
    }
    msg.nostr_pubkey.clear();
    std::string nostr_pubkey;
    if (m_settings.m_bridge_nostr && m_nostr_key.size() == 32 &&
        (0 != nostr::xonlyPubkey(nostr_pubkey, m_ctx, m_nostr_key.data()) ||
         0 != decode_hex(msg.nostr_pubkey, nostr_pubkey))) {
        return 1;
    }
    return 0;
}

int BSXModule::signTxDebug(std::vector<unsigned char> &tx_data, int coin_type,
                           const SwapInfo &swap_info, std::string &str_error)
{
    LOGD("signTxDebug");

    int rv{0};
    std::vector<SwapInput> outputs_from;
    std::shared_ptr<CoinInterface> ci_coin;
    std::shared_ptr<Transaction> tx;
    {
        BSX_SCOPED_LOCK2(m_mtx_swap_state, m_mtx_db);
        if (0 != openDB()) {
            return 1;
        }
        rv = loadSwapRequestOutputs(outputs_from, swap_info.m_request_id);
        if (0 != rv) {
            str_error = "loadSwapRequestOutputs failed";
            closeDB();
            return 1;
        }

        ci_coin = ci(coin_type);
        if (!ci_coin) {
            str_error = strprintf("Interface not found for coin %d", coin_type);
            closeDB();
            return 1;
        }

        tx = ci_coin->getTransaction();
        rv = tx->from_bytes(tx_data.data(), tx_data.size());
        if (rv <= 0) {
            str_error = "from_bytes failed";
            closeDB();
            return 1;
        }

        closeDB();
    }

    std::map<int, SwapInput> prevouts;
    for (size_t i = 0; i < tx->m_vin.size(); i++) {
        const auto txin = tx->m_vin[i].get();
        for (const auto &si : outputs_from) {
            if (txin->matchPrevout(si.m_outpoint.get())) {
                prevouts[i] = si;
                break;
            }
        }
    }
    if (prevouts.size() != tx->m_vin.size()) {
        str_error =
            strprintf("Prevouts for %d inputs of %d", (int)prevouts.size(), (int)tx->m_vin.size());
        return 1;
    }

    // No lock is held here, which is what lets a host wallet reach js to sign.
    auto w = wallet(coin_type);
    if (!w) {
        str_error = strprintf("No wallet for coin %d", coin_type);
        return 1;
    }
    return w->signTx(tx_data, prevouts, str_error);
}

} // namespace bsx
