/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "base_wallet.h"

#include "bsx_db.h"
#include "coins/btc_base/script.h"
#include "coins/interface.h"
#include "coins/types.h"
#include "crypto/util.h"
#include "util/log.h"
#include "util/str.h"
#include "util/tinyformat.h"

#include <algorithm>
#include <cstring>

#ifdef _WIN32
#define strcasecmp _stricmp
#else
#include <strings.h>
#endif

namespace bsx {

namespace WalletTypes {
int from_str(const char *str_type)
{
    if (0 == strcasecmp(str_type, "debug")) {
        return DEBUG_WALLET;
    }
    if (0 == strcasecmp(str_type, "host")) {
        return HOST;
    }
    if (0 == strcasecmp(str_type, "native")) {
        return NATIVE;
    }
    if (0 == strcasecmp(str_type, "account")) {
        return ACCOUNT;
    }
    return 0;
}
} // namespace WalletTypes

int BaseWallet::coinType() const { return m_ci ? m_ci->coinType() : 0; }

int BaseWallet::setAccountKey(const ExtKey &account)
{
    m_account = account;
    m_have_account = true;
    return 0;
}

const ExtKey *BaseWallet::accountKey(int purpose) const
{
    return purpose == BIP44_PURPOSE && m_have_account ? &m_account : nullptr;
}

int BaseWallet::deriveChild(ExtKey &out, const std::vector<uint32_t> &path, int purpose) const
{
    const ExtKey *account = accountKey(purpose);
    if (!account) {
        LOGE("Wallet has no account key for purpose %d.", purpose);
        return 1;
    }
    if (path.empty()) {
        return 1;
    }
    ExtKey parent(*m_ctx);
    if (0 != account->derive(out, path[0])) {
        LOGE("Key derivation failed.");
        return 1;
    }
    for (size_t i = 1; i < path.size(); ++i) {
        parent = out;
        if (0 != parent.derive(out, path[i])) {
            LOGE("Key derivation failed.");
            return 1;
        }
    }
    return 0;
}

int BaseWallet::lookupKeyPathLocked(std::vector<uint32_t> &path, int &purpose,
                                    const std::vector<unsigned char> &key_id)
{
    return m_db->loadWalletKey(path, purpose, coinType(), key_id);
}

int BaseWallet::lookupKeyPath(std::vector<uint32_t> &path, int &purpose,
                              const std::vector<unsigned char> &key_id)
{
    BSX_SCOPED_LOCK lock(m_db->m_mtx_db);
    if (0 != m_db->openDB()) {
        return 1;
    }
    int rv = lookupKeyPathLocked(path, purpose, key_id);
    m_db->closeDB();
    return rv;
}

int BaseWallet::getKeyLocked(secure_bytes &key, const std::vector<unsigned char> &key_id)
{
    std::vector<uint32_t> path;
    int purpose{BIP44_PURPOSE};
    int rv = lookupKeyPathLocked(path, purpose, key_id);
    if (rv == 2) {
        // Keys that predate the wallet, and any KBSF recovered from an on-chain
        // signature, are not derivable from the seed.
        std::vector<unsigned char> stored;
        rv = m_db->loadKey(stored, key_id);
        key.assign(stored.begin(), stored.end());
        memory_cleanse(stored.data(), stored.size());
        return rv;
    }
    if (rv != 0) {
        return rv;
    }

    ExtKey child(*m_ctx);
    if (0 != deriveChild(child, path, purpose)) {
        return 1;
    }
    if (!child.haveKey()) {
        LOGE("Wallet: no private key for %s.", hex_str(key_id).c_str());
        return 1;
    }
    key.resize(32);
    memcpy(key.data(), child.key(), 32);
    return 0;
}

int BaseWallet::getKey(secure_bytes &key, const std::vector<unsigned char> &key_id)
{
    BSX_SCOPED_LOCK lock(m_db->m_mtx_db);
    if (0 != m_db->openDB()) {
        return 1;
    }
    int rv = getKeyLocked(key, key_id);
    m_db->closeDB();
    return rv;
}

int BaseWallet::getNewKey(std::vector<unsigned char> &pubkey, std::vector<unsigned char> &key_id,
                          int change)
{
    if (!m_ci) {
        LOGE("Wallet has no coin interface.");
        return 1;
    }

    BSX_SCOPED_LOCK lock(m_db->m_mtx_db);
    if (0 != m_db->openDB()) {
        return 1;
    }
    int rv = getNewKeyLocked(pubkey, key_id, change);
    m_db->closeDB();
    return rv;
}

int BaseWallet::getNewKeyLocked(std::vector<unsigned char> &pubkey,
                                std::vector<unsigned char> &key_id, int change)
{
    if (!m_ci) {
        LOGE("Wallet has no coin interface.");
        return 1;
    }

    int rv{1};
    int key_index{0};
    const int purpose = change == 0 || change == 1 ? chainPurpose() : BIP44_PURPOSE;
    if (change >= 0 && 0 == m_db->getNextWalletKeyIndex(key_index, coinType(), change, purpose)) {
        rv = getPathKeyLocked(pubkey, key_id, {(uint32_t)change, (uint32_t)key_index}, purpose);
    }

    if (rv != 0) {
        LOGE("getNewKey failed for coin %d change %d.", coinType(), change);
    }
    return rv;
}

int BaseWallet::getPathKey(std::vector<unsigned char> &pubkey, std::vector<unsigned char> &key_id,
                           const std::vector<uint32_t> &path)
{
    if (!m_ci) {
        LOGE("Wallet has no coin interface.");
        return 1;
    }

    BSX_SCOPED_LOCK lock(m_db->m_mtx_db);
    if (0 != m_db->openDB()) {
        return 1;
    }
    int rv = getPathKeyLocked(pubkey, key_id, path);
    m_db->closeDB();
    return rv;
}

int BaseWallet::getPathKeyLocked(std::vector<unsigned char> &pubkey,
                                 std::vector<unsigned char> &key_id,
                                 const std::vector<uint32_t> &path, int purpose)
{
    if (!m_ci) {
        LOGE("Wallet has no coin interface.");
        return 1;
    }

    int rv{1};
    ExtKey child(*m_ctx);
    if (0 == deriveChild(child, path, purpose)) {
        pubkey.resize(ExtKey::PUBKEY_SIZE);
        if (0 == child.getPubkey(pubkey.data()) && 0 == m_ci->getPubkeyHash(key_id, pubkey)) {
            std::vector<uint32_t> existing;
            int existing_purpose{0};
            int rv_load = lookupKeyPathLocked(existing, existing_purpose, key_id);
            if (rv_load == 0 && existing == path && existing_purpose == purpose) {
                rv = 0;
            } else if (rv_load == 0) {
                LOGE("getPathKey: key %s exists on another path.", hex_str(key_id).c_str());
            } else if (rv_load == 2 &&
                       0 == m_db->saveWalletKey(coinType(), key_id, path, pubkey, purpose)) {
                rv = 0;
            }
        }
    }

    if (rv != 0) {
        LOGE("getPathKey failed for coin %d.", coinType());
        pubkey.clear();
        key_id.clear();
    }
    return rv;
}

int BaseWallet::getScriptForNewKey(std::vector<unsigned char> &script, int change)
{
    std::vector<unsigned char> pubkey, key_id;
    if (0 != getNewKey(pubkey, key_id, change)) {
        return 1;
    }
    return m_ci->getScriptForPubkeyHash(script, key_id);
}

int BaseWallet::getBalance(int64_t &balance)
{
    LOGE("BaseWallet: this wallet does not track a balance.");
    return 1;
}

int BaseWallet::getChangeScript(std::vector<unsigned char> &script)
{
    return getScriptForNewKey(script, 1);
}

int BaseWallet::getReceiveScript(std::vector<unsigned char> &script)
{
    return getScriptForNewKey(script, 0);
}

int BaseWallet::signTx(std::vector<unsigned char> &tx_data, std::map<int, SwapInput> &prevouts,
                       std::string &str_error)
{
    if (!m_ci) {
        str_error = "Wallet has no coin interface";
        return 1;
    }

    int rv{0};
    std::vector<secure_bytes> keys;
    for (const auto &[input_n, si] : prevouts) {
        const std::vector<unsigned char> *pscript = si.m_output ? si.m_output->script() : nullptr;
        std::vector<unsigned char> key_id;
        secure_bytes key;
        if (!pscript || 0 != m_ci->getPubkeyHashFromScript(key_id, *pscript)) {
            str_error = strprintf("No signing key id for input %d", input_n);
            rv = 1;
            break;
        }
        if (0 != getKey(key, key_id)) {
            str_error = strprintf("Key not found for %s", hex_str(key_id).c_str());
            rv = 1;
            break;
        }
        if (std::find(keys.begin(), keys.end(), key) == keys.end()) {
            keys.push_back(std::move(key));
        }
    }

    if (rv == 0) {
        const std::vector<std::span<const unsigned char>> vkeys(keys.begin(), keys.end());
        int num_signed = m_ci->signTx(tx_data, prevouts, vkeys);
        if (num_signed != (int)prevouts.size()) {
            str_error = strprintf("Signed %d inputs of %d", num_signed, (int)prevouts.size());
            rv = 1;
        }
    }

    return rv;
}

} // namespace bsx
