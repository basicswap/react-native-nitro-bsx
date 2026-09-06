/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "debug_wallet.h"

#include "coins/types.h"
#include "util/log.h"
#include "util/str.h"

namespace bsx {

int DebugWallet::getKey(secure_bytes &key, const std::vector<unsigned char> &key_id)
{
    if (0 == NativeWallet::getKey(key, key_id)) {
        return 0;
    }
    if (!m_get_key) {
        return 1;
    }

    // Not one of ours, so the host is standing in for a wallet we do not have.
    // No lock is held by this point, which is what makes reaching js safe.
    std::vector<unsigned char> host_key;
    const int rv = m_get_key(host_key, Coins::to_str(coinType()), key_id);
    key.assign(host_key.begin(), host_key.end());
    memory_cleanse(host_key.data(), host_key.size());
    if (rv != 0) {
        LOGE("DebugWallet: no key returned for %s.", hex_str(key_id).c_str());
        return 1;
    }
    if (key.size() != 32) {
        LOGE("DebugWallet: unexpected key length for %s.", hex_str(key_id).c_str());
        key.clear();
        return 1;
    }
    return 0;
}

} // namespace bsx
