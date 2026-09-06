/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "native_wallet.h"

#include "coins/interface.h"

namespace bsx {

int NativeWallet::getNewDepositKey(std::vector<unsigned char> &pubkey,
                                   std::vector<unsigned char> &key_id)
{
    return getNewKey(pubkey, key_id, DEPOSIT_KEY_PATH_MARKER);
}

int NativeWallet::getDepositScript(std::vector<unsigned char> &script, uint32_t index) const
{
    ExtKey child(*m_ctx);
    std::vector<unsigned char> pubkey(ExtKey::PUBKEY_SIZE), key_id;
    if (!m_ci || 0 != deriveChild(child, {DEPOSIT_KEY_PATH_MARKER, index}) ||
        0 != child.getPubkey(pubkey.data()) || 0 != m_ci->getPubkeyHash(key_id, pubkey)) {
        return 1;
    }
    return m_ci->getScriptForPubkeyHash(script, key_id);
}

int NativeWallet::recordDepositKeyLocked(uint32_t index)
{
    std::vector<unsigned char> pubkey, key_id;
    return getPathKeyLocked(pubkey, key_id, {DEPOSIT_KEY_PATH_MARKER, index});
}

} // namespace bsx
