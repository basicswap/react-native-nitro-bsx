/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "wallet/base_wallet.h"

namespace bsx {

// Derives and signs from its own account key: the coins on its keys are the module's.
class NativeWallet : public BaseWallet {
  public:
    using BaseWallet::BaseWallet;

    // Apart from receive (0), change (1) and the swap keys (9999999) at this level.
    static constexpr uint32_t DEPOSIT_KEY_PATH_MARKER{9999998};

    int walletType() const override { return WalletTypes::NATIVE; }

    int getNewDepositKey(std::vector<unsigned char> &pubkey, std::vector<unsigned char> &key_id)
        LOCKS_EXCLUDED(m_db->m_mtx_db);
    // Records nothing, so scanning ahead of the chain allocates no index.
    int getDepositScript(std::vector<unsigned char> &script, uint32_t index) const;
    int recordDepositKeyLocked(uint32_t index) REQUIRES(m_db->m_mtx_db);
};

} // namespace bsx
