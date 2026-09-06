/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "wallet/native_wallet.h"

#include <functional>

namespace bsx {

// A native wallet that can also ask the host for key ids that are not ours -
// the example app stands its wallet up in js, so that is where its funding keys
// live.  The callback reaches js, so it is only usable
// with no lock held.
class DebugWallet : public NativeWallet {
  public:
    using NativeWallet::NativeWallet;

    using GetKeyCallback =
        std::function<int(std::vector<unsigned char> &key, const std::string &coin,
                          const std::vector<unsigned char> &key_id)>;

    int walletType() const override { return WalletTypes::DEBUG_WALLET; }

    void setGetKeyCallback(GetKeyCallback callback) { m_get_key = std::move(callback); }

    int getKey(secure_bytes &key, const std::vector<unsigned char> &key_id) override
        LOCKS_EXCLUDED(m_db->m_mtx_db);

  private:
    GetKeyCallback m_get_key;
};

} // namespace bsx
