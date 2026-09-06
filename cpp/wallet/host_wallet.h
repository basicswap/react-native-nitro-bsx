/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "wallet/base_wallet.h"

#include <functional>

namespace bsx {

// Derives its own keys from an account the host supplied.  It never asks the
// host for one: the keys the host owns are the funding prevouts, and the host
// signs those transactions itself.  The callback reaches js, so it is only
// usable with no lock held.
class HostWallet : public BaseWallet {
  public:
    using BaseWallet::BaseWallet;

    // Replaces tx_data with the signed transaction, or leaves it untouched and
    // returns non-zero with the host's reason in str_error, SIGN_LATER when the
    // host can't sign now.  The psbt carries the
    // transaction and the prevouts it spends, so the host signs without having to
    // be told how to pair them.
    using SignTxCallback =
        std::function<int(std::vector<unsigned char> &tx_data, std::string &str_error,
                          const std::string &coin, const std::vector<unsigned char> &psbt)>;

    // Spendable, in the coin's smallest unit.  The host holds the coins, so it
    // is the only side that can count them.
    using GetBalanceCallback = std::function<int(int64_t &balance, const std::string &coin)>;

    int walletType() const override { return WalletTypes::HOST; }

    int setAccountExtkey(const unsigned char *data /* ExtKey::SERIALISED_SIZE */);
    void setSignTxCallback(SignTxCallback callback) { m_sign_tx = std::move(callback); }
    void setGetBalanceCallback(GetBalanceCallback callback) { m_get_balance = std::move(callback); }

    int getBalance(int64_t &balance) override LOCKS_EXCLUDED(m_db->m_mtx_db);

    bool canSignWholeTx() const override { return true; }
    int signTx(std::vector<unsigned char> &tx_data, std::map<int, SwapInput> &prevouts,
               std::string &str_error) override LOCKS_EXCLUDED(m_db->m_mtx_db);

  private:
    SignTxCallback m_sign_tx;
    GetBalanceCallback m_get_balance;
};

} // namespace bsx
