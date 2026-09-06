/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "host_wallet.h"

#include "coins/interface.h"
#include "coins/types.h"
#include "util/log.h"
#include "util/tinyformat.h"

namespace bsx {

int HostWallet::signTx(std::vector<unsigned char> &tx_data, std::map<int, SwapInput> &prevouts,
                       std::string &str_error)
{
    if (!m_sign_tx) {
        str_error = "No sign callback set";
        return 1;
    }

    auto tx = m_ci->getTransaction();
    if (tx->from_bytes(tx_data.data(), tx_data.size()) < 1) {
        str_error = "Could not decode the transaction to sign";
        return 1;
    }
    unsigned char txid[32];
    if (0 != tx->getTxid(txid)) {
        str_error = "Could not compute the txid of the transaction to sign";
        return 1;
    }

    std::vector<unsigned char> psbt;
    if (0 != m_ci->makePsbt(psbt, *tx, prevouts)) {
        str_error = "Could not build a psbt for the host";
        return 1;
    }

    std::vector<unsigned char> signed_tx;
    std::string host_error;
    const int rv = m_sign_tx(signed_tx, host_error, Coins::to_str(coinType()), psbt);
    if (rv != 0) {
        str_error = host_error.empty() ? "The host did not sign the transaction" : host_error;
        return rv == SIGN_LATER ? SIGN_LATER : 1;
    }

    // Signing fills in witnesses, which the txid does not cover, so anything
    // else the host changed would silently redirect funds - and the swap is
    // already watching the chain for this id.
    auto signed_parsed = m_ci->getTransaction();
    if (signed_parsed->from_bytes(signed_tx.data(), signed_tx.size()) < 1) {
        str_error = "The host returned a transaction that could not be decoded";
        return 1;
    }
    unsigned char signed_txid[32];
    if (0 != signed_parsed->getTxid(signed_txid) || 0 != memcmp(txid, signed_txid, 32)) {
        str_error = "The host returned a different transaction";
        return 1;
    }

    // Only on success: a half-written tx_data would be broadcast as-is.
    tx_data = std::move(signed_tx);
    return 0;
}

int HostWallet::getBalance(int64_t &balance)
{
    if (!m_get_balance) {
        LOGE("HostWallet: no balance callback set.");
        return 1;
    }
    return m_get_balance(balance, Coins::to_str(coinType()));
}

int HostWallet::setAccountExtkey(const unsigned char *data)
{
    ExtKey account(*m_ctx);
    if (0 != account.decode(data)) {
        LOGE("HostWallet: failed to decode account extkey.");
        return 1;
    }
    return setAccountKey(account);
}

} // namespace bsx
