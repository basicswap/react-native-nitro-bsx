/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "bsx/swap.h"
#include "bsx_db.h"
#include "util/mutex.h"
#include "util/tinyformat.h"

#include <cstdint>
#include <string>
#include <vector>

namespace bsx {
namespace xmr {

// Where an AccountWallet keeps its state; each call takes m_mtx held
class WalletStore {
  public:
    explicit WalletStore(BSX_MUTEX &mtx) : m_mtx(mtx) {}
    virtual ~WalletStore() = default;

    virtual int getInt(const std::string &name, int64_t &value) REQUIRES(m_mtx) = 0;
    virtual int setInt(const std::string &name, int64_t value) REQUIRES(m_mtx) = 0;
    virtual int loadOutputs(std::vector<XmrWalletOutput> &outputs) REQUIRES(m_mtx) = 0;
    virtual int saveOutput(const XmrWalletOutput &output) REQUIRES(m_mtx) = 0;
    virtual int deleteOutput(const std::vector<unsigned char> &txid, int txout_n)
        REQUIRES(m_mtx) = 0;
    virtual int loadSends(std::vector<WalletSend> &sends) REQUIRES(m_mtx) = 0;
    virtual int saveSend(const WalletSend &send) REQUIRES(m_mtx) = 0;

    BSX_MUTEX &m_mtx;
};

class BSXDBWalletStore : public WalletStore {
  public:
    BSXDBWalletStore(BSXDB &db, int coin_type)
        : WalletStore(db.m_mtx_db), m_db(db), m_coin_type(coin_type)
    {
    }

    // m_mtx is m_db.m_mtx_db, which the analysis can't follow through the reference
    int getInt(const std::string &name, int64_t &value) override NO_THREAD_SAFETY_ANALYSIS
    {
        return m_db.getKVInt(kvKey(name), value);
    }
    int setInt(const std::string &name, int64_t value) override NO_THREAD_SAFETY_ANALYSIS
    {
        return m_db.setKVInt(kvKey(name), value);
    }
    int loadOutputs(std::vector<XmrWalletOutput> &outputs) override NO_THREAD_SAFETY_ANALYSIS
    {
        return m_db.loadXmrWalletOutputs(outputs, m_coin_type);
    }
    int saveOutput(const XmrWalletOutput &output) override NO_THREAD_SAFETY_ANALYSIS
    {
        return m_db.saveXmrWalletOutput(output);
    }
    int deleteOutput(const std::vector<unsigned char> &txid,
                     int txout_n) override NO_THREAD_SAFETY_ANALYSIS
    {
        return m_db.deleteXmrWalletOutput(m_coin_type, txid, txout_n);
    }
    int loadSends(std::vector<WalletSend> &sends) override NO_THREAD_SAFETY_ANALYSIS
    {
        return m_db.loadWalletSends(sends, m_coin_type);
    }
    int saveSend(const WalletSend &send) override NO_THREAD_SAFETY_ANALYSIS
    {
        return m_db.saveWalletSend(send);
    }

  private:
    std::string kvKey(const std::string &name) const
    {
        return strprintf("xmr_wallet:%d:%s", m_coin_type, name);
    }

    BSXDB &m_db;
    int m_coin_type;
};

} // namespace xmr
} // namespace bsx
