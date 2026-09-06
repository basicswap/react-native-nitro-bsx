/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "bsx_db.h"
#include "coins/primitives.h"
#include "crypto/extkey.h"
#include "crypto/secure_bytes.h"

#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace bsx {

class BSXContext;
class CoinInterface;

namespace WalletTypes {
enum WalletTypes {
    DEBUG_WALLET = 1,
    HOST = 2,
    NATIVE = 3,
    ACCOUNT = 4,
};
int from_str(const char *str_type);
} // namespace WalletTypes

// Only a wallet holding the private tree derives hardened levels; a host wallet
// is handed the account key already derived, so this never has to agree with
// what the host used.

// Custody, as opposed to chain protocol: what the module owns, what it can sign
// and where its money goes.  Holds a CoinInterface, never the reverse.
//
// Every method self-locks, hence LOCKS_EXCLUDED throughout.  A host wallet
// answers getKey from js, and the engine thread holding m_mtx_db while waiting
// on js is the deadlock BSXModule.h:246 already documents.
class BaseWallet {
  public:
    BaseWallet(const BSXContext &ctx, std::shared_ptr<CoinInterface> ci, BSXDB &db)
        : m_ctx(&ctx), m_account(ctx), m_ci(ci), m_db(&db)
    {
    }
    virtual ~BaseWallet() {}

    BaseWallet(const BaseWallet &) = delete;
    BaseWallet &operator=(const BaseWallet &) = delete;

    // The account setAccountKey takes: swap and deposit keys always derive below it
    static constexpr int BIP44_PURPOSE{44};

    virtual int walletType() const = 0;
    int coinType() const;
    // The module passes itself as the db, so its m_mtx_db is this one under another name
    void assertDbLockHeld() const ASSERT_CAPABILITY(m_db->m_mtx_db) {}
    bool haveAccountKey() const { return m_have_account; }
    // The module derives m/44'/{slip44}'/{account}' from the main seed and hands
    // it over; the wallet only ever derives non-hardened children below it.
    int setAccountKey(const ExtKey &account);

    // change is 0 for receive, 1 for change.  Allocates the next index and
    // persists it, so a key handed out is always recoverable from the seed.
    virtual int getNewKey(std::vector<unsigned char> &pubkey, std::vector<unsigned char> &key_id,
                          int change) LOCKS_EXCLUDED(m_db->m_mtx_db);
    virtual int getNewKeyLocked(std::vector<unsigned char> &pubkey,
                                std::vector<unsigned char> &key_id, int change)
        REQUIRES(m_db->m_mtx_db);
    // Derives at an explicit path below the account and records it, allocating
    // nothing: the same path always hands back the same key.
    virtual int getPathKey(std::vector<unsigned char> &pubkey, std::vector<unsigned char> &key_id,
                           const std::vector<uint32_t> &path) LOCKS_EXCLUDED(m_db->m_mtx_db);
    virtual int getPathKeyLocked(std::vector<unsigned char> &pubkey,
                                 std::vector<unsigned char> &key_id,
                                 const std::vector<uint32_t> &path, int purpose = BIP44_PURPOSE)
        REQUIRES(m_db->m_mtx_db);
    // Our own key ids resolve to a path in wallet_keys and are derived from the
    // account key; anything else falls back to the raw store, which holds the
    // keys HD cannot cover.  Neither needs a host, so both work under a lock.
    virtual int getKey(secure_bytes &key, const std::vector<unsigned char> &key_id)
        LOCKS_EXCLUDED(m_db->m_mtx_db);
    virtual int getKeyLocked(secure_bytes &key, const std::vector<unsigned char> &key_id)
        REQUIRES(m_db->m_mtx_db);

    // Spendable balance, in the coin's smallest unit.  A wallet that does not
    // hold its own coins cannot answer and says so rather than reporting zero:
    // "none" and "not known" are the same number and mean opposite things.
    virtual int getBalance(int64_t &balance) LOCKS_EXCLUDED(m_db->m_mtx_db);

    virtual int getChangeScript(std::vector<unsigned char> &script) LOCKS_EXCLUDED(m_db->m_mtx_db);
    virtual int getReceiveScript(std::vector<unsigned char> &script) LOCKS_EXCLUDED(m_db->m_mtx_db);

    // Set by a wallet that signs whole transactions itself, leaving signTx
    // below unused.  Nothing sets it yet - the host-signing mode is what it is
    // for, and which side signs is not settled.
    virtual bool canSignWholeTx() const { return false; }

    // Signs every input in prevouts.  Overridable so a host that never releases
    // private keys can sign instead, without a second code path here.
    virtual int signTx(std::vector<unsigned char> &tx_data, std::map<int, SwapInput> &prevouts,
                       std::string &str_error) LOCKS_EXCLUDED(m_db->m_mtx_db);
    // signTx's return for a signer that can't sign now but may later
    static constexpr int SIGN_LATER = 2;

  protected:
    // Returns 2 when the key id is not one of ours, matching BSXDB::loadKey.
    int lookupKeyPath(std::vector<uint32_t> &path, int &purpose,
                      const std::vector<unsigned char> &key_id) LOCKS_EXCLUDED(m_db->m_mtx_db);
    int lookupKeyPathLocked(std::vector<uint32_t> &path, int &purpose,
                            const std::vector<unsigned char> &key_id) REQUIRES(m_db->m_mtx_db);
    virtual int chainPurpose() const { return BIP44_PURPOSE; }
    virtual const ExtKey *accountKey(int purpose) const;
    int deriveChild(ExtKey &out, const std::vector<uint32_t> &path,
                    int purpose = BIP44_PURPOSE) const;
    int getScriptForNewKey(std::vector<unsigned char> &script, int change)
        LOCKS_EXCLUDED(m_db->m_mtx_db);

    const BSXContext *m_ctx;
    ExtKey m_account;
    bool m_have_account{false};
    std::shared_ptr<CoinInterface> m_ci;
    BSXDB *m_db;
};

} // namespace bsx
