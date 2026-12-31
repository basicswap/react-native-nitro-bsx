/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "glue_config.h"
#include "munit.h"

#include "mock_echo.h"

#include "BSXModule.h"
#include "coins/btc_base/interface.h"
#include "coins/btc_base/primitives.h"
#include "coins/registry.h"
#include "coins/types.h"
#include "contrib/unilib/uninorms.h"
#include "contrib/unilib/utf8.h"
#include "crypto/extkey.h"
#include "crypto/util.h"
#include "mnemonic/mnemonic.h"
#include "schema.h"
#include "util/str.h"
#include "wallet/account_wallet.h"
#include "wallet/debug_wallet.h"
#include "wallet/encrypted_seed.h"
#include "wallet/host_wallet.h"
#include "wallet/native_wallet.h"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <set>
#include <sstream>
#include <string.h>
#include <string>
#include <thread>
#include <vector>

namespace fs = std::filesystem;

static const char *TEST_SEED_HEX =
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

class WalletModule : public bsx::BSXModule {
  public:
    using bsx::BSXModule::m_pending_sends;
    void notifyMessage(const char *type, const std::string &message) override
    {
        m_notified.emplace_back(type, message);
    }
    std::vector<std::pair<std::string, std::string>> m_notified;
    using bsx::BSXModule::updateDepositFrom;
    // Hands back the wallet it replaced
    std::shared_ptr<bsx::BaseWallet>
    swapWallet(int coin_type, std::shared_ptr<bsx::BaseWallet> w) NO_THREAD_SAFETY_ANALYSIS
    {
        for (auto &held : m_wallets) {
            if (held->coinType() == coin_type) {
                std::swap(held, w);
                return w;
            }
        }
        return nullptr;
    }
};

static WalletModule module;

static void configure(const std::string &json)
{
    nlohmann::json j = nlohmann::json::parse(json);
    j["chain"] = "regtest";
    j["client"] = "test";
    j["bridge_pubkey"] = TEST_BRIDGE_PUBKEY;
    std::ofstream f(module.m_settings.m_datadir + "/config.json");
    f << j.dump();
}

void *setup_test_wallet(const MunitParameter params[], void *user_data)
{
    const std::string dir = "/tmp/mbsx_unittests/wallet";
    fs::create_directories(dir);
    fs::remove(dir + "/db.sqlite");
    fs::remove(dir + "/config.json");

    module.setDataDir(dir);
    module.setDataChainType(bsx::ChainParams::REGTEST);
    module.m_bridge_enabled = false;
    writeGlueKey(dir);
    munit_assert(0 == module.initialise(false));
    munit_assert(0 == module.addCi(bsx::Coins::LTC));
    return nullptr;
}

void teardown_test_wallet(void *fixture) { module.finalise(); }

static std::vector<unsigned char> test_seed()
{
    std::vector<unsigned char> seed;
    munit_assert(0 == bsx::decode_hex(seed, TEST_SEED_HEX));
    return seed;
}

// The account the host would keep private, for the tests that need to derive
// the same keys the module derives from its public half.
static bsx::ExtKey test_account()
{
    std::vector<unsigned char> seed = test_seed();
    bsx::ExtKey master(module), account(module);
    munit_assert(0 == master.setSeed(seed.data(), seed.size()));
    munit_assert(0 == master.derivePath(account, "44h/1h/0h"));
    return account;
}

MunitResult test_wallet_debug_keys(const MunitParameter params[], void *data)
{
    auto ci = module.ci(bsx::Coins::LTC);
    munit_assert(ci != nullptr);

    bsx::DebugWallet wallet(module, ci, module);
    munit_assert(0 == wallet.setAccountKey(test_account()));
    munit_assert(wallet.haveAccountKey());
    munit_assert(wallet.coinType() == bsx::Coins::LTC);
    munit_assert(wallet.walletType() == bsx::WalletTypes::DEBUG_WALLET);

    std::set<std::vector<unsigned char>> key_ids;
    for (int change = 0; change < 2; ++change) {
        for (int i = 0; i < 3; ++i) {
            std::vector<unsigned char> pubkey, key_id;
            munit_assert(0 == wallet.getNewKey(pubkey, key_id, change));
            munit_assert(pubkey.size() == 33);
            munit_assert(key_id.size() == 20);
            key_ids.insert(key_id);

            std::vector<unsigned char> pubkey_from_key;
            bsx::secure_bytes key;
            munit_assert(0 == wallet.getKey(key, key_id));
            munit_assert(key.size() == 32);
            munit_assert(0 == module.getPubkey(pubkey_from_key, key));
            munit_assert(pubkey_from_key == pubkey);
        }
    }
    munit_assert(key_ids.size() == 6);

    bsx::secure_bytes key;
    munit_assert(0 != wallet.getKey(key, std::vector<unsigned char>(20, 0xab)));

    // Indices are persisted, so a wallet rebuilt from the same seed keeps
    // issuing new keys rather than handing out the first one again.
    bsx::DebugWallet reopened(module, ci, module);
    munit_assert(0 == reopened.setAccountKey(test_account()));
    std::vector<unsigned char> pubkey, key_id;
    munit_assert(0 == reopened.getNewKey(pubkey, key_id, 0));
    munit_assert(key_ids.count(key_id) == 0);
    munit_assert(0 == reopened.getKey(key, *key_ids.begin()));

    return MUNIT_OK;
}

MunitResult test_wallet_main_extkey(const MunitParameter params[], void *data)
{
    munit_assert(0 == module.addWallet(bsx::Coins::LTC, bsx::WalletTypes::DEBUG_WALLET));
    auto w = module.wallet(bsx::Coins::LTC);

    // First call generates a mnemonic, stores the seed, and from that one secret
    // sets both the wallet's account key and the identity key.
    munit_assert(0 == module.loadOrCreateMainExtkey(bsx::BSXModule::SEED_PASSWORD));
    munit_assert(w->haveAccountKey());
    std::vector<unsigned char> identity_pubkey;
    munit_assert(0 == module.getIdentityPubkey(identity_pubkey));
    munit_assert(identity_pubkey.size() == 33);

    std::vector<unsigned char> pubkey_a, key_id_a;
    munit_assert(0 == w->getNewKey(pubkey_a, key_id_a, 0));

    // The second call loads the stored seed rather than making one, so a key
    // issued before it must still be signable - that is what proves the envelope
    // round-tripped and the same tree came back.
    munit_assert(0 == module.loadOrCreateMainExtkey(bsx::BSXModule::SEED_PASSWORD));
    std::vector<unsigned char> identity_pubkey_2;
    munit_assert(0 == module.getIdentityPubkey(identity_pubkey_2));
    munit_assert(identity_pubkey_2 == identity_pubkey);

    std::vector<unsigned char> pubkey_from_key;
    bsx::secure_bytes key;
    munit_assert(0 == w->getKey(key, key_id_a));
    munit_assert(0 == module.getPubkey(pubkey_from_key, key));
    munit_assert(pubkey_from_key == pubkey_a);

    std::vector<unsigned char> pubkey_b, key_id_b;
    munit_assert(0 == w->getNewKey(pubkey_b, key_id_b, 0));
    munit_assert(key_id_b != key_id_a);

    munit_assert(0 != module.loadOrCreateMainExtkey("wrong"));

    return MUNIT_OK;
}

MunitResult test_wallet_mnemonic_restore(const MunitParameter params[], void *data)
{
    bsx::SecureString stored_passphrase;
    const std::string db_path = "/tmp/mbsx_unittests/wallet/db.sqlite";
    const bsx::SecureString password(bsx::BSXModule::SEED_PASSWORD);
    bsx::SecureString phrase, phrase_2;
    std::string birthday, birthday_2;
    munit_assert_int(2, ==, module.getMnemonic(phrase, stored_passphrase, birthday, password));

    module.finalise();
    fs::remove(db_path);
    configure("{\"store_mnemonic\":true}");
    munit_assert(0 == module.initialise(false));
    munit_assert_int(0, ==, module.getMnemonic(phrase, stored_passphrase, birthday, password));
    munit_assert_size(std::count(phrase.begin(), phrase.end(), ' '), ==, 23);
    munit_assert(birthday == bsx::unix_to_iso_date(module.getTime()));
    munit_assert_int(3, ==, module.getMnemonic(phrase_2, stored_passphrase, birthday_2, "wrong"));
    std::vector<unsigned char> identity_pubkey, identity_pubkey_2;
    munit_assert(0 == module.getIdentityPubkey(identity_pubkey));

    bsx::SecureString typed = "\n " + phrase + "  ";
    std::replace(typed.begin(), typed.end(), ' ', '\t');
    std::transform(typed.begin(), typed.end(), typed.begin(), ::toupper);
    module.finalise();
    fs::remove(db_path);
    munit_assert_int(3, ==, module.setRestoreRefundAddress(bsx::Coins::LTC, "an address"));
    munit_assert(0 == module.setRestoreMnemonic(typed, "2026-01-31", "", false));
    munit_assert(0 == module.setRestoreRefundAddress(bsx::Coins::LTC, "an address"));
    munit_assert(0 != module.initialise(false));
    module.finalise();
    fs::remove(db_path);
    munit_assert(0 == module.setRestoreMnemonic(typed, "2026-01-31", "", false));
    munit_assert(0 == module.initialise(false));
    munit_assert(0 == module.getIdentityPubkey(identity_pubkey_2));
    munit_assert(identity_pubkey_2 == identity_pubkey);
    munit_assert_int(0, ==, module.getMnemonic(phrase_2, stored_passphrase, birthday_2, password));
    munit_assert(phrase_2 == phrase);
    munit_assert(birthday_2 == "2026-01-31");

    module.finalise();
    munit_assert(0 == module.setRestoreMnemonic(phrase, birthday, "", false));
    munit_assert(0 != module.initialise(false));
    module.finalise();

    bsx::SecureString bad_checksum = "abandon";
    for (int i = 1; i < 24; ++i) {
        bad_checksum += " abandon";
    }
    munit_assert_int(1, ==, module.setRestoreMnemonic(bad_checksum, birthday, "", false));
    munit_assert_int(2, ==, module.setRestoreMnemonic(phrase, "2026-02-30", "", false));
    munit_assert_int(2, ==,
                     module.setRestoreMnemonic(
                         phrase, bsx::unix_to_iso_date(module.getTime() + 2 * 86400), "", false));

    configure("{}");
    fs::remove(db_path);
    munit_assert(0 == module.initialise(false));
    return MUNIT_OK;
}

MunitResult test_wallet_new_mnemonic(const MunitParameter params[], void *data)
{
    bsx::SecureString stored_passphrase;
    const std::string db_path = "/tmp/mbsx_unittests/wallet/db.sqlite";
    const bsx::SecureString password(bsx::BSXModule::SEED_PASSWORD);
    const bsx::SecureString passphrase = "an extra word";
    const std::string birthday = bsx::unix_to_iso_date(module.getTime());
    bsx::SecureString phrase, phrase_2, stored;
    std::string stored_birthday;
    std::vector<unsigned char> plain, with_passphrase, made, again;
    auto restart = [&]() {
        module.finalise();
        fs::remove(db_path);
    };

    munit_assert(0 == bsx::BSXModule::newMnemonic(phrase, bsx::mnemonic::WLL_ENGLISH));
    munit_assert(0 == bsx::BSXModule::newMnemonic(phrase_2, bsx::mnemonic::WLL_ENGLISH));
    munit_assert_size(std::count(phrase.begin(), phrase.end(), ' '), ==, 23);
    munit_assert(phrase != phrase_2);

    restart();
    configure("{\"store_mnemonic\":true}");
    munit_assert(0 == module.initialise(false));
    munit_assert_int(0, ==,
                     module.getMnemonic(stored, stored_passphrase, stored_birthday, password));
    munit_assert(stored != phrase && stored != phrase_2);

    restart();
    munit_assert(0 == module.setMnemonic(phrase, "", false));
    munit_assert(0 == module.initialise(false));
    munit_assert_int(0, ==,
                     module.getMnemonic(stored, stored_passphrase, stored_birthday, password));
    munit_assert(stored == phrase);
    munit_assert(stored_birthday == birthday);
    munit_assert_int(3, ==, module.setMnemonic(phrase_2, "", false));
    munit_assert(0 == module.getIdentityPubkey(plain));

    restart();
    munit_assert(0 == module.setRestoreMnemonic(phrase, birthday, "", false));
    munit_assert(0 == module.initialise(false));
    munit_assert(0 == module.getIdentityPubkey(again));
    munit_assert(again == plain);

    restart();
    munit_assert(0 == module.setRestoreMnemonic(phrase, birthday, passphrase, false));
    munit_assert(0 == module.initialise(false));
    munit_assert(0 == module.getIdentityPubkey(with_passphrase));
    munit_assert(with_passphrase != plain);
    munit_assert_int(0, ==,
                     module.getMnemonic(stored, stored_passphrase, stored_birthday, password));
    munit_assert(stored == phrase);

    restart();
    munit_assert(0 == module.setMnemonic(phrase_2, passphrase, false));
    munit_assert(0 == module.initialise(false));
    munit_assert(0 == module.getIdentityPubkey(made));
    restart();
    munit_assert(0 == module.setRestoreMnemonic(phrase_2, birthday, passphrase, false));
    munit_assert(0 == module.initialise(false));
    munit_assert(0 == module.getIdentityPubkey(again));
    munit_assert(again == made);

    restart();
    munit_assert(0 == module.setMnemonic(phrase, "", false));
    munit_assert(0 == module.setRestoreMnemonic(phrase_2, birthday, "", false));
    munit_assert(0 != module.initialise(false));

    restart();
    munit_assert(0 == module.initialise(false));
    module.finalise();
    munit_assert(0 == module.setMnemonic(phrase, "", false));
    munit_assert(0 != module.initialise(false));
    module.finalise();
    munit_assert(0 == module.initialise(false));
    module.finalise();

    bsx::SecureString bad_checksum = "abandon";
    for (int i = 1; i < 24; ++i) {
        bad_checksum += " abandon";
    }
    munit_assert_int(1, ==, module.setMnemonic(bad_checksum, "", false));

    bsx::secure_bytes entropy(16);
    munit_rand_memory(entropy.size(), entropy.data());
    bsx::SecureString twelve;
    std::string str_error;
    munit_assert(0 ==
                 bsx::mnemonic::Encode(bsx::mnemonic::WLL_ENGLISH, entropy, twelve, str_error));
    munit_assert_size(std::count(twelve.begin(), twelve.end(), ' '), ==, 11);
    restart();
    munit_assert(0 == module.setRestoreMnemonic(twelve, birthday, "", false));
    munit_assert(0 == module.initialise(false));
    munit_assert_int(0, ==,
                     module.getMnemonic(stored, stored_passphrase, stored_birthday, password));
    munit_assert(stored == twelve);

    configure("{}");
    restart();
    munit_assert(0 == module.initialise(false));
    return MUNIT_OK;
}

MunitResult test_wallet_mnemonic_japanese(const MunitParameter params[], void *data)
{
    bsx::SecureString stored_passphrase;
    const std::string db_path = "/tmp/mbsx_unittests/wallet/db.sqlite";
    const bsx::SecureString password(bsx::BSXModule::SEED_PASSWORD);
    const std::string birthday = bsx::unix_to_iso_date(module.getTime());
    const bsx::SecureString extra = "パスフレーズ";
    bsx::SecureString phrase, stored;
    std::string stored_birthday;
    std::vector<unsigned char> made, again;
    auto restart = [&]() {
        module.finalise();
        fs::remove(db_path);
    };
    auto recode = [](const bsx::SecureString &in, bool composed, char32_t separator) {
        bsx::SecureU32String u32;
        ufal::unilib::utf8::decode(in, u32);
        if (composed) {
            ufal::unilib::uninorms::nfc(u32);
        } else {
            ufal::unilib::uninorms::nfd(u32);
        }
        std::replace(u32.begin(), u32.end(), separator == U' ' ? U'\u3000' : U' ', separator);
        bsx::SecureString out;
        ufal::unilib::utf8::encode(u32, out);
        return out;
    };

    munit_assert(0 == bsx::BSXModule::newMnemonic(phrase, bsx::mnemonic::WLL_JAPANESE));
    bsx::SecureU32String words;
    ufal::unilib::utf8::decode(phrase, words);
    munit_assert_size(std::count(words.begin(), words.end(), U'\u3000'), ==, 23);
    int language{-1};
    bsx::secure_bytes entropy;
    std::string str_error;
    munit_assert(0 == bsx::mnemonic::Decode(language, phrase, entropy, str_error));
    munit_assert_int(language, ==, bsx::mnemonic::WLL_JAPANESE);

    restart();
    configure("{\"store_mnemonic\":true}");
    munit_assert(0 == module.setMnemonic(phrase, extra, false));
    munit_assert(0 == module.initialise(false));
    munit_assert(0 == module.getIdentityPubkey(made));
    munit_assert_int(0, ==,
                     module.getMnemonic(stored, stored_passphrase, stored_birthday, password));
    munit_assert(stored == phrase);

    const bsx::SecureString written = recode(phrase, true, U'\u3000');
    munit_assert(written != phrase);
    restart();
    munit_assert(
        0 == module.setRestoreMnemonic(written, birthday, recode(extra, false, U'\u3000'), false));
    munit_assert(0 == module.initialise(false));
    munit_assert(0 == module.getIdentityPubkey(again));
    munit_assert(again == made);

    restart();
    munit_assert(0 ==
                 module.setRestoreMnemonic(recode(phrase, false, U' '), birthday, extra, false));
    munit_assert(0 == module.initialise(false));
    munit_assert(0 == module.getIdentityPubkey(again));
    munit_assert(again == made);

    restart();
    munit_assert(0 == module.setRestoreMnemonic(written, birthday, "", false));
    munit_assert(0 == module.initialise(false));
    munit_assert(0 == module.getIdentityPubkey(again));
    munit_assert(again != made);

    configure("{}");
    restart();
    munit_assert(0 == module.initialise(false));
    return MUNIT_OK;
}

MunitResult test_wallet_mnemonic_store_passphrase(const MunitParameter params[], void *data)
{
    const std::string db_path = "/tmp/mbsx_unittests/wallet/db.sqlite";
    const bsx::SecureString password(bsx::BSXModule::SEED_PASSWORD);
    const bsx::SecureString passphrase = "an extra word";
    const std::string birthday = bsx::unix_to_iso_date(module.getTime());
    bsx::SecureString phrase, stored, stored_passphrase;
    std::string stored_birthday;
    std::vector<unsigned char> made, again;
    auto restart = [&]() {
        module.finalise();
        fs::remove(db_path);
    };

    munit_assert(0 == bsx::BSXModule::newMnemonic(phrase, bsx::mnemonic::WLL_ENGLISH));
    configure("{\"store_mnemonic\":true}");

    restart();
    munit_assert(0 == module.setMnemonic(phrase, passphrase, true));
    munit_assert(0 == module.initialise(false));
    munit_assert_int(0, ==,
                     module.getMnemonic(stored, stored_passphrase, stored_birthday, password));
    munit_assert(stored == phrase);
    munit_assert(stored_passphrase == passphrase);
    munit_assert(0 == module.getIdentityPubkey(made));

    const bsx::SecureString new_password = "another password";
    munit_assert_int(0, ==, module.changeMainKeyPassword(password, new_password));
    munit_assert_int(0, ==,
                     module.getMnemonic(stored, stored_passphrase, stored_birthday, new_password));
    munit_assert(stored == phrase);
    munit_assert(stored_passphrase == passphrase);

    restart();
    munit_assert(0 == module.setMnemonic(phrase, passphrase, false));
    munit_assert(0 == module.initialise(false));
    munit_assert_int(0, ==,
                     module.getMnemonic(stored, stored_passphrase, stored_birthday, password));
    munit_assert(stored == phrase);
    munit_assert(stored_passphrase.empty());
    munit_assert(0 == module.getIdentityPubkey(again));
    munit_assert(again == made);

    restart();
    munit_assert(0 == module.setMnemonic(phrase, "", true));
    munit_assert(0 == module.initialise(false));
    munit_assert_int(0, ==,
                     module.getMnemonic(stored, stored_passphrase, stored_birthday, password));
    munit_assert(stored == phrase);
    munit_assert(stored_passphrase.empty());

    restart();
    munit_assert(0 == module.setRestoreMnemonic(phrase, birthday, passphrase, true));
    munit_assert(0 == module.initialise(false));
    munit_assert_int(0, ==,
                     module.getMnemonic(stored, stored_passphrase, stored_birthday, password));
    munit_assert(stored == phrase);
    munit_assert(stored_passphrase == passphrase);
    munit_assert(0 == module.getIdentityPubkey(again));
    munit_assert(again == made);

    configure("{}");
    restart();
    munit_assert(0 == module.setMnemonic(phrase, passphrase, true));
    munit_assert(0 == module.initialise(false));
    munit_assert_int(2, ==,
                     module.getMnemonic(stored, stored_passphrase, stored_birthday, password));

    restart();
    munit_assert(0 == module.initialise(false));
    return MUNIT_OK;
}

static uint32_t stored_iterations(bool mnemonic)
{
    std::vector<unsigned char> envelope;
    std::string birthday;
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    munit_assert(0 == module.openDB());
    munit_assert(0 == (mnemonic ? module.loadMainMnemonic(envelope, birthday)
                                : module.loadMainExtkey(envelope)));
    module.closeDB();
    return bsx::encrypted_seed::iterations(envelope);
}

MunitResult test_wallet_main_key_password(const MunitParameter params[], void *data)
{
    bsx::SecureString stored_passphrase;
    const std::string db_path = "/tmp/mbsx_unittests/wallet/db.sqlite";
    munit_assert_uint32(stored_iterations(false), ==, bsx::BSXModule::SEED_ITERATIONS);

    module.finalise();
    fs::remove(db_path);
    munit_assert(0 == bsx::db::check_db(db_path));
    module.m_settings.m_store_mnemonic = true;
    const bsx::SecureString password = "a host password";
    munit_assert(0 == module.loadOrCreateMainExtkey(password, bsx::BSXModule::SEED_ITERATIONS));
    std::vector<unsigned char> identity_pubkey, identity_pubkey_2;
    munit_assert(0 == module.getIdentityPubkey(identity_pubkey));
    munit_assert_uint32(stored_iterations(true), ==, bsx::BSXModule::SEED_ITERATIONS);
    module.finalise();
    munit_assert(0 == module.setMainKeyPassword(std::string(password.begin(), password.end())));
    munit_assert(0 == module.initialise(false));
    munit_assert(0 == module.getIdentityPubkey(identity_pubkey_2));
    munit_assert(identity_pubkey_2 == identity_pubkey);
    munit_assert_uint32(stored_iterations(false), ==, bsx::encrypted_seed::DEFAULT_ITERATIONS);
    munit_assert_uint32(stored_iterations(true), ==, bsx::encrypted_seed::DEFAULT_ITERATIONS);

    bsx::SecureString phrase, phrase_2;
    std::string birthday;
    munit_assert_int(0, ==, module.getMnemonic(phrase, stored_passphrase, birthday, password));
    const bsx::SecureString new_password = "another host password";
    munit_assert_int(0, ==, module.checkMainKeyPassword(password));
    munit_assert_int(3, ==, module.checkMainKeyPassword("wrong"));
    munit_assert_int(3, ==, module.changeMainKeyPassword("wrong", new_password));
    munit_assert_int(0, ==, module.changeMainKeyPassword(password, new_password));
    munit_assert_int(3, ==, module.checkMainKeyPassword(password));
    munit_assert_int(0, ==, module.checkMainKeyPassword(new_password));
    munit_assert_int(3, ==, module.getMnemonic(phrase_2, stored_passphrase, birthday, password));
    munit_assert_int(0, ==,
                     module.getMnemonic(phrase_2, stored_passphrase, birthday, new_password));
    munit_assert(phrase_2 == phrase);
    module.finalise();
    munit_assert(0 ==
                 module.setMainKeyPassword(std::string(new_password.begin(), new_password.end())));
    munit_assert(0 == module.initialise(false));
    munit_assert(0 == module.getIdentityPubkey(identity_pubkey_2));
    munit_assert(identity_pubkey_2 == identity_pubkey);

    configure("{}");
    module.finalise();
    fs::remove(db_path);
    munit_assert(0 == module.initialise(false));
    return MUNIT_OK;
}

static bool db_is_plain(const std::string &path)
{
    char header[16]{};
    std::ifstream file(path, std::ios::binary);
    file.read(header, sizeof(header));
    return 0 == memcmp(header, "SQLite format 3", sizeof(header));
}

static int start_with(const bsx::SecureString &password)
{
    module.finalise();
    if (0 != module.setMainKeyPassword(std::string(password.begin(), password.end()))) {
        return 1;
    }
    return module.initialise(false);
}

static bool have_pending_key()
{
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    munit_assert(0 == module.openDB());
    std::string value;
    const bool found = 0 == module.getKVString(bsx::BSXModule::PENDING_EXTKEY_KEY, value);
    module.closeDB();
    return found;
}

// The state a password change leaves when cut short before its rekey, or after it
static void interrupt_password_change(const bsx::SecureString &old_password,
                                      const bsx::SecureString &password, bool rekeyed)
{
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    munit_assert(0 == module.openDB());
    std::vector<unsigned char> envelope, pending;
    munit_assert(0 == module.loadMainExtkey(envelope));
    bsx::secure_bytes serialised;
    munit_assert(0 == bsx::encrypted_seed::decrypt(serialised, envelope, old_password));
    munit_assert(
        0 == bsx::encrypted_seed::encrypt(pending, serialised.data(), serialised.size(), password));
    munit_assert(0 ==
                 module.setKVString(bsx::BSXModule::PENDING_EXTKEY_KEY, bsx::hex_str(pending)));
    munit_assert(0 == module.setKVString(bsx::BSXModule::PENDING_MNEMONIC_KEY, ""));
    if (rekeyed) {
        unsigned char salt[bsx::BSXModule::DB_SALT_LEN];
        memset(salt, 7, sizeof(salt));
        bsx::secure_bytes key;
        munit_assert(0 == bsx::BSXModule::deriveDbKey(key, salt, password));
        munit_assert(0 == bsx::db::rekey_db(module.m_db, key));
    }
    module.closeDB();
}

MunitResult test_wallet_encrypted_db(const MunitParameter params[], void *data)
{
    const std::string db_path = "/tmp/mbsx_unittests/wallet/db.sqlite";
    const bsx::SecureString password = "a host password";
    const bsx::SecureString new_password = "another host password";
    const bsx::SecureString third_password = "a third host password";
    module.finalise();
    fs::remove(db_path);
    configure("{\"encrypt_db\":true}");
    munit_assert(0 == start_with(password));
    std::vector<unsigned char> identity_pubkey, identity_pubkey_2;
    munit_assert(0 == module.getIdentityPubkey(identity_pubkey));
    module.finalise();
    munit_assert_false(db_is_plain(db_path));
    munit_assert(0 != start_with("not the password"));
    munit_assert(0 == start_with(password));
    munit_assert(0 == module.getIdentityPubkey(identity_pubkey_2));
    munit_assert(identity_pubkey_2 == identity_pubkey);

    munit_assert_int(3, ==, module.changeMainKeyPassword("wrong", new_password));
    munit_assert_int(0, ==, module.changeMainKeyPassword(password, new_password));
    munit_assert_false(have_pending_key());
    munit_assert(0 != start_with(password));
    munit_assert(0 == start_with(new_password));
    munit_assert(0 == module.getIdentityPubkey(identity_pubkey_2));
    munit_assert(identity_pubkey_2 == identity_pubkey);

    interrupt_password_change(new_password, third_password, false);
    munit_assert(0 != start_with(third_password));
    munit_assert(0 == start_with(new_password));
    munit_assert_false(have_pending_key());

    interrupt_password_change(new_password, third_password, true);
    munit_assert(0 != start_with(new_password));
    munit_assert(0 == start_with(third_password));
    munit_assert_false(have_pending_key());
    munit_assert(0 == module.getIdentityPubkey(identity_pubkey_2));
    munit_assert(identity_pubkey_2 == identity_pubkey);
    munit_assert(0 == start_with(third_password));

    configure("{}");
    munit_assert(0 == start_with(third_password));
    munit_assert(db_is_plain(db_path));
    munit_assert(0 == module.getIdentityPubkey(identity_pubkey_2));
    munit_assert(identity_pubkey_2 == identity_pubkey);
    configure("{\"encrypt_db\":true}");
    munit_assert(0 == start_with(third_password));
    munit_assert_false(db_is_plain(db_path));
    munit_assert(0 == module.getIdentityPubkey(identity_pubkey_2));
    munit_assert(identity_pubkey_2 == identity_pubkey);

    configure("{}");
    module.finalise();
    fs::remove(db_path);
    munit_assert(0 == module.initialise(false));
    return MUNIT_OK;
}

// The serialisation the host sends, cross-checked against bip32 in node so the
// two implementations cannot drift: a wrong layout here means every module key
// is wrong.
MunitResult test_wallet_host_extkey_format(const MunitParameter params[], void *data)
{
    bsx::ExtKey root(module), node(module);
    std::vector<unsigned char> seed = test_seed();
    munit_assert(0 == root.setSeed(seed.data(), seed.size()));
    munit_assert(0 == root.derivePath(node, "44445555h/0h/1h"));

    unsigned char serialised[bsx::ExtKey::SERIALISED_SIZE];
    munit_assert(0 == node.encodeV(serialised));
    munit_assert(bsx::hex_str(serialised, sizeof(serialised)) ==
                 "03e6e6c3da8000000148050a1bc530e7f64103b8134e444faf436aeb4cb7b4114628508959"
                 "310a448e0067d9a97ae01420e94d703e52d7b8af06daf5229a2fbe4e5891d2cde0a4c2ac68");
    return MUNIT_OK;
}

// A host that derives the extkey itself reaches the same place as loading one,
// which is the point of storing an extkey rather than a seed.
MunitResult test_wallet_supplied_extkey(const MunitParameter params[], void *data)
{
    bsx::ExtKey main_key(module);
    std::vector<unsigned char> seed = test_seed();
    munit_assert(0 == main_key.setSeed(seed.data(), seed.size()));
    unsigned char serialised[bsx::ExtKey::SERIALISED_SIZE];
    munit_assert(0 == main_key.encodeV(serialised));

    munit_assert(0 == module.setMainExtkey(serialised));
    std::vector<unsigned char> identity_pubkey;
    munit_assert(0 == module.getIdentityPubkey(identity_pubkey));

    // A wallet added afterwards still gets its account, so the order the host
    // calls setMainExtkey and addWallet in does not matter.
    munit_assert(0 == module.addWallet(bsx::Coins::LTC, bsx::WalletTypes::DEBUG_WALLET));
    auto w = module.wallet(bsx::Coins::LTC);
    munit_assert(w->haveAccountKey());

    // And it is the account the same seed derives outside the module.
    std::vector<unsigned char> pubkey, key_id, pubkey_from_key;
    bsx::secure_bytes key;
    munit_assert(0 == w->getNewKey(pubkey, key_id, 0));
    munit_assert(0 == w->getKey(key, key_id));
    munit_assert(0 == module.getPubkey(pubkey_from_key, key));
    munit_assert(pubkey_from_key == pubkey);

    bsx::ExtKey expected_account(module), expected_child(module), expected_leaf(module);
    munit_assert(0 == main_key.derivePath(expected_account, "44h/10002h/0h"));
    munit_assert(0 == expected_account.derivePath(expected_child, "0"));
    munit_assert(0 == expected_child.derivePath(expected_leaf, "0"));
    unsigned char expected_pubkey[bsx::ExtKey::PUBKEY_SIZE];
    munit_assert(0 == expected_leaf.getPubkey(expected_pubkey));
    munit_assert(0 == memcmp(expected_pubkey, pubkey.data(), sizeof(expected_pubkey)));

    // A public extkey cannot derive the hardened levels below it.
    unsigned char public_only[bsx::ExtKey::SERIALISED_SIZE];
    munit_assert(0 == main_key.encodeP(public_only));
    munit_assert(0 != module.setMainExtkey(public_only));

    return MUNIT_OK;
}

MunitResult test_wallet_account_path(const MunitParameter params[], void *data)
{
    for (int coin : bsx::compiledCoins()) {
        const bsx::CoinDescriptor *descriptor = bsx::coinDescriptor(coin);
        munit_assert(descriptor != nullptr);
        // A coin that disagrees with its registry key makes no primitives.
        auto ci_registered = descriptor->make_interface(&module, bsx::ChainParams::MAINNET);
        munit_assert(ci_registered->coinType() == coin);
        if (!ci_registered->viewKeyChain()) {
            munit_assert(ci_registered->getOutpoint() != nullptr);
            munit_assert(ci_registered->getOutput() != nullptr);
        }
        munit_assert(1 == descriptor->make_interface(&module, bsx::ChainParams::TESTNET)->slip44());
        auto ci_main = descriptor->make_interface(&module, bsx::ChainParams::MAINNET);
        munit_assert(ci_main->mainnetSlip44() + 10000 ==
                     descriptor->make_interface(&module, bsx::ChainParams::REGTEST)->slip44());
        munit_assert(ci_main->slip44() == ci_main->mainnetSlip44());
        munit_assert(1 != ci_main->slip44());
    }
    munit_assert(2 == bsx::coinDescriptor(bsx::Coins::LTC)
                          ->make_interface(&module, bsx::ChainParams::MAINNET)
                          ->slip44());

    bsx::ExtKey main_key(module);
    std::vector<unsigned char> seed = test_seed();
    munit_assert(0 == main_key.setSeed(seed.data(), seed.size()));
    unsigned char serialised[bsx::ExtKey::SERIALISED_SIZE];
    munit_assert(0 == main_key.encodeV(serialised));
    munit_assert(0 == module.setMainExtkey(serialised));
    munit_assert(0 == module.addWallet(bsx::Coins::LTC, bsx::WalletTypes::DEBUG_WALLET));

    std::vector<unsigned char> pubkey, key_id;
    munit_assert(0 == module.wallet(bsx::Coins::LTC)->getNewKey(pubkey, key_id, 0));

    auto first_pubkey = [&](const char *account_path) {
        bsx::ExtKey account(module), child(module), leaf(module);
        munit_assert(0 == main_key.derivePath(account, account_path));
        munit_assert(0 == account.derivePath(child, "0"));
        munit_assert(0 == child.derivePath(leaf, "0"));
        std::vector<unsigned char> out(bsx::ExtKey::PUBKEY_SIZE);
        munit_assert(0 == leaf.getPubkey(out.data()));
        return out;
    };
    munit_assert(first_pubkey("44h/10002h/0h") == pubkey);
    munit_assert(first_pubkey("44h/1h/0h") != pubkey);

    return MUNIT_OK;
}

// KBSF is recovered from an on-chain signature, so it is the one key that has to
// be stored rather than re-derived - and therefore the one that has to be sealed.
MunitResult test_wallet_seal_swap_key(const MunitParameter params[], void *data)
{
    const std::vector<unsigned char> swap_id(28, 0x11);
    const std::vector<unsigned char> key(32, 0x7e);

    std::vector<unsigned char> sealed;
    munit_assert(0 == module.sealSwapKey(sealed, key, swap_id, bsx::KeyTypes::KBSF));
    munit_assert(sealed.size() == key.size() + bsx::sealed_key::OVERHEAD);
    munit_assert(std::search(sealed.begin(), sealed.end(), key.begin(), key.end()) == sealed.end());

    bsx::secure_bytes opened;
    munit_assert(0 == module.unsealSwapKey(opened, sealed, swap_id, bsx::KeyTypes::KBSF));
    munit_assert(std::ranges::equal(opened, key));

    // The nonce is per row, so the same key sealed twice must not repeat.
    std::vector<unsigned char> sealed_again;
    munit_assert(0 == module.sealSwapKey(sealed_again, key, swap_id, bsx::KeyTypes::KBSF));
    munit_assert(sealed_again != sealed);

    // Bound to its row: a blob must not open under another swap or key type.
    std::vector<unsigned char> other_swap_id(swap_id);
    other_swap_id[0] ^= 0x01;
    munit_assert(0 != module.unsealSwapKey(opened, sealed, other_swap_id, bsx::KeyTypes::KBSF));
    munit_assert(0 != module.unsealSwapKey(opened, sealed, swap_id, bsx::KeyTypes::KBSF + 1));

    std::vector<unsigned char> tampered(sealed);
    tampered[tampered.size() - 1] ^= 0x01;
    munit_assert(0 != module.unsealSwapKey(opened, tampered, swap_id, bsx::KeyTypes::KBSF));

    // The app type is a level of both the wrapping key's path and the identity's,
    // so the same seed under a different host shares neither.
    module.setAppType(bsx::AppTypes::NEXUS);
    munit_assert(0 == module.loadOrCreateMainExtkey(bsx::BSXModule::SEED_PASSWORD));
    munit_assert(0 != module.unsealSwapKey(opened, sealed, swap_id, bsx::KeyTypes::KBSF));

    module.setAppType(bsx::AppTypes::STANDALONE);
    munit_assert(0 == module.loadOrCreateMainExtkey(bsx::BSXModule::SEED_PASSWORD));
    munit_assert(0 == module.unsealSwapKey(opened, sealed, swap_id, bsx::KeyTypes::KBSF));
    munit_assert(std::ranges::equal(opened, key));

    return MUNIT_OK;
}

MunitResult test_wallet_host_keys(const MunitParameter params[], void *data)
{
    auto ci = module.ci(bsx::Coins::LTC);

    bsx::ExtKey account = test_account();
    unsigned char account_extkey[bsx::ExtKey::SERIALISED_SIZE];
    munit_assert(0 == account.encodeV(account_extkey));

    bsx::HostWallet wallet(module, ci, module);
    munit_assert(!wallet.haveAccountKey());
    munit_assert(0 == wallet.setAccountExtkey(account_extkey));
    munit_assert(wallet.haveAccountKey());
    munit_assert(wallet.walletType() == bsx::WalletTypes::HOST);

    // It derives everything it owns from the account the host gave it.
    std::vector<unsigned char> pubkey, key_id, pubkey_from_key;
    bsx::secure_bytes key;
    munit_assert(0 == wallet.getNewKey(pubkey, key_id, 0));
    munit_assert(pubkey.size() == 33);
    munit_assert(0 == wallet.getKey(key, key_id));
    munit_assert(0 == module.getPubkey(pubkey_from_key, key));
    munit_assert(pubkey_from_key == pubkey);

    // And it never asks the host for one. The keys the host owns are the funding
    // prevouts, which the host signs for itself, so an unknown id is an error
    // rather than a question - inventing a key would put swap funds where
    // nothing can find them.
    munit_assert(0 != wallet.getKey(key, std::vector<unsigned char>(20, 0xcd)));

    return MUNIT_OK;
}

// The example app stands its wallet up in js, so a debug wallet asks for the key
// ids it does not own.
MunitResult test_wallet_debug_host_keys(const MunitParameter params[], void *data)
{
    auto ci = module.ci(bsx::Coins::LTC);

    bsx::DebugWallet wallet(module, ci, module);
    munit_assert(0 == wallet.setAccountKey(test_account()));

    std::vector<unsigned char> pubkey, key_id;
    bsx::secure_bytes key;
    munit_assert(0 == wallet.getNewKey(pubkey, key_id, 0));

    int calls{0};
    wallet.setGetKeyCallback([&](std::vector<unsigned char> &out, const std::string &coin,
                                 const std::vector<unsigned char> &requested_id) {
        calls++;
        out.assign(32, 0x02);
        return 0;
    });

    // Its own keys are derived, not asked for.
    munit_assert(0 == wallet.getKey(key, key_id));
    munit_assert(calls == 0);
    std::vector<unsigned char> pubkey_from_key;
    munit_assert(0 == module.getPubkey(pubkey_from_key, key));
    munit_assert(pubkey_from_key == pubkey);

    const std::vector<unsigned char> foreign_id(20, 0xcd);
    munit_assert(0 == wallet.getKey(key, foreign_id));
    munit_assert(calls == 1);
    munit_assert(std::ranges::equal(key, std::vector<unsigned char>(32, 0x02)));

    // A short key from the host must be rejected rather than used.
    wallet.setGetKeyCallback([](std::vector<unsigned char> &out, const std::string &,
                                const std::vector<unsigned char> &) {
        out.assign(16, 0x01);
        return 0;
    });
    munit_assert(0 != wallet.getKey(key, foreign_id));

    // With no callback there is nothing to fall back on.
    bsx::DebugWallet unconfigured(module, ci, module);
    munit_assert(0 == unconfigured.setAccountKey(test_account()));
    munit_assert(0 != unconfigured.getKey(key, foreign_id));

    return MUNIT_OK;
}

// A host wallet does not sign the funding inputs itself: the host owns them and
// signs the whole transaction.
MunitResult test_wallet_host_sign_tx(const MunitParameter params[], void *data)
{
    auto ci = module.ci(bsx::Coins::LTC);

    bsx::HostWallet wallet(module, ci, module);
    munit_assert(0 == wallet.setAccountKey(test_account()));
    munit_assert(wallet.canSignWholeTx());

    std::vector<unsigned char> pubkey, key_id, script;
    munit_assert(0 == wallet.getNewKey(pubkey, key_id, 0));
    munit_assert(0 == ci->getScriptForPubkeyHash(script, key_id));

    std::vector<unsigned char> txid;
    munit_assert(
        0 ==
        bsx::decode_hex(txid, "0202020202020202020202020202020202020202020202020202020202020202"));
    bsx::SwapInput prevout;
    prevout.m_outpoint = ci->getOutpoint();
    memcpy(prevout.m_outpoint->txid_data(), txid.data(), 32);
    prevout.m_outpoint->setVout(1);
    prevout.m_output = ci->getOutput();
    prevout.m_output->setValue(100000);
    *prevout.m_output->script() = script;

    std::map<int, bsx::SwapInput> prevouts;
    prevouts[0] = prevout;

    auto tx = ci->getTransaction();
    tx->setVersion(2);
    tx->setLocktime(0);
    {
        auto txin = tx->makeInput();
        munit_assert(0 == txin->setPrevout(prevout.m_outpoint.get()));
        txin->setSequence(0xffffffff);
        tx->m_vin.push_back(std::move(txin));
        auto txout = tx->makeOutput();
        txout->setValue(90000);
        *txout->script() = script;
        tx->m_vout.push_back(std::move(txout));
    }
    std::vector<unsigned char> unsigned_tx;
    munit_assert(tx->to_bytes(unsigned_tx, false, false) > 0);

    // What a host returns: the same transaction with witnesses filled in, so the
    // bytes differ and the txid does not.
    std::vector<unsigned char> host_signed;
    {
        auto signed_tx = ci->getTransaction();
        munit_assert(signed_tx->from_bytes(unsigned_tx.data(), unsigned_tx.size()) > 0);
        const std::vector<std::vector<unsigned char>> witness{std::vector<unsigned char>(72, 0x01),
                                                              std::vector<unsigned char>(33, 0x02)};
        munit_assert(0 == signed_tx->m_vin[0]->setWitnessData(witness));
        munit_assert(signed_tx->to_bytes(host_signed, false, true) > 0);
    }
    munit_assert(host_signed != unsigned_tx);

    // With no callback it must refuse, and leave the transaction alone.
    std::vector<unsigned char> tx_data(unsigned_tx);
    std::string str_error;
    munit_assert(0 != wallet.signTx(tx_data, prevouts, str_error));
    munit_assert(tx_data == unsigned_tx);
    munit_assert(str_error.size() > 0);

    int calls{0};
    std::string seen_coin;
    std::vector<unsigned char> seen_psbt;
    wallet.setSignTxCallback([&](std::vector<unsigned char> &tx_out, std::string &,
                                 const std::string &coin, const std::vector<unsigned char> &psbt) {
        calls++;
        seen_coin = coin;
        seen_psbt = psbt;
        tx_out = host_signed;
        return 0;
    });

    tx_data = unsigned_tx;
    munit_assert(0 == wallet.signTx(tx_data, prevouts, str_error));
    munit_assert(calls == 1);
    munit_assert(seen_coin == "LTC");
    munit_assert(tx_data == host_signed);

    // The host is handed the psbt the coin builds, prevouts and all.
    std::vector<unsigned char> expected_psbt;
    munit_assert(0 == ci->makePsbt(expected_psbt, *tx, prevouts));
    munit_assert(seen_psbt == expected_psbt);

    // A transaction that is not the one asked for must be refused: signing does
    // not change the txid, so anything that does is the host redirecting funds.
    wallet.setSignTxCallback([&](std::vector<unsigned char> &tx_out, std::string &,
                                 const std::string &, const std::vector<unsigned char> &) {
        auto other = ci->getTransaction();
        munit_assert(other->from_bytes(unsigned_tx.data(), unsigned_tx.size()) > 0);
        other->m_vout[0]->setValue(1);
        tx_out.clear();
        munit_assert(other->to_bytes(tx_out, false, false) > 0);
        return 0;
    });
    tx_data = unsigned_tx;
    munit_assert(0 != wallet.signTx(tx_data, prevouts, str_error));
    munit_assert(tx_data == unsigned_tx);

    // Nor one that cannot be decoded at all.
    wallet.setSignTxCallback([](std::vector<unsigned char> &tx_out, std::string &,
                                const std::string &, const std::vector<unsigned char> &) {
        tx_out.assign(4, 0xff);
        return 0;
    });
    tx_data = unsigned_tx;
    munit_assert(0 != wallet.signTx(tx_data, prevouts, str_error));
    munit_assert(tx_data == unsigned_tx);

    // A refusal must not leave a half-signed transaction to be broadcast.
    wallet.setSignTxCallback([](std::vector<unsigned char> &tx_out, std::string &host_error,
                                const std::string &, const std::vector<unsigned char> &) {
        tx_out.assign(4, 0xff);
        host_error = "Refusing to sign: over the limit";
        return 1;
    });
    tx_data = unsigned_tx;
    munit_assert(0 != wallet.signTx(tx_data, prevouts, str_error));
    munit_assert(tx_data == unsigned_tx);
    munit_assert_string_equal(str_error.c_str(), "Refusing to sign: over the limit");

    wallet.setSignTxCallback([](std::vector<unsigned char> &, std::string &host_error,
                                const std::string &, const std::vector<unsigned char> &) {
        host_error = "lnd is not running";
        return bsx::BaseWallet::SIGN_LATER;
    });
    tx_data = unsigned_tx;
    munit_assert_int(bsx::BaseWallet::SIGN_LATER, ==, wallet.signTx(tx_data, prevouts, str_error));
    munit_assert(tx_data == unsigned_tx);
    munit_assert_string_equal(str_error.c_str(), "lnd is not running");

    return MUNIT_OK;
}

MunitResult test_wallet_sign_tx(const MunitParameter params[], void *data)
{
    auto ci = module.ci(bsx::Coins::LTC);
    auto ci_btc = dynamic_cast<bsx::btc_base::Interface *>(ci.get());
    munit_assert(ci_btc != nullptr);

    bsx::DebugWallet wallet(module, ci, module);
    munit_assert(0 == wallet.setAccountKey(test_account()));

    std::vector<unsigned char> pubkey, key_id, script;
    munit_assert(0 == wallet.getNewKey(pubkey, key_id, 0));
    munit_assert(0 == ci->getScriptForPubkeyHash(script, key_id));

    std::vector<unsigned char> txid;
    munit_assert(
        0 ==
        bsx::decode_hex(txid, "0101010101010101010101010101010101010101010101010101010101010101"));

    const int64_t value = 100000;
    bsx::SwapInput prevout;
    prevout.m_outpoint = ci->getOutpoint();
    memcpy(prevout.m_outpoint->txid_data(), txid.data(), 32);
    prevout.m_outpoint->setVout(0);
    prevout.m_output = ci->getOutput();
    prevout.m_output->setValue(value);
    *prevout.m_output->script() = script;

    auto tx = ci->getTransaction();
    auto txin = tx->makeInput();
    munit_assert(0 == txin->setPrevout(prevout.m_outpoint.get()));
    txin->setSequence(0xffffffff);
    tx->m_vin.push_back(std::move(txin));
    auto txout = tx->makeOutput();
    txout->setValue(value - 1000);
    *txout->script() = script;
    tx->m_vout.push_back(std::move(txout));

    std::vector<unsigned char> unsigned_tx;
    munit_assert(0 < tx->to_bytes(unsigned_tx, false, false));

    std::map<int, bsx::SwapInput> prevouts{{0, prevout}};
    std::vector<unsigned char> signed_tx(unsigned_tx);
    std::string str_error;
    munit_assert(0 == wallet.signTx(signed_tx, prevouts, str_error));
    munit_assert(signed_tx != unsigned_tx);

    // The segwit sighash does not cover witnesses, so the signature verifies
    // against the bytes that were signed.
    std::vector<unsigned char> sig, prev_script;
    munit_assert(0 == ci->extractTxSig(sig, 0, signed_tx, str_error));
    munit_assert(0 == ci_btc->getSignatureScript(prev_script, script));
    munit_assert(0 ==
                 ci->verifyTxSignature(unsigned_tx, sig, pubkey.data(), 0, prev_script, value));

    // A prevout the wallet does not own must fail, not return a tx that only
    // looks signed.
    bsx::SwapInput foreign(prevout);
    foreign.m_output = ci->getOutput();
    foreign.m_output->setValue(value);
    std::vector<unsigned char> foreign_script(22, 0x33);
    foreign_script[0] = 0x00;
    foreign_script[1] = 0x14;
    *foreign.m_output->script() = foreign_script;

    std::map<int, bsx::SwapInput> foreign_prevouts{{0, foreign}};
    std::vector<unsigned char> unsigned_copy(unsigned_tx);
    munit_assert(0 != wallet.signTx(unsigned_copy, foreign_prevouts, str_error));
    munit_assert(unsigned_copy == unsigned_tx);
    munit_assert(!str_error.empty());

    return MUNIT_OK;
}

// Exempt for the same reason BSXModule::getSigningKey is: the lock taken here is
// module.m_mtx_db, while getKeyLocked asks for w->m_db->m_mtx_db.  One mutex, two
// spellings, and clang compares the spelling.
MunitResult test_wallet_registry(const MunitParameter params[],
                                 void *data) NO_THREAD_SAFETY_ANALYSIS;

MunitResult test_wallet_registry(const MunitParameter params[], void *data)
{
    // addCi alone leaves no wallet, so a coin configured without one keeps
    // falling back to the flat debug_keys store.
    munit_assert(module.wallet(bsx::Coins::LTC) == nullptr);
    munit_assert(2 == module.addWallet(bsx::Coins::BTC, bsx::WalletTypes::DEBUG_WALLET));
    munit_assert(2 == module.addWallet(bsx::Coins::LTC, 0));

    munit_assert(0 == module.addWallet(bsx::Coins::LTC, bsx::WalletTypes::DEBUG_WALLET));
    auto w = module.wallet(bsx::Coins::LTC);
    munit_assert(w != nullptr);
    munit_assert(w->walletType() == bsx::WalletTypes::DEBUG_WALLET);
    munit_assert(w->coinType() == bsx::Coins::LTC);
    munit_assert(1 == module.addWallet(bsx::Coins::LTC, bsx::WalletTypes::DEBUG_WALLET));

    // A key that exists only in debug_keys must still be found: it is where the
    // keys HD cannot cover live.
    std::vector<unsigned char> vk, key_id;
    bsx::secure_bytes got;
    munit_assert(0 == bsx::decode_hex(
                          vk, "002a54c05d802210d63d0a1f9fd04eb9520e65d5db4eaabd8fcb47ddd144afe7"));
    munit_assert(0 == module.openDB());
    munit_assert(0 == module.getKeyId(key_id, vk));
    munit_assert(0 == module.saveKey(vk, key_id));
    munit_assert(0 == module.closeDB());

    munit_assert(0 == w->getKey(got, key_id));
    munit_assert(std::ranges::equal(got, vk));

    got.clear();
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == w->getKeyLocked(got, key_id));
        munit_assert(0 == module.closeDB());
    }
    munit_assert(std::ranges::equal(got, vk));

    // The callback is never reached from the locked path: js may not be called
    // with m_mtx_db held.
    bsx::DebugWallet hw(module, module.ci(bsx::Coins::LTC), module);
    int calls{0};
    hw.setGetKeyCallback([&](std::vector<unsigned char> &key, const std::string &coin,
                             const std::vector<unsigned char> &id) {
        calls++;
        return 0;
    });
    bsx::secure_bytes host_got;
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == hw.getKeyLocked(host_got, key_id));
        munit_assert(0 == module.closeDB());
    }
    munit_assert(std::ranges::equal(host_got, vk));
    munit_assert(calls == 0);

    return MUNIT_OK;
}

// Swap keys come from the wallet, so they are re-derivable from the seed rather
// than living only in the db.
MunitResult test_wallet_new_swap_key(const MunitParameter params[], void *data)
{
    std::vector<unsigned char> pubkey;
    bsx::secure_bytes key;
    // A coin with no wallet is an error, not a fall back to a random key that
    // nothing could re-derive.
    munit_assert(0 != module.getNewSwapKey(&key, pubkey, bsx::Coins::LTC, 0));

    munit_assert(0 == module.addWallet(bsx::Coins::LTC, bsx::WalletTypes::DEBUG_WALLET));
    auto w = std::static_pointer_cast<bsx::DebugWallet>(module.wallet(bsx::Coins::LTC));
    munit_assert(0 == w->setAccountKey(test_account()));

    munit_assert(0 == module.getNewSwapKey(&key, pubkey, bsx::Coins::LTC, 0));
    munit_assert(key.size() == 32);
    munit_assert(pubkey.size() == 33);
    std::vector<unsigned char> pubkey_from_key;
    munit_assert(0 == module.getPubkey(pubkey_from_key, key));
    munit_assert(pubkey_from_key == pubkey);

    // The change key is requested without its secret, and must still be one the
    // wallet can find later or the change output is unspendable.
    std::vector<unsigned char> pk_change;
    munit_assert(0 == module.getNewSwapKey(nullptr, pk_change, bsx::Coins::LTC, 1));
    munit_assert(pk_change.size() == 33);
    munit_assert(pk_change != pubkey);

    std::vector<unsigned char> change_key_id;
    bsx::secure_bytes change_key;
    munit_assert(0 == module.ci(bsx::Coins::LTC)->getPubkeyHash(change_key_id, pk_change));
    munit_assert(0 == w->getKey(change_key, change_key_id));
    std::vector<unsigned char> pk_change_from_key;
    munit_assert(0 == module.getPubkey(pk_change_from_key, change_key));
    munit_assert(pk_change_from_key == pk_change);

    return MUNIT_OK;
}

MunitResult test_wallet_day_key_count(const MunitParameter params[], void *data)
{
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    munit_assert(0 == module.openDB());

    const int64_t day0 = int64_t(20800) * 86400 + 12345;
    int count{0};
    munit_assert(0 == module.allocateDayKeyCount(count, day0));
    munit_assert(count == 1);
    munit_assert(0 == module.allocateDayKeyCount(count, day0 + 3600));
    munit_assert(count == 2);
    // The last second of the day still increments; the first of the next resets.
    munit_assert(0 == module.allocateDayKeyCount(count, day0 - 12345 + 86399));
    munit_assert(count == 3);
    munit_assert(0 == module.allocateDayKeyCount(count, day0 - 12345 + 86400));
    munit_assert(count == 1);
    // Strictly greater: a clock moving backwards keeps counting, never resets.
    munit_assert(0 == module.allocateDayKeyCount(count, day0));
    munit_assert(count == 2);
    munit_assert(0 == module.allocateDayKeyCount(count, day0 - 86400 * 30));
    munit_assert(count == 3);

    module.closeDB();
    return MUNIT_OK;
}

MunitResult test_wallet_swap_path_keys(const MunitParameter params[], void *data)
{
    munit_assert(0 == module.addWallet(bsx::Coins::LTC, bsx::WalletTypes::DEBUG_WALLET));
    auto w = std::static_pointer_cast<bsx::DebugWallet>(module.wallet(bsx::Coins::LTC));
    munit_assert(0 == w->setAccountKey(test_account()));

    const int64_t created_at = int64_t(20800) * 86400 + 4242;
    auto path = bsx::BSXModule::swapKeyPath(created_at, 1, bsx::KeyTypes::KAL);
    munit_assert(path.size() == 5);
    munit_assert(path[0] == bsx::BSXModule::SWAP_KEY_PATH_MARKER);

    std::vector<unsigned char> pk_r0, id_r0;
    munit_assert(0 == w->getNewKey(pk_r0, id_r0, 0));

    std::vector<unsigned char> pubkey;
    bsx::secure_bytes key;
    munit_assert(0 == module.getSwapPathKey(&key, pubkey, bsx::Coins::LTC, path));
    munit_assert(key.size() == 32);
    munit_assert(pubkey.size() == 33);
    std::vector<unsigned char> pk_check;
    munit_assert(0 == module.getPubkey(pk_check, key));
    munit_assert(pk_check == pubkey);

    // The same path hands back the same key; another key_no is another key.
    std::vector<unsigned char> pubkey2;
    bsx::secure_bytes key2;
    munit_assert(0 == module.getSwapPathKey(&key2, pubkey2, bsx::Coins::LTC, path));
    munit_assert(pubkey2 == pubkey);
    munit_assert(key2 == key);
    munit_assert(0 == module.getSwapPathKey(
                          &key2, pubkey2, bsx::Coins::LTC,
                          bsx::BSXModule::swapKeyPath(created_at, 1, bsx::KeyTypes::KBSL)));
    munit_assert(pubkey2 != pubkey);

    // Path keys allocate nothing, so the receive chain sequencing is unmoved:
    // the next wallet key is still index 1.
    std::vector<unsigned char> pk_r1, id_r1;
    munit_assert(0 == w->getNewKey(pk_r1, id_r1, 0));
    bsx::ExtKey account = test_account(), chain(module), child(module);
    munit_assert(0 == account.derive(chain, 0));
    munit_assert(0 == chain.derive(child, 1));
    std::vector<unsigned char> pk_expect(bsx::ExtKey::PUBKEY_SIZE);
    munit_assert(0 == child.getPubkey(pk_expect.data()));
    munit_assert(pk_expect == pk_r1);

    return MUNIT_OK;
}

MunitResult test_wallet_rederive_after_wipe(const MunitParameter params[], void *data)
{
    munit_assert(0 == module.addWallet(bsx::Coins::LTC, bsx::WalletTypes::DEBUG_WALLET));
    auto w = std::static_pointer_cast<bsx::DebugWallet>(module.wallet(bsx::Coins::LTC));
    munit_assert(0 == w->setAccountKey(test_account()));

    const int64_t created_at = int64_t(20801) * 86400 + 999;
    const int count = 3;
    std::vector<bsx::secure_bytes> keys;
    std::vector<std::vector<unsigned char>> pubkeys;
    for (int key_no : {bsx::KeyTypes::KAL, bsx::KeyTypes::KBSL, bsx::KeyTypes::KA_SWIPE}) {
        std::vector<unsigned char> pubkey;
        bsx::secure_bytes key;
        munit_assert(0 ==
                     module.getSwapPathKey(&key, pubkey, bsx::Coins::LTC,
                                           bsx::BSXModule::swapKeyPath(created_at, count, key_no)));
        keys.push_back(key);
        pubkeys.push_back(pubkey);
    }

    // Drop every record of the derivations: only the seed remains, as after a
    // re-import into a fresh db. The path elements a swap carries are enough to
    // hand back the same keys.
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == module.removeRows("wallet_keys", {}));
        module.closeDB();
    }
    bsx::DebugWallet reopened(module, module.ci(bsx::Coins::LTC), module);
    munit_assert(0 == reopened.setAccountKey(test_account()));

    size_t n = 0;
    for (int key_no : {bsx::KeyTypes::KAL, bsx::KeyTypes::KBSL, bsx::KeyTypes::KA_SWIPE}) {
        std::vector<unsigned char> pubkey, key_id;
        bsx::secure_bytes key;
        munit_assert(0 ==
                     reopened.getPathKey(pubkey, key_id,
                                         bsx::BSXModule::swapKeyPath(created_at, count, key_no)));
        munit_assert(pubkey == pubkeys[n]);
        munit_assert(0 == reopened.getKey(key, key_id));
        munit_assert(key == keys[n]);
        n++;
    }

    return MUNIT_OK;
}

static std::vector<unsigned char> mainKeyPubkey(const bsx::ExtKey &main_key,
                                                const std::string &path)
{
    bsx::ExtKey key(module);
    munit_assert(0 == main_key.derivePath(key, path));
    std::vector<unsigned char> pubkey(bsx::ExtKey::PUBKEY_SIZE);
    munit_assert(0 == key.getPubkey(pubkey.data()));
    return pubkey;
}

static std::array<int64_t, 3> balance_of(int coin_type) REQUIRES(module.m_mtx_db)
{
    bsx::WalletBalance balance;
    munit_assert(0 == module.getWalletBalance(balance, coin_type));
    return {balance.m_confirmed, balance.m_unconfirmed_incoming, balance.m_unconfirmed_change};
}

MunitResult test_wallet_outputs(const MunitParameter params[], void *data)
{
    auto output = [](int coin_type, unsigned char tag, int chain, int64_t value) {
        bsx::WalletOutput o;
        o.m_coin_type = coin_type;
        o.m_txid.assign(32, tag);
        o.m_txout_n = tag;
        o.m_txout_value = value;
        o.m_txout_script.assign(22, 0x51);
        o.m_key_id.assign(20, tag);
        o.m_chain = chain;
        return o;
    };
    const int ltc = bsx::Coins::LTC;
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    munit_assert(0 == module.openDB());
    munit_assert((balance_of(ltc) == std::array<int64_t, 3>{0, 0, 0}));

    bsx::WalletOutput received = output(ltc, 1, 0, 50000);
    bsx::WalletOutput change = output(ltc, 2, 1, 7000);
    bsx::WalletOutput other = output(bsx::Coins::BTC, 3, 0, 1000);
    for (const bsx::WalletOutput *o : {&received, &change, &other}) {
        munit_assert(0 == module.saveWalletOutput(*o));
    }
    // On a change address but from a tx that spent nothing of the wallet's: anyone's payment
    std::vector<bsx::WalletOutput> spendable;
    munit_assert((balance_of(ltc) == std::array<int64_t, 3>{0, 57000, 0}));
    munit_assert(0 == module.loadSpendableWalletOutputs(spendable, ltc));
    munit_assert_size(spendable.size(), ==, 0);
    const bsx::WalletOutput funding = output(ltc, 4, 0, 60000);
    munit_assert(0 == module.saveWalletOutput(funding));
    munit_assert(0 == module.setWalletOutputSpent(ltc, funding.m_txid, 4, change.m_txid));
    munit_assert(0 == module.loadSpendableWalletOutputs(spendable, ltc));
    munit_assert_size(spendable.size(), ==, 1);
    munit_assert(spendable[0].m_txid == change.m_txid);
    munit_assert((balance_of(ltc) == std::array<int64_t, 3>{0, 50000, 7000}));
    munit_assert((balance_of(bsx::Coins::BTC) == std::array<int64_t, 3>{0, 1000, 0}));

    received.m_block_hash.assign(32, 0xaa);
    received.m_block_height = 120;
    received.m_state = bsx::WalletOutputStates::CONFIRMED;
    received.m_txout_value = 1;
    munit_assert(0 == module.saveWalletOutput(received));
    munit_assert((balance_of(ltc) == std::array<int64_t, 3>{50000, 0, 7000}));

    std::vector<bsx::WalletOutput> unspent;
    munit_assert(0 == module.loadUnspentWalletOutputs(unspent, ltc));
    munit_assert_size(unspent.size(), ==, 2);
    munit_assert(unspent[0].m_txid == received.m_txid);
    munit_assert_int(unspent[0].m_txout_n, ==, 1);
    munit_assert_int64(unspent[0].m_txout_value, ==, 50000);
    munit_assert(unspent[0].m_txout_script == received.m_txout_script);
    munit_assert(unspent[0].m_key_id == received.m_key_id);
    munit_assert(unspent[0].m_block_hash == received.m_block_hash);
    munit_assert_int(unspent[0].m_block_height, ==, 120);
    munit_assert_int(unspent[0].m_state, ==, bsx::WalletOutputStates::CONFIRMED);
    munit_assert_int(unspent[1].m_chain, ==, 1);
    munit_assert_int(unspent[1].m_block_height, ==, -1);
    munit_assert(unspent[1].m_block_hash.empty());
    munit_assert_int(unspent[1].m_state, ==, bsx::WalletOutputStates::PENDING);

    const std::vector<unsigned char> spend_txid(32, 0xbb);
    munit_assert_int(2, ==, module.setWalletOutputSpent(ltc, other.m_txid, 3, spend_txid));
    munit_assert(0 == module.setWalletOutputSpent(ltc, received.m_txid, 1, spend_txid));
    munit_assert((balance_of(ltc) == std::array<int64_t, 3>{0, 0, 7000}));
    munit_assert(0 == module.saveWalletOutput(received));
    munit_assert(0 == module.loadUnspentWalletOutputs(unspent, ltc));
    munit_assert_size(unspent.size(), ==, 1);
    munit_assert(unspent[0].m_txid == change.m_txid);
    munit_assert((balance_of(bsx::Coins::BTC) == std::array<int64_t, 3>{0, 1000, 0}));
    module.closeDB();
    return MUNIT_OK;
}

MunitResult test_wallet_account_chains(const MunitParameter params[], void *data)
{
    munit_assert_int(bsx::WalletTypes::from_str("account"), ==, bsx::WalletTypes::ACCOUNT);
    bsx::ExtKey main_key(module);
    std::vector<unsigned char> seed = test_seed();
    munit_assert(0 == main_key.setSeed(seed.data(), seed.size()));
    unsigned char serialised[bsx::ExtKey::SERIALISED_SIZE];
    munit_assert(0 == main_key.encodeV(serialised));
    munit_assert(0 == module.setMainExtkey(serialised));

    // Receive keys a native wallet issued on the BIP44 account don't advance the BIP84 chain
    bsx::NativeWallet native(module, module.ci(bsx::Coins::LTC), module);
    bsx::ExtKey bip44_account(module);
    munit_assert(0 == main_key.derivePath(bip44_account, "44h/10002h/0h"));
    munit_assert(0 == native.setAccountKey(bip44_account));
    std::vector<unsigned char> pubkey, key_id;
    for (int i = 0; i < 3; ++i) {
        munit_assert(0 == native.getNewKey(pubkey, key_id, 0));
    }
    munit_assert(pubkey == mainKeyPubkey(main_key, "44h/10002h/0h/0/2"));

    munit_assert(0 == module.addWallet(bsx::Coins::LTC, bsx::WalletTypes::ACCOUNT));
    auto w = module.wallet(bsx::Coins::LTC);
    munit_assert(w->walletType() == bsx::WalletTypes::ACCOUNT);
    const std::pair<int, const char *> chain_keys[] = {
        {0, "84h/10002h/0h/0/0"}, {0, "84h/10002h/0h/0/1"}, {1, "84h/10002h/0h/1/0"}};
    for (const auto &[change, path] : chain_keys) {
        munit_assert(0 == w->getNewKey(pubkey, key_id, change));
        munit_assert(pubkey == mainKeyPubkey(main_key, path));
        bsx::secure_bytes key;
        std::vector<unsigned char> pubkey_from_key;
        munit_assert(0 == w->getKey(key, key_id));
        munit_assert(0 == module.getPubkey(pubkey_from_key, key));
        munit_assert(pubkey_from_key == pubkey);
    }

    munit_assert(0 ==
                 w->getPathKey(pubkey, key_id, bsx::BSXModule::swapKeyPath(3 * 86400 + 5, 0, 1)));
    munit_assert(pubkey == mainKeyPubkey(main_key, "44h/10002h/0h/9999999/3/5/0/1"));
    munit_assert(0 ==
                 std::static_pointer_cast<bsx::NativeWallet>(w)->getNewDepositKey(pubkey, key_id));
    munit_assert(pubkey == mainKeyPubkey(main_key, "44h/10002h/0h/9999998/0"));

    munit_assert(0 == module.addCi(bsx::Coins::PART));
    munit_assert(0 == module.addWallet(bsx::Coins::PART, bsx::WalletTypes::ACCOUNT));
    const std::string part_account =
        "44h/" + std::to_string(module.ci(bsx::Coins::PART)->slip44()) + "h/0h";
    munit_assert(0 == module.wallet(bsx::Coins::PART)->getNewKey(pubkey, key_id, 0));
    munit_assert(pubkey == mainKeyPubkey(main_key, part_account + "/0/0"));

    if (bsx::coinDescriptor(bsx::Coins::XMR)) {
        munit_assert(0 == module.addCi(bsx::Coins::XMR));
        munit_assert(2 == module.addWallet(bsx::Coins::XMR, bsx::WalletTypes::ACCOUNT));
    }
    return MUNIT_OK;
}

static std::vector<unsigned char> accountChildPubkey(const std::vector<uint32_t> &path)
{
    bsx::ExtKey key = test_account(), child(module);
    for (uint32_t element : path) {
        munit_assert(0 == key.derive(child, element));
        key = child;
    }
    std::vector<unsigned char> pubkey(bsx::ExtKey::PUBKEY_SIZE);
    munit_assert(0 == key.getPubkey(pubkey.data()));
    return pubkey;
}

MunitResult test_wallet_deposit_keys(const MunitParameter params[], void *data)
{
    munit_assert_int(bsx::WalletTypes::from_str("native"), ==, bsx::WalletTypes::NATIVE);
    auto ci = module.ci(bsx::Coins::LTC);
    bsx::NativeWallet wallet(module, ci, module);
    munit_assert(0 == wallet.setAccountKey(test_account()));
    munit_assert(wallet.walletType() == bsx::WalletTypes::NATIVE);
    const uint32_t marker = bsx::NativeWallet::DEPOSIT_KEY_PATH_MARKER;

    for (uint32_t index = 0; index < 3; ++index) {
        std::vector<unsigned char> pubkey, key_id, script, key_script;
        bsx::secure_bytes key;
        munit_assert(0 == wallet.getNewDepositKey(pubkey, key_id));
        munit_assert(pubkey == accountChildPubkey({marker, index}));
        munit_assert(0 == wallet.getKey(key, key_id));
        munit_assert(0 == wallet.getDepositScript(script, index));
        munit_assert(0 == ci->getScriptForPubkeyHash(key_script, key_id));
        munit_assert(script == key_script);
    }

    std::vector<unsigned char> pubkey, key_id, script;
    munit_assert(0 == wallet.getNewKey(pubkey, key_id, 0));
    munit_assert(pubkey == accountChildPubkey({0, 0}));

    munit_assert(0 == wallet.getDepositScript(script, 10));
    munit_assert(0 == wallet.getNewDepositKey(pubkey, key_id));
    munit_assert(pubkey == accountChildPubkey({marker, 3}));

    return MUNIT_OK;
}

// No module thread runs, so nothing contends for the private m_mtx_swap_state
static int startScans() NO_THREAD_SAFETY_ANALYSIS;
static int checkScans(int64_t now) NO_THREAD_SAFETY_ANALYSIS;
static int scanPending(std::map<int64_t, uint32_t> &pending) NO_THREAD_SAFETY_ANALYSIS;
static int scanFetching(std::map<int64_t, uint32_t> &fetching) NO_THREAD_SAFETY_ANALYSIS;
static int scanReply(int64_t watched_id, uint32_t index, bool used,
                     bool paying = true) NO_THREAD_SAFETY_ANALYSIS;
static int scanTxReply(int64_t watched_id, const nlohmann::json &jdata) NO_THREAD_SAFETY_ANALYSIS;

static int startScans()
{
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    return module.startDepositScans();
}

static int checkScans(int64_t now)
{
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    return module.checkDepositScans(now);
}

static int scanPending(std::map<int64_t, uint32_t> &pending)
{
    return module.depositScanPending(pending, bsx::Coins::LTC);
}

static int scanFetching(std::map<int64_t, uint32_t> &fetching)
{
    return module.depositScanFetching(fetching, bsx::Coins::LTC);
}

// The same tx for an index each time, paying its deposit script or another index's
static std::vector<unsigned char> scanTx(uint32_t index, bool paying,
                                         std::vector<unsigned char> *txid = nullptr)
{
    auto wallet = std::dynamic_pointer_cast<bsx::NativeWallet>(module.wallet(bsx::Coins::LTC));
    std::vector<unsigned char> script;
    munit_assert(0 == wallet->getDepositScript(script, paying ? index : index + 1000));
    auto ci = module.ci(bsx::Coins::LTC);
    auto tx = ci->getTransaction();
    auto txin = tx->makeInput();
    auto prevout = ci->getOutpoint();
    memset(prevout->txid_data(), 0x60 + index, 32);
    munit_assert(0 == txin->setPrevout(prevout.get()));
    tx->m_vin.push_back(std::move(txin));
    auto txout = tx->makeOutput();
    *txout->script() = script;
    txout->setValue(100000);
    tx->m_vout.push_back(std::move(txout));
    std::vector<unsigned char> tx_data;
    munit_assert(tx->to_bytes(tx_data) > 0);
    if (txid) {
        txid->resize(32);
        munit_assert(0 == tx->getTxid(txid->data()));
    }
    return tx_data;
}

static int scanReply(int64_t watched_id, uint32_t index, bool used, bool paying)
{
    nlohmann::json history = nlohmann::json::array();
    if (used) {
        std::vector<unsigned char> txid;
        scanTx(index, paying, &txid);
        history.push_back({{"tx_hash", bsx::hex_str(txid)}, {"height", 100}});
    }
    auto response = std::make_shared<bsx::ElectrumResponse>();
    response->m_coin_type = bsx::Coins::LTC;
    response->m_request.m_watched_id = watched_id;
    response->m_jdata = {{"result", history}};
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    return module.processGetHistory(response);
}

static int scanTxReply(int64_t watched_id, const nlohmann::json &jdata)
{
    auto response = std::make_shared<bsx::ElectrumResponse>();
    response->m_coin_type = bsx::Coins::LTC;
    response->m_request.m_message_type = bsx::ElectrumMessageTypes::DEPOSIT_SCAN_TX;
    response->m_request.m_watched_id = watched_id;
    response->m_jdata = jdata;
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    return module.processDepositScanTx(response);
}

// Each fetched first tx, except a withheld index's, which the server doesn't send
static void answerScanFetches(bool paying, uint32_t withheld = UINT32_MAX)
{
    std::map<int64_t, uint32_t> fetching;
    munit_assert(0 == scanFetching(fetching));
    for (const auto &[watched_id, index] : fetching) {
        nlohmann::json jdata = nlohmann::json::object();
        if (index != withheld) {
            jdata["result"] = bsx::hex_str(scanTx(index, paying));
        }
        munit_assert(0 == scanTxReply(watched_id, jdata));
    }
}

static int scanUnspent(std::map<int64_t, uint32_t> &unspent) NO_THREAD_SAFETY_ANALYSIS;
static void answerScanUnspent(const std::set<uint32_t> &funded = {}) NO_THREAD_SAFETY_ANALYSIS;
static bsx::DepositInfo loadDeposit(const std::vector<unsigned char> &deposit_id);

static int scanUnspent(std::map<int64_t, uint32_t> &unspent)
{
    return module.depositScanUnspent(unspent, bsx::Coins::LTC);
}

// A funded index still holds its first tx's output; the others hold nothing
static void answerScanUnspent(const std::set<uint32_t> &funded)
{
    std::map<int64_t, uint32_t> unspent;
    munit_assert(0 == scanUnspent(unspent));
    for (const auto &[watched_id, index] : unspent) {
        nlohmann::json result = nlohmann::json::array();
        if (funded.count(index)) {
            std::vector<unsigned char> txid;
            scanTx(index, true, &txid);
            result.push_back({{"tx_hash", bsx::hex_str(txid)},
                              {"tx_pos", 0},
                              {"height", 100},
                              {"value", 100000}});
        }
        auto response = std::make_shared<bsx::ElectrumResponse>();
        response->m_coin_type = bsx::Coins::LTC;
        response->m_request.m_message_type = bsx::ElectrumMessageTypes::DEPOSIT_SCAN_UNSPENT;
        response->m_request.m_watched_id = watched_id;
        response->m_jdata = {{"result", result}};
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.processDepositScanUnspent(response));
    }
}

MunitResult test_wallet_deposit_scan(const MunitParameter params[], void *data)
{
    munit_assert(0 == module.addWallet(bsx::Coins::LTC, bsx::WalletTypes::NATIVE));
    auto wallet = std::dynamic_pointer_cast<bsx::NativeWallet>(module.wallet(bsx::Coins::LTC));
    munit_assert(wallet != nullptr);
    munit_assert(0 == wallet->setAccountKey(test_account()));
    const uint32_t marker = bsx::NativeWallet::DEPOSIT_KEY_PATH_MARKER;
    const int64_t now = module.getTime();
    std::map<int64_t, uint32_t> pending;

    munit_assert(0 == startScans());
    munit_assert(0 == checkScans(now));
    for (size_t expect_pending : {20, 8, 19}) {
        munit_assert(0 == scanPending(pending));
        munit_assert_size(pending.size(), ==, expect_pending);
        for (const auto &[watched_id, index] : pending) {
            munit_assert(0 ==
                         scanReply(watched_id, index, index == 2 || index == 7 || index == 26));
        }
        answerScanFetches(true);
        answerScanUnspent();
        munit_assert(0 == checkScans(now));
    }
    munit_assert_int(2, ==, scanPending(pending));

    auto ci = module.ci(bsx::Coins::LTC);
    for (uint32_t index : {2u, 3u}) {
        std::vector<unsigned char> key_id;
        bsx::secure_bytes key;
        munit_assert(0 == ci->getPubkeyHash(key_id, accountChildPubkey({marker, index})));
        munit_assert_int(0 == wallet->getKey(key, key_id), ==, index == 2);
    }
    std::vector<unsigned char> pubkey, key_id;
    munit_assert(0 == wallet->getNewDepositKey(pubkey, key_id));
    munit_assert(pubkey == accountChildPubkey({marker, 27}));

    munit_assert(0 == startScans());
    munit_assert_int(2, ==, scanPending(pending));

    return MUNIT_OK;
}

MunitResult test_wallet_deposit_scan_unproven(const MunitParameter params[], void *data)
{
    munit_assert(0 == module.addWallet(bsx::Coins::LTC, bsx::WalletTypes::NATIVE));
    auto wallet = std::dynamic_pointer_cast<bsx::NativeWallet>(module.wallet(bsx::Coins::LTC));
    munit_assert(wallet != nullptr);
    munit_assert(0 == wallet->setAccountKey(test_account()));
    const uint32_t marker = bsx::NativeWallet::DEPOSIT_KEY_PATH_MARKER;
    const int64_t now = module.getTime();
    std::map<int64_t, uint32_t> pending, fetching;

    // A server claiming history for every index: each first tx pays another index, or is withheld
    munit_assert(0 == startScans());
    munit_assert(0 == checkScans(now));
    munit_assert(0 == scanPending(pending));
    munit_assert_size(pending.size(), ==, 20);
    for (const auto &[watched_id, index] : pending) {
        munit_assert(0 == scanReply(watched_id, index, true, /* paying */ false));
    }
    munit_assert(0 == scanFetching(fetching));
    munit_assert_size(fetching.size(), ==, 20);
    munit_assert(0 == checkScans(now));
    munit_assert(0 == scanPending(pending));
    munit_assert_size(pending.size(), ==, 0);
    answerScanFetches(false, /* withheld */ 3);
    munit_assert(0 == scanFetching(fetching));
    munit_assert_size(fetching.size(), ==, 0);
    munit_assert(0 == checkScans(now));
    munit_assert_int(2, ==, scanPending(pending));

    // Still watched, though they extend nothing
    auto ci = module.ci(bsx::Coins::LTC);
    std::vector<unsigned char> key_id;
    bsx::secure_bytes key;
    munit_assert(0 == ci->getPubkeyHash(key_id, accountChildPubkey({marker, 19})));
    munit_assert(0 == wallet->getKey(key, key_id));

    // Not recorded as done, so the next start scans again
    munit_assert(0 == startScans());
    munit_assert(0 == checkScans(now));
    munit_assert(0 == scanPending(pending));
    munit_assert_size(pending.size(), ==, 20);

    return MUNIT_OK;
}

static std::shared_ptr<bsx::NativeWallet> restartWithWallet()
{
    module.finalise();
    munit_assert(0 == module.initialise(false));
    munit_assert(0 == module.addCi(bsx::Coins::LTC));
    munit_assert(0 == module.addWallet(bsx::Coins::LTC, bsx::WalletTypes::NATIVE));
    auto wallet = std::dynamic_pointer_cast<bsx::NativeWallet>(module.wallet(bsx::Coins::LTC));
    munit_assert(wallet != nullptr);
    munit_assert(0 == wallet->setAccountKey(test_account()));
    return wallet;
}

MunitResult test_wallet_deposit_scan_resumes(const MunitParameter params[], void *data)
{
    munit_assert(0 == module.addWallet(bsx::Coins::LTC, bsx::WalletTypes::NATIVE));
    auto wallet = std::dynamic_pointer_cast<bsx::NativeWallet>(module.wallet(bsx::Coins::LTC));
    munit_assert(wallet != nullptr);
    munit_assert(0 == wallet->setAccountKey(test_account()));
    const uint32_t marker = bsx::NativeWallet::DEPOSIT_KEY_PATH_MARKER;
    const int64_t now = module.getTime();
    std::map<int64_t, uint32_t> pending;
    const auto lowest = [&] {
        uint32_t index = UINT32_MAX;
        for (const auto &[watched_id, i] : pending) {
            index = std::min(index, i);
        }
        return index;
    };

    // Index 2 is used and index 5 isn't answered, so the walk is settled only below 5
    munit_assert(0 == startScans());
    munit_assert(0 == checkScans(now));
    munit_assert(0 == scanPending(pending));
    munit_assert_size(pending.size(), ==, 20);
    for (const auto &[watched_id, index] : pending) {
        if (index != 5) {
            munit_assert(0 == scanReply(watched_id, index, index == 2));
        }
    }
    answerScanFetches(true);
    answerScanUnspent();
    munit_assert(0 == checkScans(now));
    munit_assert(0 == scanPending(pending));
    munit_assert_size(pending.size(), ==, 4);

    // Started again, it picks up at 5 with the window 2 widened, not at index 0
    wallet = restartWithWallet();
    munit_assert(0 == startScans());
    munit_assert(0 == checkScans(now));
    munit_assert(0 == scanPending(pending));
    munit_assert_size(pending.size(), ==, 18);
    munit_assert_uint32(lowest(), ==, 5);
    for (const auto &[watched_id, index] : pending) {
        munit_assert(0 == scanReply(watched_id, index, false));
    }
    munit_assert(0 == checkScans(now));
    munit_assert_int(2, ==, scanPending(pending));
    auto ci = module.ci(bsx::Coins::LTC);
    std::vector<unsigned char> key_id;
    bsx::secure_bytes key;
    munit_assert(0 == ci->getPubkeyHash(key_id, accountChildPubkey({marker, 2})));
    munit_assert(0 == wallet->getKey(key, key_id));

    // A Debug rescan resumes too
    munit_assert_int(0, ==, module.rescanDepositChain(bsx::Coins::LTC));
    wallet = restartWithWallet();
    munit_assert(0 == startScans());
    munit_assert(0 == checkScans(now));
    munit_assert(0 == scanPending(pending));
    munit_assert_size(pending.size(), ==, 20);
    munit_assert_uint32(lowest(), ==, 0);
    nlohmann::json info, scan;
    munit_assert_int(0, ==, module.getInfo(info));
    for (const auto &[ticker, coin] : info["coins"].items()) {
        if (coin.contains("deposit_scan")) {
            scan = coin["deposit_scan"];
        }
    }
    munit_assert_true(scan["rescan"].get<bool>());
    munit_assert_int64(scan["next_index"].get<int64_t>(), ==, 20);
    return MUNIT_OK;
}

static size_t depositRows(const std::vector<unsigned char> &deposit_id)
{
    std::vector<bsx::DepositInfo> deposits;
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    munit_assert(0 == module.openDB());
    munit_assert(0 == module.loadDeposits(deposits, {bsx::FilterData("deposit_id", deposit_id)}));
    munit_assert(0 == module.closeDB());
    return deposits.size();
}

MunitResult test_wallet_deposit_recover(const MunitParameter params[], void *data)
{
    munit_assert(0 == module.addWallet(bsx::Coins::LTC, bsx::WalletTypes::NATIVE));
    auto wallet = std::dynamic_pointer_cast<bsx::NativeWallet>(module.wallet(bsx::Coins::LTC));
    munit_assert(wallet != nullptr);
    munit_assert(0 == wallet->setAccountKey(test_account()));
    auto ci = module.ci(bsx::Coins::LTC);
    const int64_t now = module.getTime();
    std::vector<unsigned char> refund_script;
    std::string refund;
    munit_assert(0 ==
                 ci->getScriptForPubkeyHash(refund_script, std::vector<unsigned char>(20, 0x11)));
    munit_assert(0 == ci->getAddressForScript(refund, refund_script));
    const auto deposit_id_of = [&](uint32_t index) {
        std::vector<unsigned char> script, deposit_id;
        munit_assert(0 == wallet->getDepositScript(script, index));
        munit_assert(0 == ci->getPubkeyHashFromScript(deposit_id, script));
        return deposit_id;
    };
    const auto scan = [&](const std::set<uint32_t> &used, const std::set<uint32_t> &funded,
                          const std::set<uint32_t> &unlisted) {
        std::map<int64_t, uint32_t> pending, unspent;
        for (int pass = 0; pass < 10 && 0 == scanPending(pending); ++pass) {
            for (const auto &[watched_id, index] : pending) {
                munit_assert(0 == scanReply(watched_id, index, used.count(index) > 0));
            }
            answerScanFetches(true);
            munit_assert(0 == scanUnspent(unspent));
            for (const auto &[watched_id, index] : unspent) {
                munit_assert(unlisted.count(index) == 0);
            }
            answerScanUnspent(funded);
            munit_assert(0 == checkScans(now));
        }
        munit_assert_int(2, ==, scanPending(pending));
    };

    // With no restore address recorded, a used index still holding coins comes back without one
    munit_assert(0 == startScans());
    munit_assert(0 == checkScans(now));
    scan({2, 5}, {2}, {});
    const std::vector<unsigned char> recovered_id = deposit_id_of(2);
    bsx::DepositInfo recovered = loadDeposit(recovered_id);
    munit_assert_int(recovered.m_state, ==, bsx::DepositStates::RECOVERED);
    munit_assert(recovered.m_refund_address.empty());
    munit_assert_int(recovered.m_coin_to, ==, 0);
    munit_assert_int64(recovered.m_expire_at, ==,
                       recovered.m_created_at + bsx::BSXModule::DEPOSIT_VALID_SECONDS);
    munit_assert_int(recovered.m_created_height, ==, 100);
    munit_assert_size(depositRows(deposit_id_of(5)), ==, 0);

    nlohmann::json jr;
    munit_assert_int(1, ==, module.cancelDeposit(jr, recovered_id));
    munit_assert(jr["error"] == "Set a refund address first");
    jr = nlohmann::json::object();
    munit_assert_int(1, ==,
                     module.requestDepositAgain(jr, recovered_id, 1000, bsx::Coins::BTC, refund));
    munit_assert(jr["error"] == "Set a refund address first");
    jr = nlohmann::json::object();
    munit_assert_int(1, ==, module.setDepositRefundAddress(jr, recovered_id, "not an address"));
    jr = nlohmann::json::object();
    munit_assert_int(0, ==, module.setDepositRefundAddress(jr, recovered_id, refund));
    munit_assert(jr["refund_address"] == refund);
    munit_assert(jr["state"] == "RECOVERED");
    munit_assert(!jr.contains("coin_to"));
    jr = nlohmann::json::object();
    munit_assert_int(1, ==, module.setDepositRefundAddress(jr, recovered_id, refund));
    munit_assert(jr["error"] == "The deposit already has a refund address");
    jr = nlohmann::json::object();
    munit_assert_int(1, ==,
                     module.requestDepositAgain(jr, recovered_id, 1000, bsx::Coins::BTC, refund));
    munit_assert(jr["error"] == "Nothing has been received");

    // A rescan recovers a newly found index to the recorded address, and skips the rows it has
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(
            0 == module.setKVString("restore_refund_" + std::to_string(bsx::Coins::LTC), refund));
        module.closeDB();
    }
    munit_assert(0 == module.rescanDepositChain(bsx::Coins::LTC));
    scan({2, 4}, {2, 4}, {2});
    munit_assert(loadDeposit(deposit_id_of(4)).m_refund_address == refund);
    munit_assert_int(loadDeposit(deposit_id_of(4)).m_state, ==, bsx::DepositStates::RECOVERED);

    jr = nlohmann::json::object();
    munit_assert_int(0, ==, module.cancelDeposit(jr, deposit_id_of(4)));
    munit_assert_int64(loadDeposit(deposit_id_of(4)).m_expire_at, <=, module.getTime());
    return MUNIT_OK;
}

static int watchIdOf(int64_t &watched_id,
                     const std::vector<unsigned char> &deposit_id) NO_THREAD_SAFETY_ANALYSIS;

static int watchIdOf(int64_t &watched_id, const std::vector<unsigned char> &deposit_id)
{
    return module.depositWatchId(watched_id, deposit_id);
}

static int depositReply(const std::vector<unsigned char> &deposit_id,
                        bsx::ElectrumMessageTypes message_type, const nlohmann::json &result,
                        const std::vector<unsigned char> &txid = {}, int height = -1)
{
    int64_t watched_id{0};
    munit_assert(0 == watchIdOf(watched_id, deposit_id));
    auto response = std::make_shared<bsx::ElectrumResponse>();
    response->m_coin_type = bsx::Coins::LTC;
    response->m_request.m_message_type = message_type;
    response->m_request.m_watched_id = watched_id;
    response->m_request.m_txid = txid;
    response->m_request.m_height = height;
    response->m_jdata = {{"result", result}};
    return module.processElectrumResponse(response);
}

static int unspentReply(const std::vector<unsigned char> &deposit_id, const nlohmann::json &unspent)
{
    return depositReply(deposit_id, bsx::ElectrumMessageTypes::LIST_UNSPENT, unspent);
}

bool check_header_pow(std::shared_ptr<bsx::CoinInterface> c_i,
                      std::shared_ptr<bsx::btc_base::BlockHeader> bh);

// A one-tx block's merkle root is the txid itself
static bsx::BlockIndex *mineBlock(const std::vector<unsigned char> &txid = {},
                                  bsx::BlockIndex *parent = nullptr)
{
    static uint32_t nonce{0};
    auto ci = module.ci(bsx::Coins::LTC);
    auto header = ci->getBlockHeader();
    auto bh = std::dynamic_pointer_cast<bsx::btc_base::BlockHeader>(header);
    bh->m_version = 1;
    bh->m_bits = 0x207fffff;
    bh->m_time = module.getTime();
    bh->m_nonce = ++nonce;
    memset(bh->m_hash_prev_block, 0, 32);
    memset(bh->m_hash_merkle_root, 0, 32);
    std::reverse_copy(txid.begin(), txid.end(), bh->m_hash_merkle_root);
    const int tip = ci->getChainHeight();
    parent = parent ? parent : ci->getBlockIndexAtHeight(tip);
    if (parent) {
        memcpy(bh->m_hash_prev_block, parent->m_pblock_hash->begin(), 32);
    }
    while (!check_header_pow(ci, bh)) {
        nonce = ++bh->m_nonce;
    }
    if (!parent) {
        const std::vector<unsigned char> chain_work(32, 0x01);
        bsx::BlockIndex *anchor =
            ci->newChainAnchorDBLock(100, uint256(chain_work.data(), 32), header);
        munit_assert(anchor != nullptr);
        return anchor;
    }
    bsx::BlockIndex *block_index = ci->newBlockHeaderDBLock(parent->m_height + 1, header);
    munit_assert(block_index != nullptr);
    return block_index;
}

class Payment {
  public:
    std::vector<unsigned char> m_tx;
    std::vector<unsigned char> m_txid;
    int m_height{0};
};

static Payment payment(const std::vector<unsigned char> &script, const std::vector<int64_t> &values,
                       bool mined = true)
{
    static unsigned char spent_fill{0x40};
    auto ci = module.ci(bsx::Coins::LTC);
    auto tx = ci->getTransaction();
    auto txin = tx->makeInput();
    auto prevout = ci->getOutpoint();
    memset(prevout->txid_data(), spent_fill++, 32);
    munit_assert(0 == txin->setPrevout(prevout.get()));
    tx->m_vin.push_back(std::move(txin));
    for (int64_t value : values) {
        auto txout = tx->makeOutput();
        *txout->script() = script;
        txout->setValue(value);
        tx->m_vout.push_back(std::move(txout));
    }
    Payment paid;
    paid.m_txid.resize(32);
    munit_assert(tx->to_bytes(paid.m_tx) > 0);
    munit_assert(0 == tx->getTxid(paid.m_txid.data()));
    paid.m_height = mined ? mineBlock(paid.m_txid)->m_height : 0;
    return paid;
}

static nlohmann::json listed(const Payment &paid, uint32_t tx_pos = 0, int height = -2,
                             int64_t value = 1)
{
    return {{"tx_hash", bsx::hex_str(paid.m_txid)},
            {"tx_pos", tx_pos},
            {"height", height == -2 ? paid.m_height : height},
            {"value", value}};
}

static int checkAccounts(int64_t now) NO_THREAD_SAFETY_ANALYSIS;
static std::array<int64_t, 3>
walletBalance(int coin_type = bsx::Coins::LTC) NO_THREAD_SAFETY_ANALYSIS;
static std::vector<bsx::WalletOutput> ltcOutputs() NO_THREAD_SAFETY_ANALYSIS;

static int checkAccounts(int64_t now)
{
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    return module.checkAccountWallets(now);
}

static std::array<int64_t, 3> walletBalance(int coin_type)
{
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    munit_assert(0 == module.openDB());
    const auto balance = balance_of(coin_type);
    module.closeDB();
    return balance;
}

static std::vector<bsx::WalletOutput> ltcOutputs()
{
    std::vector<bsx::WalletOutput> outputs;
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    munit_assert(0 == module.openDB());
    munit_assert(0 == module.loadWalletOutputs(outputs, bsx::Coins::LTC));
    module.closeDB();
    return outputs;
}

static int walletReply(bsx::ElectrumMessageTypes message_type, int client_id, int64_t watched_id,
                       const nlohmann::json &result, const std::vector<unsigned char> &txid = {},
                       int height = -1, int coin_type = bsx::Coins::LTC)
{
    auto response = std::make_shared<bsx::ElectrumResponse>();
    response->m_coin_type = coin_type;
    response->m_client_id = client_id;
    response->m_request.m_message_type = message_type;
    response->m_request.m_watched_id = watched_id;
    response->m_request.m_txid = txid;
    response->m_request.m_height = height;
    response->m_jdata = {{"result", result}};
    return module.processElectrumResponse(response);
}

static nlohmann::json historyOf(const std::vector<std::pair<std::vector<unsigned char>, int>> &txs)
{
    nlohmann::json history = nlohmann::json::array();
    for (const auto &[txid, height] : txs) {
        history.push_back({{"tx_hash", bsx::hex_str(txid)}, {"height", height}});
    }
    return history;
}

// Spends output 0 of funding to the given outputs
static Payment spend(const std::vector<unsigned char> &funding,
                     const std::vector<std::pair<std::vector<unsigned char>, int64_t>> &outputs)
{
    auto ci = module.ci(bsx::Coins::LTC);
    auto tx = ci->getTransaction();
    auto txin = tx->makeInput();
    std::vector<unsigned char> prevout_bytes(funding.rbegin(), funding.rend());
    prevout_bytes.resize(36, 0);
    auto prevout = ci->getOutpoint();
    munit_assert(prevout->from_bytes(prevout_bytes.data(), prevout_bytes.size()) > 0);
    munit_assert(0 == txin->setPrevout(prevout.get()));
    tx->m_vin.push_back(std::move(txin));
    for (const auto &[script, value] : outputs) {
        auto txout = tx->makeOutput();
        *txout->script() = script;
        txout->setValue(value);
        tx->m_vout.push_back(std::move(txout));
    }
    Payment paid;
    paid.m_txid.resize(32);
    munit_assert(tx->to_bytes(paid.m_tx) > 0);
    munit_assert(0 == tx->getTxid(paid.m_txid.data()));
    return paid;
}

MunitResult test_wallet_account_discovery(const MunitParameter params[], void *data)
{
    using bsx::ElectrumMessageTypes;
    using Balance = std::array<int64_t, 3>;
    module.finalise();
    configure(R"({"coins":{"ltc":{"enabled":true,"wallet":{"type":"account","gap_limit":0}}}})");
    munit_assert(0 != module.initialise(false));
    module.finalise();
    configure(R"({"coins":{"ltc":{"enabled":true,"wallet":{"type":"account","gap_limit":3}}}})");
    munit_assert(0 == module.initialise(false));
    bsx::ExtKey main_key(module);
    std::vector<unsigned char> seed = test_seed();
    munit_assert(0 == main_key.setSeed(seed.data(), seed.size()));
    unsigned char serialised[bsx::ExtKey::SERIALISED_SIZE];
    munit_assert(0 == main_key.encodeV(serialised));
    munit_assert(0 == module.setMainExtkey(serialised));
    auto account = std::dynamic_pointer_cast<bsx::AccountWallet>(module.wallet(bsx::Coins::LTC));
    munit_assert(account != nullptr);

    mock::EchoServer server_a(/* echo */ false), server_b(/* echo */ false);
    munit_assert(server_a.start("15147"));
    munit_assert(server_b.start("15148"));
    auto ci = module.ci(bsx::Coins::LTC);
    std::shared_ptr<bsx::ElectrumClient> clients[2];
    const char *urls[] = {"tcp://127.0.0.1:15147", "tcp://127.0.0.1:15148"};
    for (int i = 0; i < 2; ++i) {
        clients[i] = std::make_shared<bsx::ElectrumClient>(module.m_time);
        munit_assert(0 == clients[i]->initialise(urls[i], ci.get(), 1, i));
        ci->addElectrumServer(clients[i]);
        munit_assert(0 == clients[i]->start(module.getTime()));
    }
    {
        BSX_SCOPED_LOCK lock(ci->m_mtx_servers);
        ci->m_primary_client_id = 0;
    }
    bsx::BlockIndex *anchor = mineBlock();
    const int64_t now = module.getTime();

    munit_assert(0 == checkAccounts(now));
    munit_assert_size(account->watched().size(), ==, 6);
    for (const auto &[watched_id, watched] : account->watched()) {
        munit_assert(
            clients[0]->waitingForResponse(watched_id, ElectrumMessageTypes::WALLET_STATUS));
        munit_assert(
            !clients[1]->waitingForResponse(watched_id, ElectrumMessageTypes::WALLET_STATUS));
    }
    const auto id_of = [&](int chain, uint32_t index) {
        for (const auto &[watched_id, watched] : account->watched()) {
            if (watched.m_chain == chain && watched.m_index == index) {
                return watched_id;
            }
        }
        munit_errorf("chain %d index %u is not watched", chain, index);
        return int64_t{0};
    };
    const auto script_of = [&](int chain, uint32_t index) {
        return account->watched().at(id_of(chain, index)).m_script;
    };
    std::vector<unsigned char> key_id, script;
    munit_assert(0 == ci->getPubkeyHash(key_id, mainKeyPubkey(main_key, "84h/10002h/0h/0/2")));
    munit_assert(0 == ci->getScriptForPubkeyHash(script, key_id));
    munit_assert(script_of(0, 2) == script);

    // A payment to receive index 2 is found from its status, saved pending, then proven
    const Payment paid = payment(script_of(0, 2), {50000});
    const int64_t receive = id_of(0, 2);
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_STATUS, 0, receive, "aa"));
    munit_assert(clients[0]->waitingForResponse(receive, ElectrumMessageTypes::WALLET_HISTORY));
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_HISTORY, 0, receive,
                                  historyOf({{paid.m_txid, paid.m_height}})));
    munit_assert(account->txsWanted().count(paid.m_txid));
    const int64_t tx_fetch = account->txsWanted().at(paid.m_txid).m_watched_id;
    munit_assert(clients[0]->waitingForResponse(tx_fetch, ElectrumMessageTypes::WALLET_TX));
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_TX, 0, tx_fetch,
                                  bsx::hex_str(paid.m_tx), paid.m_txid));
    munit_assert((walletBalance() == Balance{0, 50000, 0}));
    munit_assert(account->txsWanted().empty());
    munit_assert(0 == checkAccounts(now));
    munit_assert_size(account->watched().size(), ==, 9);

    munit_assert(account->proofsWanted().count(paid.m_txid));
    const int64_t proof_fetch = account->proofsWanted().at(paid.m_txid).m_watched_id;
    munit_assert(clients[0]->waitingForResponse(proof_fetch, ElectrumMessageTypes::WALLET_PROOF));
    const nlohmann::json bad_path = {{"pos", 0}, {"merkle", {std::string(64, '1')}}};
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_PROOF, 0, proof_fetch, bad_path,
                                  paid.m_txid, paid.m_height));
    munit_assert((walletBalance() == Balance{0, 50000, 0}));
    const nlohmann::json path = {{"pos", 0}, {"merkle", nlohmann::json::array()}};
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_PROOF, 0, proof_fetch, path,
                                  paid.m_txid, paid.m_height));
    munit_assert((walletBalance() == Balance{50000, 0, 0}));
    munit_assert(account->proofsWanted().empty());

    // An unconfirmed spend with change to change index 0
    const Payment spent =
        spend(paid.m_txid, {{script_of(1, 0), 7000}, {std::vector<unsigned char>{0x51}, 40000}});
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_STATUS, 0, receive, "bb"));
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_HISTORY, 0, receive,
                                  historyOf({{paid.m_txid, paid.m_height}, {spent.m_txid, 0}})));
    munit_assert_size(account->txsWanted().size(), ==, 1);
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_TX, 0,
                                  account->txsWanted().at(spent.m_txid).m_watched_id,
                                  bsx::hex_str(spent.m_tx), spent.m_txid));
    munit_assert((walletBalance() == Balance{0, 0, 7000}));

    // A spend fetched before the output it spends
    const Payment paid_3 = payment(script_of(0, 3), {20000});
    const Payment spent_3 = spend(paid_3.m_txid, {{std::vector<unsigned char>{0x51}, 19000}});
    const int64_t receive_3 = id_of(0, 3);
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_STATUS, 0, receive_3, "cc"));
    munit_assert(0 ==
                 walletReply(ElectrumMessageTypes::WALLET_HISTORY, 0, receive_3,
                             historyOf({{paid_3.m_txid, paid_3.m_height}, {spent_3.m_txid, 0}})));
    for (const Payment *tx : {&spent_3, &paid_3}) {
        munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_TX, 0,
                                      account->txsWanted().at(tx->m_txid).m_watched_id,
                                      bsx::hex_str(tx->m_tx), tx->m_txid));
    }
    munit_assert((walletBalance() == Balance{0, 0, 7000}));

    // The spend leaves the history: its change goes and the payment is unspent again
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_STATUS, 0, receive, "dd"));
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_HISTORY, 0, receive,
                                  historyOf({{paid.m_txid, paid.m_height}})));
    munit_assert((walletBalance() == Balance{50000, 0, 0}));
    for (const auto &output : ltcOutputs()) {
        munit_assert(output.m_txid != spent.m_txid);
    }

    // Listed unconfirmed again, the payment is pending until a new proof
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_HISTORY, 0, receive,
                                  historyOf({{paid.m_txid, 0}})));
    munit_assert((walletBalance() == Balance{0, 50000, 0}));
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_HISTORY, 0, receive,
                                  historyOf({{paid.m_txid, paid.m_height}})));
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_PROOF, 0,
                                  account->proofsWanted().at(paid.m_txid).m_watched_id, path,
                                  paid.m_txid, paid.m_height));
    munit_assert((walletBalance() == Balance{50000, 0, 0}));
    // An empty status leaves nothing on the address
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_STATUS, 0, receive_3, nullptr));
    munit_assert_size(ltcOutputs().size(), ==, 1);

    // A longer fork without the payment's block sends it back to pending
    mineBlock({}, mineBlock({}, mineBlock({}, anchor)));
    munit_assert(ci->getBestChainBlockIndex(uint256(ltcOutputs()[0].m_block_hash.data(), 32)) ==
                 nullptr);
    munit_assert(0 == checkAccounts(now));
    munit_assert((walletBalance() == Balance{0, 50000, 0}));
    munit_assert(clients[0]->waitingForResponse(receive, ElectrumMessageTypes::WALLET_HISTORY));

    // A new main server gets the subscriptions, and the old one's replies are ignored
    {
        BSX_SCOPED_LOCK lock(ci->m_mtx_servers);
        ci->m_primary_client_id = 1;
    }
    munit_assert(0 == checkAccounts(now));
    for (const auto &[watched_id, watched] : account->watched()) {
        munit_assert(
            clients[1]->waitingForResponse(watched_id, ElectrumMessageTypes::WALLET_STATUS));
        munit_assert_int(2, ==, clients[0]->forgetScripthash(watched.m_script));
    }
    const int64_t receive_4 = id_of(0, 4);
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_STATUS, 0, receive_4, "ee"));
    munit_assert(!account->watched().at(receive_4).m_history_wanted);
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_STATUS, 1, receive_4, "ee"));
    munit_assert(clients[1]->waitingForResponse(receive_4, ElectrumMessageTypes::WALLET_HISTORY));
    for (auto &client : clients) {
        client->stop();
    }
    server_a.stop();
    server_b.stop();
    return MUNIT_OK;
}

static int commitStake(std::shared_ptr<bsx::CoinInterface> c_i,
                       int height) NO_THREAD_SAFETY_ANALYSIS;

static int commitStake(std::shared_ptr<bsx::CoinInterface> c_i, int height)
{
    std::vector<unsigned char> modifier(32, 0x33), frontier(32, 0x44);
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    c_i->assertDbLockHeld();
    return c_i->setChainCommitment(height, modifier, frontier, 0);
}

MunitResult test_wallet_account_stake_proof(const MunitParameter params[], void *data)
{
    using bsx::ElectrumMessageTypes;
    using Balance = std::array<int64_t, 3>;
    const int part = bsx::Coins::PART;
    munit_assert(0 == module.addCi(part));
    auto ci = module.ci(part);
    munit_assert(ci->verifiesStake());
    bsx::ExtKey main_key(module);
    std::vector<unsigned char> seed = test_seed();
    munit_assert(0 == main_key.setSeed(seed.data(), seed.size()));
    unsigned char serialised[bsx::ExtKey::SERIALISED_SIZE];
    munit_assert(0 == main_key.encodeV(serialised));
    munit_assert(0 == module.setMainExtkey(serialised));
    munit_assert(0 == module.addWallet(part, bsx::WalletTypes::ACCOUNT));
    auto account = std::dynamic_pointer_cast<bsx::AccountWallet>(module.wallet(part));
    munit_assert(account != nullptr);
    account->setGapLimit(1);

    mock::EchoServer server(/* echo */ false);
    munit_assert(server.start("15149"));
    auto client = std::make_shared<bsx::ElectrumClient>(module.m_time);
    munit_assert(0 == client->initialise("tcp://127.0.0.1:15149", ci.get(), 1, 0));
    ci->addElectrumServer(client);
    munit_assert(0 == client->start(module.getTime()));
    const int64_t now = module.getTime();
    munit_assert(0 == checkAccounts(now));
    int64_t receive{-1};
    for (const auto &[watched_id, watched] : account->watched()) {
        if (watched.m_chain == 0 && watched.m_index == 0) {
            receive = watched_id;
        }
    }
    munit_assert(receive >= 0);

    auto tx = ci->getTransaction();
    auto txin = tx->makeInput();
    auto prevout = ci->getOutpoint();
    memset(prevout->txid_data(), 0x5a, 32);
    munit_assert(0 == txin->setPrevout(prevout.get()));
    tx->m_vin.push_back(std::move(txin));
    auto txout = tx->makeOutput();
    *txout->script() = account->watched().at(receive).m_script;
    txout->setValue(30000);
    tx->m_vout.push_back(std::move(txout));
    std::vector<unsigned char> tx_data, txid(32);
    munit_assert(tx->to_bytes(tx_data) > 0);
    munit_assert(0 == tx->getTxid(txid.data()));

    // Its block is in the index above the stake-verified height
    const int height = 7;
    const auto setBits = [](std::vector<unsigned char> &bytes) {
        const uint32_t bits = 0x207fffff;
        for (int i = 0; i < 4; i++) {
            bytes[104 + i] = (bits >> (8 * i)) & 0xff;
        }
    };
    auto parent = ci->getBlockHeader();
    std::vector<unsigned char> parent_bytes(112, 0x10);
    setBits(parent_bytes);
    munit_assert(112 == parent->from_bytes(parent_bytes.data(), parent_bytes.size()));
    uint256 parent_hash;
    munit_assert(0 == parent->getBlockHash(parent_hash));
    auto header = ci->getBlockHeader();
    std::vector<unsigned char> header_bytes(112, 0x11);
    memcpy(header_bytes.data() + 4, parent_hash.begin(), 32);
    std::reverse_copy(txid.begin(), txid.end(), header_bytes.begin() + 36);
    setBits(header_bytes);
    munit_assert(112 == header->from_bytes(header_bytes.data(), header_bytes.size()));
    const std::vector<unsigned char> chain_work(32, 0x01);
    munit_assert(nullptr !=
                 ci->newChainAnchorDBLock(height, uint256(chain_work.data(), 32), header, parent));

    munit_assert(0 ==
                 walletReply(ElectrumMessageTypes::WALLET_STATUS, 0, receive, "aa", {}, -1, part));
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_HISTORY, 0, receive,
                                  historyOf({{txid, height}}), {}, -1, part));
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_TX, 0,
                                  account->txsWanted().at(txid).m_watched_id, bsx::hex_str(tx_data),
                                  txid, -1, part));
    const nlohmann::json path = {{"pos", 0}, {"merkle", nlohmann::json::array()}};
    const int64_t proof_fetch = account->proofsWanted().at(txid).m_watched_id;
    munit_assert(client->waitingForResponse(proof_fetch, ElectrumMessageTypes::WALLET_PROOF));
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_PROOF, 0, proof_fetch, path, txid,
                                  height, part));
    munit_assert((walletBalance(part) == Balance{0, 30000, 0}));
    munit_assert(account->proofsWanted().count(txid));

    munit_assert(0 == commitStake(ci, height));
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_PROOF, 0, proof_fetch, path, txid,
                                  height, part));
    munit_assert((walletBalance(part) == Balance{30000, 0, 0}));
    client->stop();
    server.stop();
    return MUNIT_OK;
}

MunitResult test_wallet_account_balances(const MunitParameter params[], void *data)
{
    using bsx::ElectrumMessageTypes;
    bsx::ExtKey main_key(module);
    std::vector<unsigned char> seed = test_seed();
    munit_assert(0 == main_key.setSeed(seed.data(), seed.size()));
    unsigned char serialised[bsx::ExtKey::SERIALISED_SIZE];
    munit_assert(0 == main_key.encodeV(serialised));
    munit_assert(0 == module.setMainExtkey(serialised));
    munit_assert(0 == module.addWallet(bsx::Coins::LTC, bsx::WalletTypes::ACCOUNT));
    auto account = std::dynamic_pointer_cast<bsx::AccountWallet>(module.wallet(bsx::Coins::LTC));
    munit_assert(account != nullptr);
    account->setGapLimit(1);
    mock::EchoServer server(/* echo */ false);
    munit_assert(server.start("15150"));
    auto ci = module.ci(bsx::Coins::LTC);
    auto client = std::make_shared<bsx::ElectrumClient>(module.m_time);
    munit_assert(0 == client->initialise("tcp://127.0.0.1:15150", ci.get(), 1, 0));
    ci->addElectrumServer(client);
    munit_assert(0 == client->start(module.getTime()));
    mineBlock();
    module.m_notified.clear();

    const auto figures = [](const char *confirmed, const char *incoming, bool synced) {
        return nlohmann::json{{"confirmed", confirmed},
                              {"unconfirmed_incoming", incoming},
                              {"unconfirmed_change", "0.00000000"},
                              {"synced", synced}};
    };
    nlohmann::json balances;
    munit_assert(0 == module.getBalances(balances));
    munit_assert(balances == nlohmann::json({{"LTC", figures("0.00000000", "0.00000000", false)}}));
    const int64_t now = module.getTime();
    munit_assert(0 == checkAccounts(now));
    munit_assert(0 == module.getBalances(balances));
    munit_assert(balances["LTC"]["synced"] == false);
    int64_t receive{-1};
    for (const auto &[watched_id, watched] : account->watched()) {
        munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_STATUS, 0, watched_id, nullptr));
        if (watched.m_chain == 0 && watched.m_index == 0) {
            receive = watched_id;
        }
    }
    munit_assert(0 == module.getBalances(balances));
    munit_assert(balances["LTC"] == figures("0.00000000", "0.00000000", true));
    module.notifyBalances();
    munit_assert(module.m_notified.empty());

    const Payment paid = payment(account->watched().at(receive).m_script, {50000});
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_STATUS, 0, receive, "aa"));
    munit_assert(0 == module.getBalances(balances));
    munit_assert(balances["LTC"]["synced"] == false);
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_HISTORY, 0, receive,
                                  historyOf({{paid.m_txid, paid.m_height}})));
    munit_assert(0 == module.getBalances(balances));
    munit_assert(balances["LTC"]["synced"] == false);
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_TX, 0,
                                  account->txsWanted().at(paid.m_txid).m_watched_id,
                                  bsx::hex_str(paid.m_tx), paid.m_txid));
    munit_assert(0 == module.getBalances(balances));
    munit_assert(balances["LTC"] == figures("0.00000000", "0.00050000", false));
    module.notifyBalances();
    munit_assert_size(module.m_notified.size(), ==, 1);
    munit_assert(module.m_notified[0].first == "balance");
    nlohmann::json expected = figures("0.00000000", "0.00050000", false);
    expected["coin"] = "LTC";
    munit_assert(nlohmann::json::parse(module.m_notified[0].second) == expected);

    const nlohmann::json path = {{"pos", 0}, {"merkle", nlohmann::json::array()}};
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_PROOF, 0,
                                  account->proofsWanted().at(paid.m_txid).m_watched_id, path,
                                  paid.m_txid, paid.m_height));
    module.notifyBalances();
    munit_assert_size(module.m_notified.size(), ==, 2);
    expected = figures("0.00050000", "0.00000000", true);
    expected["coin"] = "LTC";
    munit_assert(nlohmann::json::parse(module.m_notified[1].second) == expected);
    int64_t confirmed{0};
    munit_assert(0 == account->getBalance(confirmed));
    munit_assert_int64(confirmed, ==, 50000);

    // Mined again at another height: the outputs are written but no amount moves
    const int height = mineBlock(paid.m_txid)->m_height;
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_HISTORY, 0, receive,
                                  historyOf({{paid.m_txid, height}})));
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_PROOF, 0,
                                  account->proofsWanted().at(paid.m_txid).m_watched_id, path,
                                  paid.m_txid, height));
    munit_assert(account->proofsWanted().empty());
    module.notifyBalances();
    munit_assert_size(module.m_notified.size(), ==, 2);

    // Each later move is sent: listed unconfirmed, proven again, reorged out, then gone
    const auto last_sent = [&]() {
        nlohmann::json sent = nlohmann::json::parse(module.m_notified.back().second);
        return std::make_pair(sent["confirmed"].get<std::string>(),
                              sent["unconfirmed_incoming"].get<std::string>());
    };
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_HISTORY, 0, receive,
                                  historyOf({{paid.m_txid, 0}})));
    module.notifyBalances();
    munit_assert_size(module.m_notified.size(), ==, 3);
    munit_assert(
        (last_sent() == std::make_pair(std::string("0.00000000"), std::string("0.00050000"))));
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_HISTORY, 0, receive,
                                  historyOf({{paid.m_txid, height}})));
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_PROOF, 0,
                                  account->proofsWanted().at(paid.m_txid).m_watched_id, path,
                                  paid.m_txid, height));
    module.notifyBalances();
    munit_assert_size(module.m_notified.size(), ==, 4);
    mineBlock({}, mineBlock({}, mineBlock({}, ci->getBlockIndexAtHeight(height - 2))));
    munit_assert(0 == checkAccounts(now));
    module.notifyBalances();
    munit_assert_size(module.m_notified.size(), ==, 5);
    munit_assert(
        (last_sent() == std::make_pair(std::string("0.00000000"), std::string("0.00050000"))));
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_HISTORY, 0, receive,
                                  nlohmann::json::array()));
    module.notifyBalances();
    munit_assert_size(module.m_notified.size(), ==, 6);
    munit_assert(
        (last_sent() == std::make_pair(std::string("0.00000000"), std::string("0.00000000"))));
    client->stop();
    server.stop();
    return MUNIT_OK;
}

static int64_t pendingSendId(const std::vector<unsigned char> &txid) NO_THREAD_SAFETY_ANALYSIS;
static std::vector<bsx::WalletHold> ltcHolds() NO_THREAD_SAFETY_ANALYSIS;

static int64_t pendingSendId(const std::vector<unsigned char> &txid)
{
    for (const auto &[broadcast_id, send] : module.m_pending_sends) {
        if (send.m_txid == txid) {
            return broadcast_id;
        }
    }
    munit_error("no pending send");
    return 0;
}

static std::vector<bsx::WalletHold> ltcHolds()
{
    std::vector<bsx::WalletHold> holds;
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    munit_assert(0 == module.openDB());
    munit_assert(0 == module.loadWalletHolds(holds, bsx::Coins::LTC));
    module.closeDB();
    return holds;
}

static int walletRefusal(int client_id, int64_t watched_id)
{
    auto response = std::make_shared<bsx::ElectrumResponse>();
    response->m_coin_type = bsx::Coins::LTC;
    response->m_client_id = client_id;
    response->m_request.m_message_type = bsx::ElectrumMessageTypes::WALLET_STATUS;
    response->m_request.m_watched_id = watched_id;
    response->m_jdata = {
        {"error",
         {{"code", -32603}, {"message", "subscription limit reached (4 max per client)"}}}};
    return module.processElectrumResponse(response);
}

static bool walletSynced() NO_THREAD_SAFETY_ANALYSIS;

static bool walletSynced()
{
    auto account = std::dynamic_pointer_cast<bsx::AccountWallet>(module.wallet(bsx::Coins::LTC));
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    account->assertDbLockHeld();
    return account->synced();
}

static std::string scripthashOf(const std::vector<unsigned char> &script)
{
    std::vector<unsigned char> hash(32);
    munit_assert(0 == bsx::sha256(hash.data(), script.data(), script.size()));
    std::reverse(hash.begin(), hash.end());
    std::string hex;
    bsx::encode_hex(hex, hash);
    return hex;
}

// What the client asked the server to stop watching, once it has asked for at least expect
static std::set<std::string> unsubscribed(const mock::EchoServer &server, size_t expect)
{
    std::set<std::string> out;
    for (int i = 0; i < 100; ++i) {
        out.clear();
        std::istringstream lines(server.received());
        for (std::string line; std::getline(lines, line);) {
            const auto j = nlohmann::json::parse(line, nullptr, false);
            if (j.is_object() && j.value("method", "") == "blockchain.scripthash.unsubscribe") {
                out.insert(j["params"][0].get<std::string>());
            }
        }
        if (out.size() >= expect) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return out;
}

MunitResult test_wallet_account_refused(const MunitParameter params[], void *data)
{
    using bsx::ElectrumMessageTypes;
    using Watching = std::set<std::pair<int, uint32_t>>;
    module.finalise();
    configure(R"({"coins":{"ltc":{"enabled":true,"wallet":{"type":"account","gap_limit":3}}}})");
    munit_assert(0 == module.initialise(false));
    bsx::ExtKey main_key(module);
    std::vector<unsigned char> seed = test_seed();
    munit_assert(0 == main_key.setSeed(seed.data(), seed.size()));
    unsigned char serialised[bsx::ExtKey::SERIALISED_SIZE];
    munit_assert(0 == main_key.encodeV(serialised));
    munit_assert(0 == module.setMainExtkey(serialised));
    auto account = std::dynamic_pointer_cast<bsx::AccountWallet>(module.wallet(bsx::Coins::LTC));
    munit_assert(account != nullptr);

    mock::EchoServer server_a(/* echo */ false), server_b(/* echo */ false);
    munit_assert(server_a.start("15151"));
    munit_assert(server_b.start("15152"));
    auto ci = module.ci(bsx::Coins::LTC);
    std::shared_ptr<bsx::ElectrumClient> clients[2];
    const char *urls[] = {"tcp://127.0.0.1:15151", "tcp://127.0.0.1:15152"};
    for (int i = 0; i < 2; ++i) {
        clients[i] = std::make_shared<bsx::ElectrumClient>(module.m_time);
        munit_assert(0 == clients[i]->initialise(urls[i], ci.get(), 1, i));
        ci->addElectrumServer(clients[i]);
        munit_assert(0 == clients[i]->start(module.getTime()));
    }
    {
        BSX_SCOPED_LOCK lock(ci->m_mtx_servers);
        ci->m_primary_client_id = 0;
    }
    mineBlock();
    munit_assert(0 == checkAccounts(module.getTime()));
    munit_assert_size(account->watched().size(), ==, 6);
    const auto id_of = [&](int chain, uint32_t index) {
        for (const auto &[watched_id, watched] : account->watched()) {
            if (watched.m_chain == chain && watched.m_index == index) {
                return watched_id;
            }
        }
        munit_errorf("chain %d index %u is not watched", chain, index);
        return int64_t{0};
    };
    const auto watching = [&]() {
        Watching out;
        for (const auto &[watched_id, watched] : account->watched()) {
            out.insert({watched.m_chain, watched.m_index});
        }
        return out;
    };
    std::map<std::pair<int, uint32_t>, std::vector<unsigned char>> scripts;
    for (const auto &[watched_id, watched] : account->watched()) {
        scripts[{watched.m_chain, watched.m_index}] = watched.m_script;
    }
    const auto hashes = [&](const Watching &of) {
        std::set<std::string> out;
        for (const auto &at : of) {
            out.insert(scripthashOf(scripts.at(at)));
        }
        return out;
    };

    munit_assert(0 == walletRefusal(1, id_of(1, 2)));
    munit_assert_int(account->gapLimit(), ==, 3);
    munit_assert_size(account->watched().size(), ==, 6);

    // An unused address refused: the gap ends before it on both chains, the rest let go
    munit_assert(0 == walletRefusal(0, id_of(1, 2)));
    munit_assert_int(account->gapLimit(), ==, 2);
    munit_assert((watching() == Watching{{0, 0}, {0, 1}, {1, 0}, {1, 1}}));
    munit_assert((unsubscribed(server_a, 2) == hashes({{0, 2}, {1, 2}})));
    munit_assert(0 == walletRefusal(0, id_of(1, 1)));
    munit_assert_int(account->gapLimit(), ==, 1);
    munit_assert((watching() == Watching{{0, 0}, {1, 0}}));
    munit_assert((unsubscribed(server_a, 4) == hashes({{0, 1}, {0, 2}, {1, 1}, {1, 2}})));
    for (const auto &at : Watching{{0, 1}, {0, 2}, {1, 1}, {1, 2}}) {
        munit_assert_int(2, ==, clients[0]->forgetScripthash(scripts.at(at)));
    }

    // The next address to issue stays watched: polled, synced once its history has come
    const int64_t polled = id_of(1, 0);
    munit_assert(0 == walletRefusal(0, polled));
    munit_assert_int(account->gapLimit(), ==, 1);
    munit_assert((watching() == Watching{{0, 0}, {1, 0}}));
    munit_assert_size(unsubscribed(server_a, 5).size(), ==, 4);
    munit_assert_int(2, ==, clients[0]->forgetScripthash(scripts.at({1, 0})));
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_STATUS, 0, id_of(0, 0), nullptr));
    const int64_t polled_at = module.getTime();
    munit_assert(0 == checkAccounts(polled_at));
    munit_assert(account->watched().at(polled).m_history_wanted);
    munit_assert(!walletSynced());
    munit_assert(
        0 == walletReply(ElectrumMessageTypes::WALLET_HISTORY, 0, polled, nlohmann::json::array()));
    munit_assert(walletSynced());
    munit_assert(0 == checkAccounts(polled_at + bsx::AccountWallet::RECHECK_SECONDS - 1));
    munit_assert(!account->watched().at(polled).m_history_wanted);
    munit_assert(0 == checkAccounts(polled_at + bsx::AccountWallet::RECHECK_SECONDS));
    munit_assert(account->watched().at(polled).m_history_wanted);
    munit_assert(walletSynced());

    // Another server: the gap as set, and every address subscribed there
    {
        BSX_SCOPED_LOCK lock(ci->m_mtx_servers);
        ci->m_primary_client_id = 1;
    }
    munit_assert(0 == checkAccounts(polled_at + bsx::AccountWallet::RECHECK_SECONDS + 1));
    munit_assert_int(account->gapLimit(), ==, 3);
    munit_assert_size(account->watched().size(), ==, 6);
    for (const auto &[watched_id, watched] : account->watched()) {
        munit_assert(!watched.m_refused);
        munit_assert(
            clients[1]->waitingForResponse(watched_id, ElectrumMessageTypes::WALLET_STATUS));
    }
    for (auto &client : clients) {
        client->stop();
    }
    server_a.stop();
    server_b.stop();
    return MUNIT_OK;
}

// The broadcast of txid, waited for: the mock records what it reads on its own thread
static std::vector<unsigned char>
broadcastSent(const mock::EchoServer &server, const bsx::CoinInterface &ci, const std::string &txid)
{
    for (int tries = 0; tries < 1000; ++tries) {
        std::istringstream lines(server.received());
        for (std::string line; std::getline(lines, line);) {
            const auto j = nlohmann::json::parse(line, nullptr, false);
            if (!j.is_object() || j.value("method", "") != "blockchain.transaction.broadcast") {
                continue;
            }
            std::vector<unsigned char> tx_data;
            munit_assert(0 == bsx::decode_hex(tx_data, j["params"][0].get<std::string>()));
            auto tx = ci.getTransaction();
            unsigned char sent_txid[32];
            if (tx->from_bytes(tx_data.data(), tx_data.size()) > 0 && 0 == tx->getTxid(sent_txid) &&
                bsx::hex_str(sent_txid, 32) == txid) {
                return tx_data;
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    munit_errorf("the mock never received broadcast %s", txid.c_str());
    return {};
}

static void saveRequest(const bsx::RequestId &request_id, int state,
                        const std::vector<bsx::SwapInput> &inputs = {},
                        int64_t spend_all_fee_rate = 0);
static void storeSwap(const bsx::RequestId &request_id, unsigned char id, int state,
                      bool initiating);

MunitResult test_wallet_account_send(const MunitParameter params[], void *data)
{
    using bsx::ElectrumMessageTypes;
    bsx::ExtKey main_key(module);
    std::vector<unsigned char> seed = test_seed();
    munit_assert(0 == main_key.setSeed(seed.data(), seed.size()));
    unsigned char serialised[bsx::ExtKey::SERIALISED_SIZE];
    munit_assert(0 == main_key.encodeV(serialised));
    munit_assert(0 == module.setMainExtkey(serialised));
    munit_assert(0 == module.addWallet(bsx::Coins::LTC, bsx::WalletTypes::ACCOUNT));
    auto account = std::dynamic_pointer_cast<bsx::AccountWallet>(module.wallet(bsx::Coins::LTC));
    munit_assert(account != nullptr);
    account->setGapLimit(1);
    mock::EchoServer server(/* echo */ false), server_b(/* echo */ false);
    munit_assert(server.start("15151"));
    munit_assert(server_b.start("15152"));
    auto ci = module.ci(bsx::Coins::LTC);
    auto client = std::make_shared<bsx::ElectrumClient>(module.m_time);
    munit_assert(0 == client->initialise("tcp://127.0.0.1:15151", ci.get(), 1, 0));
    ci->addElectrumServer(client);
    munit_assert(0 == client->start(module.getTime()));
    auto client_b = std::make_shared<bsx::ElectrumClient>(module.m_time);
    munit_assert(0 == client_b->initialise("tcp://127.0.0.1:15152", ci.get(), 1, 1));
    ci->addElectrumServer(client_b);
    munit_assert(0 == client_b->start(module.getTime()));
    {
        BSX_SCOPED_LOCK lock(ci->m_mtx_servers);
        ci->m_primary_client_id = 0;
    }
    mineBlock();
    const int64_t now = module.getTime();
    const auto answerUnknown = [&]() {
        for (const auto &[watched_id, watched] : account->watched()) {
            if (!watched.m_status_known) {
                munit_assert(
                    0 == walletReply(ElectrumMessageTypes::WALLET_STATUS, 0, watched_id, nullptr));
            }
        }
    };
    munit_assert(0 == checkAccounts(now));
    answerUnknown();
    const auto idOf = [&](int chain, uint32_t index) {
        for (const auto &[watched_id, watched] : account->watched()) {
            if (watched.m_chain == chain && watched.m_index == index) {
                return watched_id;
            }
        }
        munit_errorf("chain %d index %u is not watched", chain, index);
        return int64_t{0};
    };
    const nlohmann::json path = {{"pos", 0}, {"merkle", nlohmann::json::array()}};
    const int64_t receive = idOf(0, 0);
    const Payment paid = payment(account->watched().at(receive).m_script, {60000, 25000, 5000});
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_STATUS, 0, receive, "aa"));
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_HISTORY, 0, receive,
                                  historyOf({{paid.m_txid, paid.m_height}})));
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_TX, 0,
                                  account->txsWanted().at(paid.m_txid).m_watched_id,
                                  bsx::hex_str(paid.m_tx), paid.m_txid));
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_PROOF, 0,
                                  account->proofsWanted().at(paid.m_txid).m_watched_id, path,
                                  paid.m_txid, paid.m_height));

    // A hold left by an earlier run is released once the wallet is synced, a new one kept, and a
    // request's kept until the request ends
    const bsx::RequestId held_request(28, 0x5a);
    saveRequest(held_request, bsx::SwapRequestStates::SENT);
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        const std::vector<unsigned char> earlier(32, 0x0e), later(32, 0x0f);
        munit_assert(0 == module.saveWalletHolds({{bsx::Coins::LTC, paid.m_txid, 0, held_request, 0,
                                                   bsx::WalletHoldTypes::REQUEST}}));
        munit_assert(0 == module.saveWalletHolds({{bsx::Coins::LTC, paid.m_txid, 2, earlier, 0}}));
        munit_assert(0 == module.saveWalletHolds({{bsx::Coins::LTC, paid.m_txid, 1, later, now}}));
        munit_assert_int(2, ==,
                         module.saveWalletHolds({{bsx::Coins::LTC, paid.m_txid, 1, earlier, 0}}));
        module.closeDB();
    }
    munit_assert(0 == checkAccounts(now));
    munit_assert_size(ltcHolds().size(), ==, 3);
    answerUnknown();
    munit_assert(0 == checkAccounts(now));
    munit_assert_size(ltcHolds().size(), ==, 2);
    munit_assert_int(ltcHolds()[0].m_txout_n + ltcHolds()[1].m_txout_n, ==, 1);
    // and through its swap's wait for the sign, until the swap ends too
    const std::vector<unsigned char> held_swap(28, 0x5b);
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 ==
                     module.setSwapRequestState(held_request, bsx::SwapRequestStates::ACCEPT_SENT));
        module.closeDB();
    }
    storeSwap(held_request, held_swap[0], bsx::SwapStates::RECEIVED, true);
    munit_assert(0 == checkAccounts(now));
    munit_assert_size(ltcHolds().size(), ==, 2);
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 ==
                     module.setSwapRequestState(held_request, bsx::SwapRequestStates::EXPIRED));
        module.closeDB();
    }
    munit_assert(0 == checkAccounts(now));
    munit_assert_size(ltcHolds().size(), ==, 2);
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == module.updateSwapState(held_swap, bsx::SwapStates::EXPIRED));
        module.closeDB();
    }
    munit_assert(0 == checkAccounts(now));
    munit_assert_size(ltcHolds().size(), ==, 1);
    munit_assert_int(ltcHolds()[0].m_txout_n, ==, 1);
    nlohmann::json jr;
    munit_assert(0 == module.releaseHolds(jr, bsx::Coins::LTC, {}));
    munit_assert(jr == nlohmann::json({{"released", 1}}));

    ci->m_est_fee_rate = 10000;
    // A request from the wallet takes its largest confirmed outputs, enough for lock tx a's fee too
    std::vector<bsx::WalletOutput> chosen;
    std::string select_error;
    const int ltc = bsx::Coins::LTC, btc = bsx::Coins::BTC;
    munit_assert_int(0, ==, module.selectWalletInputs(chosen, select_error, ltc, btc, 50000));
    munit_assert_size(chosen.size(), ==, 1);
    munit_assert_int64(chosen[0].m_txout_value, ==, 60000);
    munit_assert_int(0, ==, module.selectWalletInputs(chosen, select_error, ltc, btc, 59500));
    munit_assert_size(chosen.size(), ==, 2);
    munit_assert_int(2, ==, module.selectWalletInputs(chosen, select_error, ltc, btc, 90000));
    munit_assert_string_equal(select_error.c_str(), "Insufficient funds: 0.00090000 LTC confirmed");
    bsx::SwapOptions wallet_swap;
    wallet_swap.m_coin_from = ltc;
    wallet_swap.m_coin_to = btc;
    wallet_swap.m_amount_from = 50000;
    wallet_swap.m_amount_to = 100;
    bsx::SwapRequestReturn refused_request;
    munit_assert_int(0, !=, module.requestWalletSwap(wallet_swap, refused_request));
    munit_assert_string_equal(refused_request.m_str_error.c_str(), "Not connected to server");
    munit_assert(ltcHolds().empty());
    std::vector<unsigned char> foreign_script{0x00, 0x14};
    foreign_script.resize(22, 0x77);
    bsx::WalletSendOptions options;
    options.m_coin = bsx::Coins::LTC;
    munit_assert(0 == ci->encodeSegwitAddress(options.m_address, 0,
                                              std::vector<unsigned char>(foreign_script.begin() + 2,
                                                                         foreign_script.end())));
    options.m_amount = 30000;

    bsx::WalletSendOptions refused = options;
    refused.m_address = "not an address";
    munit_assert(0 != module.sendFromWallet(jr, refused));
    munit_assert(jr["error"] == "Invalid address");
    refused = options;
    refused.m_amount = 100000;
    munit_assert(0 != module.sendFromWallet(jr, refused));
    munit_assert(jr["error"] == "Insufficient funds: 0.00090000 LTC spendable");
    ci->m_est_fee_rate = -1;
    munit_assert(0 != module.sendFromWallet(jr, options));
    munit_assert(jr["error"] == "No LTC fee estimate yet");
    ci->m_est_fee_rate = 10000;

    // A dry run allocates nothing: no hold and no change key
    int next_change{-1};
    const auto nextChange = [&]() NO_THREAD_SAFETY_ANALYSIS {
        int next{0};
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == module.getNextWalletKeyIndex(next, bsx::Coins::LTC, 1, 84));
        module.closeDB();
        return next;
    };
    next_change = nextChange();
    bsx::WalletSendOptions dry = options;
    dry.m_dry_run = true;
    munit_assert(0 == module.sendFromWallet(jr, dry));
    const nlohmann::json planned = jr;
    munit_assert(ltcHolds().empty());
    munit_assert_int(nextChange(), ==, next_change);
    int64_t planned_fee{0};
    munit_assert(0 == ci->amountFromString(planned_fee, planned["fee"].get<std::string>()));
    munit_assert(planned["amount"] == ci->formatAmount(30000));

    // Change below dust goes to the fee; a fee rate of the caller's own
    bsx::WalletSendOptions dusty = dry;
    dusty.m_amount = 60000 - planned_fee - ci->dustThreshold() + 1;
    munit_assert(0 == module.sendFromWallet(jr, dusty));
    munit_assert(jr["change"] == "0.00000000");
    munit_assert(jr["fee"] == ci->formatAmount(60000 - dusty.m_amount));
    bsx::WalletSendOptions tiny = dry;
    tiny.m_amount = ci->dustThreshold() - 1;
    munit_assert(0 != module.sendFromWallet(jr, tiny));
    munit_assert(jr["error"] == "The amount sent would be below the dust threshold");
    bsx::WalletSendOptions faster = dry;
    faster.m_fee_rate = 20000;
    munit_assert(0 == module.sendFromWallet(jr, faster));
    int64_t faster_fee{0};
    munit_assert(0 == ci->amountFromString(faster_fee, jr["fee"].get<std::string>()));
    munit_assert_int64(faster_fee, >, planned_fee);

    // The largest output pays, its change on the change chain; the fee covers the signed size
    munit_assert(0 == module.sendFromWallet(jr, options));
    munit_assert(jr["fee"] == planned["fee"]);
    munit_assert(jr["amount"] == ci->formatAmount(30000));
    std::vector<unsigned char> send_txid;
    munit_assert(0 == bsx::decode_hex(send_txid, jr["txid"].get<std::string>()));
    munit_assert_int(nextChange(), ==, next_change + 1);
    const std::vector<unsigned char> sent =
        broadcastSent(server, *ci, jr["txid"].get<std::string>());
    auto tx = ci->getTransaction();
    munit_assert(tx->from_bytes(sent.data(), sent.size()) > 0);
    munit_assert_size(tx->m_vin.size(), ==, 1);
    std::vector<unsigned char> prev_txid(tx->m_vin[0]->txid(), tx->m_vin[0]->txid() + 32);
    std::reverse(prev_txid.begin(), prev_txid.end());
    munit_assert(prev_txid == paid.m_txid);
    munit_assert_int(tx->m_vin[0]->vout(), ==, 0);
    munit_assert_size(tx->m_vout.size(), ==, 2);
    int64_t out_total{0};
    bool paid_dest{false};
    for (const auto &out : tx->m_vout) {
        out_total += out->value();
        paid_dest |= *out->script() == foreign_script && out->value() == 30000;
    }
    munit_assert(paid_dest);
    int64_t fee{0};
    munit_assert(0 == ci->amountFromString(fee, jr["fee"].get<std::string>()));
    munit_assert_int64(60000 - out_total, ==, fee);
    munit_assert(nlohmann::json(ci->formatAmount(60000 - 30000 - fee)) == planned["change"]);
    std::vector<unsigned char> unsigned_tx;
    munit_assert(tx->to_bytes(unsigned_tx, false, /* with_witness */ false) > 0);
    const int64_t vsize = ci->getTxVSize(tx.get(), 0, 0);
    munit_assert_int64(fee, >=, bsx::CoinInterface::feeForVSize(10000, vsize));
    std::vector<std::vector<unsigned char>> witness;
    munit_assert(0 == tx->m_vin[0]->getWitnessData(witness));
    munit_assert_size(witness.size(), ==, 2);
    auto btc_base = std::dynamic_pointer_cast<bsx::btc_base::Interface>(ci);
    std::vector<unsigned char> script_code;
    munit_assert(
        0 == btc_base->getSignatureScript(script_code, account->watched().at(receive).m_script));
    munit_assert(0 == ci->verifyTxSignature(unsigned_tx, witness[0], witness[1].data(), 0,
                                            script_code, 60000));

    // Held until discovery records the spend, so the next send can't take the same output
    munit_assert_size(ltcHolds().size(), ==, 1);
    munit_assert(ltcHolds()[0].m_held_for == send_txid);
    munit_assert(0 != module.sendFromWallet(jr, dry));
    munit_assert(jr["error"] == "Insufficient funds: 0.00030000 LTC spendable");
    const int64_t broadcast_id = pendingSendId(send_txid);
    munit_assert(0 == walletReply(ElectrumMessageTypes::BROADCAST_TRANSACTION, 0, broadcast_id,
                                  bsx::hex_str(send_txid), send_txid));
    std::vector<bsx::WalletSend> sends;
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == module.loadWalletSends(sends, bsx::Coins::LTC));
        module.closeDB();
    }
    munit_assert_size(sends.size(), ==, 1);
    munit_assert(sends[0].m_txid == send_txid);
    munit_assert(sends[0].m_address == options.m_address);
    munit_assert_int64(sends[0].m_amount, ==, 30000);
    munit_assert_int64(sends[0].m_fee, ==, fee);
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_STATUS, 0, receive, "bb"));
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_HISTORY, 0, receive,
                                  historyOf({{paid.m_txid, paid.m_height}, {send_txid, 0}})));
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_TX, 0,
                                  account->txsWanted().at(send_txid).m_watched_id,
                                  bsx::hex_str(sent), send_txid));
    munit_assert(ltcHolds().empty());
    munit_assert((walletBalance() == std::array<int64_t, 3>{30000, 0, 60000 - 30000 - fee}));

    // The unconfirmed change is spendable; the whole balance, and the fee taken from the amount
    bsx::WalletSendOptions all = dry;
    all.m_spend_all = true;
    munit_assert(0 == module.sendFromWallet(jr, all));
    munit_assert(jr["change"] == "0.00000000");
    bsx::WalletSendOptions subtract = dry;
    subtract.m_amount = 20000;
    subtract.m_subtract_fee = true;
    munit_assert(0 == module.sendFromWallet(jr, subtract));
    munit_assert(jr["change"] == ci->formatAmount(60000 - 30000 - fee - 20000));

    // With no server to take it, nothing is held
    options.m_amount = 10000;
    client->m_active = false;
    client_b->m_active = false;
    munit_assert(0 != module.sendFromWallet(jr, options));
    munit_assert(jr["error"] == "No LTC server to send it to");
    munit_assert(ltcHolds().empty());
    client->m_active = true;
    client_b->m_active = true;

    // Refused by every server it went to: the holds go and the app is told
    module.m_notified.clear();
    munit_assert(0 == module.sendFromWallet(jr, options));
    std::vector<unsigned char> refused_txid;
    munit_assert(0 == bsx::decode_hex(refused_txid, jr["txid"].get<std::string>()));
    munit_assert_size(ltcHolds().size(), ==, 1);
    auto refusal = std::make_shared<bsx::ElectrumResponse>();
    refusal->m_coin_type = bsx::Coins::LTC;
    refusal->m_client_id = 0;
    refusal->m_request.m_message_type = ElectrumMessageTypes::BROADCAST_TRANSACTION;
    refusal->m_request.m_watched_id = pendingSendId(refused_txid);
    refusal->m_request.m_txid = refused_txid;
    refusal->m_jdata = {{"error", {{"message", "insufficient fee"}}}};
    munit_assert(0 == module.processElectrumResponse(refusal));
    munit_assert_size(ltcHolds().size(), ==, 1);
    munit_assert(module.m_notified.empty());
    refusal->m_client_id = 1;
    munit_assert(0 != module.processElectrumResponse(refusal));
    munit_assert(ltcHolds().empty());
    munit_assert_size(module.m_notified.size(), ==, 1);
    munit_assert(module.m_notified[0].first == "error");

    // What the address receives, from the largest output with the fee taken off, then all the rest
    const auto destValue = [&](const std::vector<unsigned char> &tx_data) {
        auto decoded = ci->getTransaction();
        munit_assert(decoded->from_bytes(tx_data.data(), tx_data.size()) > 0);
        for (const auto &out : decoded->m_vout) {
            if (*out->script() == foreign_script) {
                return std::make_pair(out->value(), decoded->m_vin.size());
            }
        }
        munit_error("nothing paid to the address");
        return std::make_pair(int64_t{0}, size_t{0});
    };
    subtract.m_dry_run = false;
    munit_assert(0 == module.sendFromWallet(jr, subtract));
    int64_t subtract_fee{0};
    munit_assert(0 == ci->amountFromString(subtract_fee, jr["fee"].get<std::string>()));
    munit_assert(jr["amount"] == ci->formatAmount(20000 - subtract_fee));
    munit_assert((destValue(broadcastSent(server, *ci, jr["txid"].get<std::string>())) ==
                  std::make_pair(20000 - subtract_fee, size_t{1})));
    std::vector<unsigned char> subtract_txid;
    munit_assert(0 == bsx::decode_hex(subtract_txid, jr["txid"].get<std::string>()));
    auto known = std::make_shared<bsx::ElectrumResponse>(*refusal);
    known->m_client_id = 0;
    known->m_request.m_watched_id = pendingSendId(subtract_txid);
    known->m_request.m_txid = subtract_txid;
    known->m_jdata = {{"error", {{"message", "txn-already-in-mempool"}}}};
    munit_assert(0 == module.processElectrumResponse(known));
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == module.loadWalletSends(sends, bsx::Coins::LTC));
        module.closeDB();
    }
    munit_assert_size(sends.size(), ==, 2);
    munit_assert(sends[1].m_txid == subtract_txid);
    all.m_dry_run = false;
    munit_assert(0 == module.sendFromWallet(jr, all));
    int64_t all_fee{0};
    munit_assert(0 == ci->amountFromString(all_fee, jr["fee"].get<std::string>()));
    munit_assert(jr["amount"] == ci->formatAmount(30000 - all_fee));
    munit_assert((destValue(broadcastSent(server, *ci, jr["txid"].get<std::string>())) ==
                  std::make_pair(30000 - all_fee, size_t{2})));
    client->stop();
    client_b->stop();
    server.stop();
    server_b.stop();
    return MUNIT_OK;
}

MunitResult test_wallet_account_receive_history(const MunitParameter params[], void *data)
{
    using bsx::ElectrumMessageTypes;
    bsx::ExtKey main_key(module);
    std::vector<unsigned char> seed = test_seed();
    munit_assert(0 == main_key.setSeed(seed.data(), seed.size()));
    unsigned char serialised[bsx::ExtKey::SERIALISED_SIZE];
    munit_assert(0 == main_key.encodeV(serialised));
    munit_assert(0 == module.setMainExtkey(serialised));
    munit_assert(0 == module.addWallet(bsx::Coins::LTC, bsx::WalletTypes::ACCOUNT));
    auto account = std::dynamic_pointer_cast<bsx::AccountWallet>(module.wallet(bsx::Coins::LTC));
    munit_assert(account != nullptr);
    account->setGapLimit(1);
    mock::EchoServer server(/* echo */ false);
    munit_assert(server.start("15153"));
    auto ci = module.ci(bsx::Coins::LTC);
    auto client = std::make_shared<bsx::ElectrumClient>(module.m_time);
    munit_assert(0 == client->initialise("tcp://127.0.0.1:15153", ci.get(), 1, 0));
    ci->addElectrumServer(client);
    munit_assert(0 == client->start(module.getTime()));
    mineBlock();
    const int64_t now = module.getTime();
    munit_assert(0 == checkAccounts(now));
    const auto idOf = [&](int chain, uint32_t index) {
        for (const auto &[watched_id, watched] : account->watched()) {
            if (watched.m_chain == chain && watched.m_index == index) {
                return watched_id;
            }
        }
        munit_errorf("chain %d index %u is not watched", chain, index);
        return int64_t{0};
    };
    const auto addressOf = [&](int chain, uint32_t index) {
        std::vector<unsigned char> script, key_id;
        munit_assert(
            0 ==
            ci->getPubkeyHash(
                key_id,
                mainKeyPubkey(main_key, chain == 0 ? "84h/10002h/0h/0/" + std::to_string(index)
                                                   : "84h/10002h/0h/1/" + std::to_string(index))));
        munit_assert(0 == ci->getScriptForPubkeyHash(script, key_id));
        std::string address;
        munit_assert(0 == ci->getAddressForScript(address, script));
        return address;
    };
    const auto receive = [&](bool new_address) {
        nlohmann::json jr;
        munit_assert(0 == module.getReceiveAddress(jr, bsx::Coins::LTC, new_address));
        return jr["address"].get<std::string>();
    };
    const auto history = [&]() {
        nlohmann::json jr;
        munit_assert(0 == module.getWalletHistory(jr, bsx::Coins::LTC));
        return jr["transactions"];
    };

    // The first unpaid address until it's paid; a new one on request
    munit_assert(receive(false) == addressOf(0, 0));
    munit_assert(receive(false) == addressOf(0, 0));
    munit_assert(receive(true) == addressOf(0, 1));
    munit_assert(receive(false) == addressOf(0, 0));
    munit_assert(history().empty());

    const nlohmann::json path = {{"pos", 0}, {"merkle", nlohmann::json::array()}};
    const int64_t first = idOf(0, 0);
    const Payment paid = payment(account->watched().at(first).m_script, {40000});
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_STATUS, 0, first, "aa"));
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_HISTORY, 0, first,
                                  historyOf({{paid.m_txid, paid.m_height}})));
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_TX, 0,
                                  account->txsWanted().at(paid.m_txid).m_watched_id,
                                  bsx::hex_str(paid.m_tx), paid.m_txid));
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_PROOF, 0,
                                  account->proofsWanted().at(paid.m_txid).m_watched_id, path,
                                  paid.m_txid, paid.m_height));
    munit_assert(receive(false) == addressOf(0, 1));
    munit_assert(history() == nlohmann::json::array({{{"txid", bsx::hex_str(paid.m_txid)},
                                                      {"amount", "0.00040000"},
                                                      {"height", paid.m_height}}}));

    // A send: pending first, the whole outflow, with its address and fee
    ci->m_est_fee_rate = 10000;
    bsx::WalletSendOptions options;
    options.m_coin = bsx::Coins::LTC;
    std::vector<unsigned char> foreign_program(20, 0x66);
    munit_assert(0 == ci->encodeSegwitAddress(options.m_address, 0, foreign_program));
    options.m_amount = 15000;
    nlohmann::json jr;
    munit_assert(0 == module.sendFromWallet(jr, options));
    std::vector<unsigned char> send_txid;
    munit_assert(0 == bsx::decode_hex(send_txid, jr["txid"].get<std::string>()));
    const std::string fee = jr["fee"].get<std::string>();
    int64_t fee_value{0};
    munit_assert(0 == ci->amountFromString(fee_value, fee));
    munit_assert(0 == walletReply(ElectrumMessageTypes::BROADCAST_TRANSACTION, 0,
                                  pendingSendId(send_txid), bsx::hex_str(send_txid), send_txid));
    const std::vector<unsigned char> sent =
        broadcastSent(server, *ci, jr["txid"].get<std::string>());
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_STATUS, 0, first, "bb"));
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_HISTORY, 0, first,
                                  historyOf({{paid.m_txid, paid.m_height}, {send_txid, 0}})));
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_TX, 0,
                                  account->txsWanted().at(send_txid).m_watched_id,
                                  bsx::hex_str(sent), send_txid));
    auto entries = history();
    munit_assert_size(entries.size(), ==, 2);
    munit_assert(entries[0]["txid"] == bsx::hex_str(send_txid));
    munit_assert(entries[0]["amount"] == ci->formatAmount(-(15000 + fee_value)));
    munit_assert(entries[0]["height"] == 0);
    munit_assert(entries[0]["address"] == options.m_address);
    munit_assert(entries[0]["fee"] == fee);
    munit_assert(entries[1]["txid"] == bsx::hex_str(paid.m_txid));

    // Its height once its change is proven in a block
    const int send_height = mineBlock(send_txid)->m_height;
    const int64_t change = idOf(1, 0);
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_STATUS, 0, change, "c1"));
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_HISTORY, 0, change,
                                  historyOf({{send_txid, send_height}})));
    munit_assert(history()[0]["height"] == 0);
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_PROOF, 0,
                                  account->proofsWanted().at(send_txid).m_watched_id, path,
                                  send_txid, send_height));
    munit_assert(history()[0]["height"] == send_height);

    // A send with no output of ours takes the height the server's history gives it
    bsx::WalletSendOptions all = options;
    all.m_spend_all = true;
    munit_assert(0 == module.sendFromWallet(jr, all));
    std::vector<unsigned char> all_txid;
    munit_assert(0 == bsx::decode_hex(all_txid, jr["txid"].get<std::string>()));
    munit_assert(0 == walletReply(ElectrumMessageTypes::BROADCAST_TRANSACTION, 0,
                                  pendingSendId(all_txid), bsx::hex_str(all_txid), all_txid));
    const std::vector<unsigned char> all_sent =
        broadcastSent(server, *ci, jr["txid"].get<std::string>());
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_STATUS, 0, change, "cc"));
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_HISTORY, 0, change,
                                  historyOf({{send_txid, send_height}, {all_txid, 0}})));
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_TX, 0,
                                  account->txsWanted().at(all_txid).m_watched_id,
                                  bsx::hex_str(all_sent), all_txid));
    munit_assert(history()[0]["txid"] == bsx::hex_str(all_txid));
    munit_assert(history()[0]["height"] == 0);
    munit_assert(0 ==
                 walletReply(ElectrumMessageTypes::WALLET_HISTORY, 0, change,
                             historyOf({{send_txid, send_height}, {all_txid, send_height + 1}})));
    entries = history();
    munit_assert(entries[0]["txid"] == bsx::hex_str(all_txid));
    munit_assert(entries[0]["height"] == send_height + 1);
    munit_assert(entries[1]["txid"] == bsx::hex_str(send_txid));
    munit_assert(entries[2]["txid"] == bsx::hex_str(paid.m_txid));
    client->stop();
    server.stop();
    return MUNIT_OK;
}

static int txReply(const std::vector<unsigned char> &deposit_id, const Payment &paid)
{
    return depositReply(deposit_id, bsx::ElectrumMessageTypes::DEPOSIT_TX, bsx::hex_str(paid.m_tx),
                        paid.m_txid);
}

static int proofReply(const std::vector<unsigned char> &deposit_id,
                      const std::vector<unsigned char> &txid, int height)
{
    const nlohmann::json proof = {
        {"block_height", height}, {"merkle", nlohmann::json::array()}, {"pos", 0}};
    return depositReply(deposit_id, bsx::ElectrumMessageTypes::DEPOSIT_PROOF, proof, txid, height);
}

static void reveal(const std::vector<unsigned char> &deposit_id, const Payment &paid)
{
    munit_assert(0 == txReply(deposit_id, paid));
    if (paid.m_height > 0) {
        munit_assert(0 == proofReply(deposit_id, paid.m_txid, paid.m_height));
    }
}

static bsx::DepositInfo loadDeposit(const std::vector<unsigned char> &deposit_id)
{
    std::vector<bsx::DepositInfo> deposits;
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    munit_assert(0 == module.openDB());
    munit_assert(0 == module.loadDeposits(deposits, {bsx::FilterData("deposit_id", deposit_id)}));
    munit_assert(0 == module.closeDB());
    munit_assert_size(deposits.size(), ==, 1);
    return deposits[0];
}

static nlohmann::json listedDeposit(const std::vector<unsigned char> &deposit_id)
{
    nlohmann::json jr;
    munit_assert(0 == module.listDeposits(jr));
    for (const auto &jd : jr["deposits"]) {
        if (jd["deposit_id"] == bsx::hex_str(deposit_id)) {
            return jd;
        }
    }
    munit_error("deposit not listed");
    return {};
}

static bool activeSwaps()
{
    bool active{false};
    munit_assert(0 == module.hasActiveSwaps(active));
    return active;
}

static void storeFeeRule(int coin, const std::string &address)
{
    bsx::npb::FeeSpec fee;
    fee.coin = coin;
    fee.bps = 50;
    fee.desc = "test";
    fee.address = address;
    bsx::npb::FeeRule rule;
    rule.coin_a = coin;
    rule.payer = {bsx::npb::FEE_PARTY_APP};
    rule.fees = {fee};
    bsx::npb::ServerSettings settings;
    munit_assert(0 == bsx::npb::ServerSettings::packFeeRules(settings.fee_rules, {rule}));
    std::vector<unsigned char> bytes;
    settings.to_bytes(bytes);
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    munit_assert(0 == module.openDB());
    munit_assert(0 == module.storeServerSettings(bytes));
    munit_assert(0 == module.closeDB());
}

static bsx::DepositOptions setupDeposits()
{
    munit_assert(0 == module.addCi(bsx::Coins::BTC));
    munit_assert(0 == module.addWallet(bsx::Coins::LTC, bsx::WalletTypes::NATIVE));
    munit_assert(0 == module.wallet(bsx::Coins::LTC)->setAccountKey(test_account()));
    auto ci = module.ci(bsx::Coins::LTC);
    ci->m_est_fee_rate = 1000;

    std::string fee_address;
    munit_assert(0 ==
                 ci->encodeSegwitAddress(fee_address, 0, std::vector<unsigned char>(20, 0x11)));
    storeFeeRule(bsx::Coins::LTC, fee_address);

    bsx::DepositOptions options;
    options.m_coin_from = bsx::Coins::LTC;
    options.m_amount_from = 1000000;
    options.m_coin_to = bsx::Coins::BTC;
    options.m_min_amount_to = 5000;
    munit_assert(0 == ci->encodeSegwitAddress(options.m_refund_address, 0,
                                              std::vector<unsigned char>(20, 0x22)));
    munit_assert(0 == module.ci(bsx::Coins::BTC)
                          ->encodeSegwitAddress(options.m_address_to, 0,
                                                std::vector<unsigned char>(20, 0x33)));
    return options;
}

static int createDeposit(std::vector<unsigned char> &deposit_id, const bsx::DepositOptions &opts)
{
    nlohmann::json jr;
    const int rv = module.createDeposit(jr, opts);
    if (rv == 0) {
        munit_assert(0 == bsx::decode_hex(deposit_id, jr["deposit_id"].get<std::string>()));
    }
    return rv;
}

static bsx::OfferData offerPaying(const std::vector<bsx::SwapFeeOutput> &fee_outputs, int lock,
                                  int coin)
{
    std::vector<bsx::npb::FeeOutput> offered;
    for (const auto &fee_output : fee_outputs) {
        bsx::npb::FeeOutput output;
        output.payer = bsx::npb::FEE_PARTY_APP;
        output.lock = lock;
        output.coin = coin;
        output.address = fee_output.m_address;
        output.amount = fee_output.m_value;
        output.desc = fee_output.m_desc;
        offered.push_back(output);
    }
    bsx::OfferData offer;
    munit_assert_int(0, ==, bsx::npb::packFeeOutputs(offer.m_fee_outputs, offered));
    return offer;
}

static int claimRecovered(const bsx::npb::SwapRequest &sr,
                          const std::vector<unsigned char> &request_id,
                          const std::vector<bsx::SwapInput> &inputs,
                          const std::vector<unsigned char> &script_to,
                          int64_t pay_in_height) NO_THREAD_SAFETY_ANALYSIS;

static int claimRecovered(const bsx::npb::SwapRequest &sr,
                          const std::vector<unsigned char> &request_id,
                          const std::vector<bsx::SwapInput> &inputs,
                          const std::vector<unsigned char> &script_to, int64_t pay_in_height)
{
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    munit_assert(0 == module.openDB());
    const int rv = module.claimRecoveredDeposit(sr, request_id, inputs, script_to, pay_in_height);
    munit_assert(0 == module.closeDB());
    return rv;
}

MunitResult test_wallet_claim_spent_deposit(const MunitParameter params[], void *data)
{
    munit_assert(0 == module.addWallet(bsx::Coins::LTC, bsx::WalletTypes::NATIVE));
    auto wallet = std::dynamic_pointer_cast<bsx::NativeWallet>(module.wallet(bsx::Coins::LTC));
    munit_assert(wallet != nullptr);
    munit_assert(0 == wallet->setAccountKey(test_account()));
    auto ci = module.ci(bsx::Coins::LTC);
    const int64_t now = module.getTime();
    const auto script_of = [&](uint32_t index) {
        std::vector<unsigned char> script;
        munit_assert(0 == wallet->getDepositScript(script, index));
        return script;
    };
    const auto deposit_id_of = [&](uint32_t index) {
        std::vector<unsigned char> deposit_id;
        munit_assert(0 == ci->getPubkeyHashFromScript(deposit_id, script_of(index)));
        return deposit_id;
    };
    munit_assert(0 == module.addCi(bsx::Coins::BTC));
    std::vector<unsigned char> script_to;
    munit_assert(0 ==
                 module.ci(bsx::Coins::BTC)
                     ->getScriptForPubkeyHash(script_to, std::vector<unsigned char>(20, 0x11)));
    bsx::npb::SwapRequest sr;
    sr.coin_type_from = bsx::Coins::LTC;
    sr.coin_type_to = bsx::Coins::BTC;
    sr.min_amount_to = 1000;
    const std::vector<unsigned char> request_id(28, 0x45);
    const auto claim = [&](uint32_t index, int64_t pay_in_height) {
        bsx::SwapInput input;
        input.m_output = ci->getOutput();
        input.m_output->setValue(100000);
        *input.m_output->script() = script_of(index);
        return claimRecovered(sr, request_id, {input}, script_to, pay_in_height);
    };

    munit_assert(0 == startScans());
    munit_assert(0 == checkScans(now));
    std::map<int64_t, uint32_t> pending;
    for (int pass = 0; pass < 10 && 0 == scanPending(pending); ++pass) {
        for (const auto &[watched_id, index] : pending) {
            munit_assert(0 == scanReply(watched_id, index, index == 4));
        }
        answerScanFetches(true);
        answerScanUnspent();
        munit_assert(0 == checkScans(now));
    }
    munit_assert_int(2, ==, scanPending(pending));
    munit_assert_size(depositRows(deposit_id_of(4)), ==, 0);

    // The swap's input spent index 4, which the scan found used and spent
    munit_assert_int(0, ==, claim(4, 150));
    const bsx::DepositInfo claimed = loadDeposit(deposit_id_of(4));
    munit_assert_int(claimed.m_state, ==, bsx::DepositStates::REQUESTED);
    munit_assert(claimed.m_request_id == request_id);
    munit_assert_int(claimed.m_coin_to, ==, bsx::Coins::BTC);
    munit_assert_int(claimed.m_created_height, ==, 150);

    munit_assert_int(0, ==, claim(40, 150));
    munit_assert_size(depositRows(deposit_id_of(40)), ==, 0);

    munit_assert_int(0, ==, module.rescanDepositChain(bsx::Coins::LTC));
    munit_assert_int(bsx::ReturnTypes::RETRY, ==, claim(41, 150));
    munit_assert_size(depositRows(deposit_id_of(41)), ==, 0);

    return MUNIT_OK;
}

MunitResult test_wallet_deposit_refund_address_open(const MunitParameter params[], void *data)
{
    auto ci = module.ci(bsx::Coins::LTC);
    munit_assert(ci != nullptr);
    const int64_t now = module.getTime();
    std::vector<unsigned char> refund_script;
    std::string refund;
    munit_assert(0 ==
                 ci->getScriptForPubkeyHash(refund_script, std::vector<unsigned char>(20, 0x11)));
    munit_assert(0 == ci->getAddressForScript(refund, refund_script));
    const auto add = [&](unsigned char marker, int state, int swap_state,
                         const std::string &referrer = "") {
        bsx::DepositInfo deposit;
        deposit.m_deposit_id.assign(20, marker);
        deposit.m_referrer = referrer;
        if (!referrer.empty()) {
            deposit.m_min_reputation = 65;
            deposit.m_min_lock_time = 7200;
        }
        munit_assert(0 == ci->getScriptForPubkeyHash(deposit.m_script, deposit.m_deposit_id));
        deposit.m_coin_type = bsx::Coins::LTC;
        deposit.m_state = state;
        deposit.m_created_at = now;
        deposit.m_expire_at = now + bsx::BSXModule::DEPOSIT_VALID_SECONDS;
        deposit.m_request_id.assign(28, marker);
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == module.saveDeposit(deposit));
        munit_assert(0 == module.updateDeposit(deposit));
        if (swap_state != 0) {
            bsx::SwapInfo swap_info;
            swap_info.m_swap_id.assign(28, marker ^ 0xff);
            swap_info.m_request_id = deposit.m_request_id;
            swap_info.m_coin_from = bsx::Coins::LTC;
            swap_info.m_coin_to = bsx::Coins::BTC;
            swap_info.m_state = swap_state;
            int64_t rowid;
            munit_assert(0 == module.saveSwapInfo(rowid, swap_info));
        }
        munit_assert(0 == module.closeDB());
        return deposit.m_deposit_id;
    };
    const auto running =
        add(0x31, bsx::DepositStates::SPENT, bsx::SwapStates::NOSCRIPT_COIN_LOCKED);
    const auto finished = add(0x32, bsx::DepositStates::SPENT, bsx::SwapStates::COMPLETED);
    const auto recovered = add(0x33, bsx::DepositStates::RECOVERED, 0);
    munit_assert(listedDeposit(running)["refund_address_open"] == true);
    munit_assert(listedDeposit(finished)["refund_address_open"] == false);
    munit_assert(listedDeposit(recovered)["refund_address_open"] == true);
    const auto referred = add(0x34, bsx::DepositStates::RECOVERED, 0, "alice");
    munit_assert(loadDeposit(referred).m_referrer == "alice");
    munit_assert(loadDeposit(running).m_referrer.empty());
    munit_assert_int(loadDeposit(referred).m_min_reputation, ==, 65);
    munit_assert_int(loadDeposit(referred).m_min_lock_time, ==, 7200);
    munit_assert_int(loadDeposit(running).m_min_reputation, ==, bsx::DEFAULT_MIN_REPUTATION);

    nlohmann::json jr;
    munit_assert_int(1, ==, module.setDepositRefundAddress(jr, finished, refund));
    munit_assert(jr["error"] == "The deposit is closed");
    jr = nlohmann::json::object();
    munit_assert_int(0, ==, module.setDepositRefundAddress(jr, running, refund));
    munit_assert(jr["refund_address"] == refund);
    munit_assert(jr["refund_address_open"] == false);
    munit_assert(listedDeposit(running)["refund_address_open"] == false);
    jr = nlohmann::json::object();
    munit_assert_int(1, ==, module.setDepositRefundAddress(jr, running, refund));
    munit_assert(jr["error"] == "The deposit already has a refund address");

    return MUNIT_OK;
}

MunitResult test_wallet_setup_fee_dust(const MunitParameter params[], void *data)
{
    const bsx::DepositOptions options = setupDeposits();
    bsx::SwapFeeOutput fee;
    munit_assert(0 ==
                 module.ci(bsx::Coins::LTC)
                     ->encodeSegwitAddress(fee.m_address, 0, std::vector<unsigned char>(20, 0x11)));
    auto snapshot = [&](bool participating, int64_t amount, int64_t fee_value) {
        bsx::SwapInfo swap_info;
        swap_info.m_participating = participating;
        swap_info.m_coin_from = participating ? bsx::Coins::BTC : bsx::Coins::LTC;
        swap_info.m_coin_to = participating ? bsx::Coins::LTC : bsx::Coins::BTC;
        swap_info.m_amount_from = participating ? options.m_amount_from : amount;
        swap_info.m_amount_to = participating ? amount : options.m_amount_from;
        std::vector<bsx::SwapFeeOutput> fees;
        if (fee_value > 0) {
            fee.m_value = fee_value;
            fees.push_back(fee);
        }
        const bsx::OfferData offer = offerPaying(
            fees, participating ? bsx::npb::FEE_LOCK_B : bsx::npb::FEE_LOCK_A, bsx::Coins::LTC);
        std::string str_error;
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        const int rv = module.snapshotSwapFees(swap_info, offer, str_error);
        munit_assert(0 == module.closeDB());
        munit_assert(rv != 0 || fee_value == 0 || !swap_info.m_fee_outputs.empty());
        return rv;
    };
    for (bool participating : {false, true}) {
        munit_assert_int(2, ==, snapshot(participating, 1000000, 2939));
        munit_assert_int(0, ==, snapshot(participating, 1000000, 2940));
        munit_assert_int(2, ==, snapshot(participating, 3299, 0));
        munit_assert_int(0, ==, snapshot(participating, 3300, 0));
    }
    return MUNIT_OK;
}

MunitResult test_wallet_deposit_watch(const MunitParameter params[], void *data)
{
    const bsx::DepositOptions options = setupDeposits();
    auto ci = module.ci(bsx::Coins::LTC);
    auto create = [&](std::vector<unsigned char> &deposit_id, const bsx::DepositOptions &opts) {
        return createDeposit(deposit_id, opts);
    };

    std::vector<unsigned char> expiring, refused;
    bsx::DepositOptions taproot_refund = options;
    munit_assert(0 == ci->encodeSegwitAddress(taproot_refund.m_refund_address, 1,
                                              std::vector<unsigned char>(32, 0x22)));
    munit_assert(0 != create(refused, taproot_refund));
    bsx::DepositOptions dust = options;
    dust.m_amount_from = ci->dustThreshold();
    munit_assert(0 != create(refused, dust));
    const int64_t max_fee_bps = module.m_settings.m_max_fee_bps;
    module.m_settings.m_max_fee_bps = 49;
    nlohmann::json jcapped;
    munit_assert(0 != module.createDeposit(jcapped, options));
    munit_assert(jcapped["error"].get<std::string>().find("exceed the limit") != std::string::npos);
    module.m_settings.m_max_fee_bps = max_fee_bps;
    bsx::DepositOptions small = options;
    small.m_amount_from = 100000;
    nlohmann::json jsmall;
    munit_assert(0 != module.createDeposit(jsmall, small));
    munit_assert(jsmall["error"].get<std::string>().find("send at least") != std::string::npos);
    bsx::DepositOptions bad_referrer = options;
    bad_referrer.m_referrer = "a b";
    nlohmann::json jreferrer;
    munit_assert(0 != module.createDeposit(jreferrer, bad_referrer));
    munit_assert(jreferrer["error"] == "Invalid referrer");
    bsx::DepositOptions bad_limits = options;
    bad_limits.m_min_reputation = 101;
    nlohmann::json jlimits;
    munit_assert(0 != module.createDeposit(jlimits, bad_limits));
    munit_assert(jlimits["error"] == "Invalid min_reputation or min_lock_time");

    munit_assert(!activeSwaps());
    bsx::DepositOptions limited = options;
    limited.m_min_reputation = 65;
    limited.m_min_lock_time = 7200;
    munit_assert(0 == create(expiring, limited));
    munit_assert_int(loadDeposit(expiring).m_min_reputation, ==, 65);
    munit_assert_int(loadDeposit(expiring).m_min_lock_time, ==, 7200);
    nlohmann::json jf;
    munit_assert(0 == module.getSwapFundingOutputs(jf, bsx::Coins::LTC, options.m_coin_to,
                                                   options.m_amount_from));
    int64_t funding_total{0};
    for (const auto &output : jf["outputs"]) {
        funding_total += output["value"].get<int64_t>();
    }
    munit_assert(funding_total > options.m_amount_from);
    const int64_t lock_fee = loadDeposit(expiring).m_amount_due - funding_total;
    munit_assert(lock_fee > 100 && lock_fee < 200);
    munit_assert(activeSwaps());

    munit_assert(0 == unspentReply(expiring, nlohmann::json::array()));
    munit_assert_int(loadDeposit(expiring).m_state, ==, bsx::DepositStates::WAITING);
    munit_assert(listedDeposit(expiring)["payable"].get<bool>());
    module.m_time->m_offset += bsx::BSXModule::DEPOSIT_VALID_SECONDS;
    munit_assert(!listedDeposit(expiring)["payable"].get<bool>());
    munit_assert(0 == unspentReply(expiring, nlohmann::json::array()));
    munit_assert_int(loadDeposit(expiring).m_state, ==, bsx::DepositStates::EXPIRED);
    int64_t watched_id{0};
    munit_assert_int(0, ==, watchIdOf(watched_id, expiring));
    munit_assert(!activeSwaps());
    module.m_time->m_offset += bsx::BSXModule::DEPOSIT_LATE_SECONDS;
    munit_assert(0 == unspentReply(expiring, nlohmann::json::array()));
    munit_assert_int(2, ==, watchIdOf(watched_id, expiring));
    module.m_time->m_offset -=
        bsx::BSXModule::DEPOSIT_VALID_SECONDS + bsx::BSXModule::DEPOSIT_LATE_SECONDS;

    std::vector<unsigned char> paid;
    munit_assert(0 == create(paid, options));
    const std::vector<unsigned char> script = loadDeposit(paid).m_script;
    const int64_t due = loadDeposit(paid).m_amount_due;
    const int64_t half = due / 2;
    const Payment seen = payment(script, {1000}, false), first = payment(script, {half}),
                  later = payment(script, {1000}, false), second = payment(script, {due - half});
    const std::vector<std::tuple<nlohmann::json, std::vector<Payment>, int>> replies = {
        {nlohmann::json::array({listed(seen)}), {seen}, bsx::DepositStates::SEEN},
        {nlohmann::json::array({listed(first)}), {first}, bsx::DepositStates::SHORT},
        {nlohmann::json::array({listed(first), listed(later, 0, -1)}),
         {later},
         bsx::DepositStates::SEEN},
        {nlohmann::json::array({listed(first), listed(second)}),
         {second},
         bsx::DepositStates::RECEIVED},
        {nlohmann::json::array(), {}, bsx::DepositStates::RECEIVED},
    };
    int before = bsx::DepositStates::WAITING;
    for (const auto &[unspent, revealed, state] : replies) {
        munit_assert(0 == unspentReply(paid, unspent));
        munit_assert_int(loadDeposit(paid).m_state, ==, revealed.empty() ? state : before);
        for (const auto &paid_in : revealed) {
            reveal(paid, paid_in);
        }
        munit_assert_int(loadDeposit(paid).m_state, ==, state);
        before = state;
    }
    munit_assert_int64(loadDeposit(paid).m_received, ==, due);
    module.m_time->m_offset += bsx::BSXModule::DEPOSIT_VALID_SECONDS;
    munit_assert(0 == unspentReply(paid, nlohmann::json::array()));
    munit_assert_int(loadDeposit(paid).m_state, ==, bsx::DepositStates::RECEIVED);
    module.m_time->m_offset -= bsx::BSXModule::DEPOSIT_VALID_SECONDS;
    munit_assert(activeSwaps());

    munit_assert(0 == module.rescanDepositChain(bsx::Coins::LTC));
    munit_assert_int(2, ==, module.rescanDepositChain(bsx::Coins::LTC));
    std::vector<unsigned char> busy;
    munit_assert(0 != create(busy, options));

    return MUNIT_OK;
}

MunitResult test_wallet_deposit_checked(const MunitParameter params[], void *data)
{
    const bsx::DepositOptions options = setupDeposits();
    std::vector<unsigned char> deposit_id;
    munit_assert(0 == createDeposit(deposit_id, options));
    const std::vector<unsigned char> script = loadDeposit(deposit_id).m_script;
    const int64_t due = loadDeposit(deposit_id).m_amount_due;
    auto state = [&]() { return loadDeposit(deposit_id).m_state; };

    const Payment half = payment(script, {due / 2});
    munit_assert(0 ==
                 unspentReply(deposit_id, nlohmann::json::array({listed(half), listed(half)})));
    munit_assert(0 == txReply(deposit_id, half));
    munit_assert_int(state(), ==, bsx::DepositStates::WAITING);
    munit_assert(0 == proofReply(deposit_id, half.m_txid, half.m_height));
    munit_assert_int(state(), ==, bsx::DepositStates::SHORT);
    munit_assert_int64(loadDeposit(deposit_id).m_received, ==, due / 2);

    const Payment real = payment(script, {due}), elsewhere = payment({0x51}, {due}),
                  small = payment(script, {1000}, false);
    Payment phantom = real;
    phantom.m_txid.assign(32, 0x5a);
    const nlohmann::json lies =
        nlohmann::json::array({listed(half), listed(phantom, 0, real.m_height, due),
                               listed(elsewhere, 0, -2, due), listed(small, 0, -1, due)});
    munit_assert(0 == unspentReply(deposit_id, lies));
    munit_assert(0 == depositReply(deposit_id, bsx::ElectrumMessageTypes::DEPOSIT_TX,
                                   bsx::hex_str(real.m_tx), phantom.m_txid));
    reveal(deposit_id, elsewhere);
    munit_assert_int(state(), ==, bsx::DepositStates::SHORT);
    reveal(deposit_id, small);
    munit_assert_int(state(), ==, bsx::DepositStates::SEEN);
    munit_assert_int64(loadDeposit(deposit_id).m_received, ==, due / 2);
    const auto ci_ltc = module.ci(bsx::Coins::LTC);
    const nlohmann::json seen_payments =
        nlohmann::json::array({{{"txid", bsx::hex_str(half.m_txid)},
                                {"vout", 0},
                                {"amount", ci_ltc->formatAmount(due / 2)},
                                {"height", half.m_height}},
                               {{"txid", bsx::hex_str(small.m_txid)},
                                {"vout", 0},
                                {"amount", ci_ltc->formatAmount(1000)},
                                {"height", 0}}});
    munit_assert(listedDeposit(deposit_id)["payments"] == seen_payments);

    const nlohmann::json without_small = nlohmann::json::array(
        {listed(half), listed(phantom, 0, real.m_height, due), listed(elsewhere, 0, -2, due)});
    munit_assert(0 == unspentReply(deposit_id, without_small));
    munit_assert_int(state(), ==, bsx::DepositStates::SHORT);
    munit_assert(0 == unspentReply(deposit_id, lies));
    reveal(deposit_id, small);
    munit_assert_int(state(), ==, bsx::DepositStates::SEEN);
    module.m_time->m_offset += bsx::BSXModule::DEPOSIT_RECHECK_SECONDS;
    munit_assert(0 == unspentReply(deposit_id, without_small));
    munit_assert_int(state(), ==, bsx::DepositStates::SEEN);
    munit_assert(0 == depositReply(deposit_id, bsx::ElectrumMessageTypes::DEPOSIT_TX,
                                   bsx::hex_str(real.m_tx), phantom.m_txid));
    munit_assert_int(state(), ==, bsx::DepositStates::SHORT);
    module.m_time->m_offset -= bsx::BSXModule::DEPOSIT_RECHECK_SECONDS;

    const Payment rest = payment(script, {due - due / 2}, false);
    const int empty_height = mineBlock()->m_height;
    munit_assert(0 == unspentReply(deposit_id, nlohmann::json::array(
                                                   {listed(half), listed(rest, 0, empty_height)})));
    reveal(deposit_id, rest);
    munit_assert_int(state(), ==, bsx::DepositStates::SHORT);
    munit_assert(0 == proofReply(deposit_id, rest.m_txid, empty_height));
    munit_assert_int(state(), ==, bsx::DepositStates::SEEN);

    auto ci = module.ci(bsx::Coins::LTC);
    bsx::BlockIndex *fork_point = ci->getBlockIndexAtHeight(ci->getChainHeight());
    const Payment mined_rest = payment(script, {due - due / 2});
    munit_assert(
        0 == unspentReply(deposit_id, nlohmann::json::array({listed(half), listed(mined_rest)})));
    reveal(deposit_id, mined_rest);
    munit_assert_int(state(), ==, bsx::DepositStates::RECEIVED);
    mineBlock({}, mineBlock({}, fork_point));
    munit_assert(ci->getBlockIndexAtHeight(mined_rest.m_height)->getMerkleRoot()[0] == 0);
    munit_assert(0 == unspentReply(deposit_id, nlohmann::json::array(
                                                   {listed(half), listed(mined_rest, 0, 0)})));
    munit_assert_int(state(), ==, bsx::DepositStates::SEEN);

    return MUNIT_OK;
}

MunitResult test_wallet_spend_all_amount(const MunitParameter params[], void *data)
{
    std::vector<bsx::SwapFeeOutput> fee_outputs(2);
    fee_outputs[0].m_bps = 50;
    fee_outputs[1].m_bps = 25;
    auto spent = [&](int64_t amount, int64_t lock_fee) {
        int64_t sum = amount + lock_fee;
        for (const auto &fee_output : fee_outputs) {
            sum += amount * fee_output.m_bps / 10000;
        }
        return sum;
    };
    for (int64_t total :
         {99999LL, 1000000LL, 1000153LL, 12345678LL, 1000000000000000LL, 90000000000000000LL}) {
        for (int64_t lock_fee : {0, 153, 1000}) {
            const int64_t amount = bsx::BSXModule::spendAllAmount(total, lock_fee, fee_outputs);
            munit_assert(spent(amount, lock_fee) <= total);
            munit_assert(spent(amount + 1, lock_fee) > total);
        }
    }
    munit_assert_int64(bsx::BSXModule::spendAllAmount(100, 1000, fee_outputs), ==, 0);

    return MUNIT_OK;
}

static void storeDeposit(const bsx::DepositInfo &deposit)
{
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    munit_assert(0 == module.openDB());
    munit_assert(0 == module.updateDeposit(deposit));
    munit_assert(0 == module.closeDB());
}

static void saveRequest(const bsx::RequestId &request_id, int state,
                        const std::vector<bsx::SwapInput> &inputs, int64_t spend_all_fee_rate)
{
    std::vector<unsigned char> id(request_id);
    bsx::db::SwapRequestData data;
    data.m_protocol_version = 1;
    data.m_created_at = module.getTime();
    data.m_state = state;
    data.m_request_id = id.data();
    bsx::npb::SwapRequest sr;
    sr.coin_type_from = bsx::Coins::LTC;
    sr.coin_type_to = bsx::Coins::BTC;
    sr.amount_from = 1;
    sr.min_amount_to = 1;
    sr.expire_at = module.getTime() + 600;
    sr.spend_all = spend_all_fee_rate > 0;
    sr.fee_rate_from = spend_all_fee_rate;
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    munit_assert(0 == module.openDB());
    int64_t rowid{0};
    munit_assert(0 == module.saveSwapRequest(rowid, data, sr, inputs));
    munit_assert(0 == module.closeDB());
}

MunitResult test_wallet_account_pays_deposit(const MunitParameter params[],
                                             void *data) NO_THREAD_SAFETY_ANALYSIS
{
    using bsx::ElectrumMessageTypes;
    bsx::ExtKey main_key(module);
    std::vector<unsigned char> seed = test_seed();
    munit_assert(0 == main_key.setSeed(seed.data(), seed.size()));
    unsigned char serialised[bsx::ExtKey::SERIALISED_SIZE];
    munit_assert(0 == main_key.encodeV(serialised));
    munit_assert(0 == module.setMainExtkey(serialised));
    munit_assert(0 == module.addCi(bsx::Coins::BTC));
    munit_assert(0 == module.addWallet(bsx::Coins::LTC, bsx::WalletTypes::ACCOUNT));
    auto account = std::dynamic_pointer_cast<bsx::AccountWallet>(module.wallet(bsx::Coins::LTC));
    munit_assert(account != nullptr);
    account->setGapLimit(1);
    mock::EchoServer server(/* echo */ false);
    munit_assert(server.start("15154"));
    auto ci = module.ci(bsx::Coins::LTC);
    auto client = std::make_shared<bsx::ElectrumClient>(module.m_time);
    munit_assert(0 == client->initialise("tcp://127.0.0.1:15154", ci.get(), 1, 0));
    ci->addElectrumServer(client);
    munit_assert(0 == client->start(module.getTime()));
    mineBlock();
    munit_assert(0 == checkAccounts(module.getTime()));
    int64_t receive{-1};
    for (const auto &[watched_id, watched] : account->watched()) {
        munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_STATUS, 0, watched_id, nullptr));
        if (watched.m_chain == 0 && watched.m_index == 0) {
            receive = watched_id;
        }
    }
    const Payment paid = payment(account->watched().at(receive).m_script, {3000000});
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_STATUS, 0, receive, "aa"));
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_HISTORY, 0, receive,
                                  historyOf({{paid.m_txid, paid.m_height}})));
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_TX, 0,
                                  account->txsWanted().at(paid.m_txid).m_watched_id,
                                  bsx::hex_str(paid.m_tx), paid.m_txid));
    const nlohmann::json path = {{"pos", 0}, {"merkle", nlohmann::json::array()}};
    munit_assert(0 == walletReply(ElectrumMessageTypes::WALLET_PROOF, 0,
                                  account->proofsWanted().at(paid.m_txid).m_watched_id, path,
                                  paid.m_txid, paid.m_height));

    ci->m_est_fee_rate = 1000;
    std::string fee_address;
    munit_assert(0 ==
                 ci->encodeSegwitAddress(fee_address, 0, std::vector<unsigned char>(20, 0x11)));
    storeFeeRule(bsx::Coins::LTC, fee_address);
    bsx::DepositOptions options;
    options.m_coin_from = bsx::Coins::LTC;
    options.m_amount_from = 1000000;
    options.m_coin_to = bsx::Coins::BTC;
    options.m_min_amount_to = 5000;
    munit_assert(0 == ci->encodeSegwitAddress(options.m_refund_address, 0,
                                              std::vector<unsigned char>(20, 0x22)));
    munit_assert(0 == module.ci(bsx::Coins::BTC)
                          ->encodeSegwitAddress(options.m_address_to, 0,
                                                std::vector<unsigned char>(20, 0x33)));
    std::vector<unsigned char> deposit_id, other_id, idle_id;
    munit_assert(0 == createDeposit(deposit_id, options));
    munit_assert(0 == createDeposit(other_id, options));
    munit_assert(0 == createDeposit(idle_id, options));

    nlohmann::json jr;
    munit_assert(0 != module.payDepositFromWallet(jr, std::vector<unsigned char>(28, 0x01), true));
    munit_assert(0 == unspentReply(deposit_id, nlohmann::json::array()));
    const bsx::DepositInfo deposit = loadDeposit(deposit_id);
    munit_assert(0 == module.payDepositFromWallet(jr, deposit_id, true));
    munit_assert(jr["amount"] == ci->formatAmount(deposit.m_amount_due));
    std::string deposit_address;
    munit_assert(0 == ci->getAddressForScript(deposit_address, deposit.m_script));
    munit_assert(jr["address"] == deposit_address);
    bool wallet_paid{true};
    munit_assert(0 == module.depositWalletPaid(wallet_paid, deposit_id));
    munit_assert(!wallet_paid);

    // Exactly what the pay-in is due, to its own script
    munit_assert(0 == module.payDepositFromWallet(jr, deposit_id, false));
    const std::vector<unsigned char> sent =
        broadcastSent(server, *ci, jr["txid"].get<std::string>());
    auto tx = ci->getTransaction();
    munit_assert(tx->from_bytes(sent.data(), sent.size()) > 0);
    int64_t to_deposit{0};
    for (const auto &out : tx->m_vout) {
        to_deposit += *out->script() == deposit.m_script ? out->value() : 0;
    }
    munit_assert_int64(to_deposit, ==, deposit.m_amount_due);

    // Refused again while the broadcast is pending, before the pay-in's watch has seen it
    munit_assert(0 == module.depositWalletPaid(wallet_paid, deposit_id));
    munit_assert(wallet_paid);
    munit_assert(0 != module.payDepositFromWallet(jr, deposit_id, true));
    munit_assert(jr["error"] == "The wallet has already paid this pay-in");

    // A stored send counts as well
    munit_assert(0 == unspentReply(other_id, nlohmann::json::array()));
    std::string other_address;
    munit_assert(0 == ci->getAddressForScript(other_address, loadDeposit(other_id).m_script));
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 ==
                     module.saveWalletSend({bsx::Coins::LTC, std::vector<unsigned char>(32, 0x44),
                                            other_address, 1000, 100, module.getTime()}));
        module.closeDB();
    }
    munit_assert(0 == module.depositWalletPaid(wallet_paid, other_id));
    munit_assert(wallet_paid);
    munit_assert(0 != module.payDepositFromWallet(jr, other_id, false));
    munit_assert(jr["error"] == "The wallet has already paid this pay-in");

    module.m_time->m_offset += bsx::BSXModule::DEPOSIT_VALID_SECONDS;
    munit_assert(0 != module.payDepositFromWallet(jr, idle_id, false));
    munit_assert(jr["error"] == "The pay-in is not taking payments");
    client->stop();
    server.stop();
    return MUNIT_OK;
}

MunitResult test_wallet_deposit_stale_copy(const MunitParameter params[],
                                           void *data) NO_THREAD_SAFETY_ANALYSIS
{
    const bsx::DepositOptions options = setupDeposits();
    std::vector<unsigned char> paid;
    munit_assert(0 == createDeposit(paid, options));
    bsx::DepositInfo deposit = loadDeposit(paid);
    deposit.m_state = bsx::DepositStates::RECEIVED;
    storeDeposit(deposit);
    const bsx::DepositInfo copy = loadDeposit(paid);

    nlohmann::json jr;
    munit_assert(0 == module.cancelDeposit(jr, paid));
    const int64_t cancelled_expiry = loadDeposit(paid).m_expire_at;
    munit_assert(cancelled_expiry < copy.m_expire_at);

    auto apply = [&](int state) {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        const int rv =
            module.updateDepositFrom(copy, [&](bsx::DepositInfo &row) { row.m_state = state; });
        module.closeDB();
        return rv;
    };
    munit_assert_int(apply(bsx::DepositStates::REQUESTED), ==, 0);
    munit_assert_int(loadDeposit(paid).m_state, ==, bsx::DepositStates::REQUESTED);
    munit_assert_int(loadDeposit(paid).m_expire_at, ==, cancelled_expiry);

    munit_assert_int(apply(bsx::DepositStates::SWEEPING), ==, 2);
    munit_assert_int(loadDeposit(paid).m_state, ==, bsx::DepositStates::REQUESTED);
    return MUNIT_OK;
}

MunitResult test_wallet_deposit_sweep_resigned(const MunitParameter params[], void *data)
{
    const bsx::DepositOptions options = setupDeposits();
    auto ci = module.ci(bsx::Coins::LTC);
    std::vector<unsigned char> paid;
    munit_assert(0 == createDeposit(paid, options));
    const std::vector<unsigned char> script = loadDeposit(paid).m_script;
    const int64_t due = loadDeposit(paid).m_amount_due;
    const Payment full = payment(script, {due});
    munit_assert(0 == unspentReply(paid, nlohmann::json::array({listed(full)})));
    reveal(paid, full);
    nlohmann::json jr;
    munit_assert(0 == module.cancelDeposit(jr, paid));
    munit_assert(0 == module.checkDeposits(module.getTime()));
    const bsx::DepositInfo first = loadDeposit(paid);
    munit_assert_int(first.m_state, ==, bsx::DepositStates::SWEEPING);
    munit_assert_int64(first.m_sweep_signed_at, ==, module.getTime());
    const auto history = [&](const std::vector<unsigned char> &txid, int height) {
        const nlohmann::json entries =
            nlohmann::json::array({{{"tx_hash", bsx::hex_str(txid)}, {"height", height}}});
        munit_assert(0 == depositReply(paid, bsx::ElectrumMessageTypes::DEPOSIT_HISTORY, entries));
    };
    history(first.m_sweep_txid, 0);

    const int64_t fee_rate = ci->m_est_fee_rate;
    const int64_t clock_offset = module.m_time->m_offset;
    module.m_time->m_offset += module.m_settings.m_deposit_sweep_resign_seconds - 1;
    ci->m_est_fee_rate = fee_rate * 3;
    munit_assert(0 == module.checkDeposits(module.getTime()));
    munit_assert(loadDeposit(paid).m_sweep_txid == first.m_sweep_txid);
    module.m_time->m_offset += 1;
    ci->m_est_fee_rate = fee_rate;
    munit_assert(0 == module.checkDeposits(module.getTime()));
    munit_assert(loadDeposit(paid).m_sweep_txid == first.m_sweep_txid);
    ci->m_est_fee_rate = fee_rate * 3;
    munit_assert(0 == module.checkDeposits(module.getTime()));
    const bsx::DepositInfo second = loadDeposit(paid);
    munit_assert(second.m_sweep_txid != first.m_sweep_txid);
    munit_assert_int64(second.m_sweep_signed_at, ==, module.getTime());
    munit_assert(second.m_sweep_inputs == first.m_sweep_inputs);
    munit_assert_size(second.m_replaced_sweeps.size(), ==, 4 + first.m_sweep_tx.size());

    auto first_tx = ci->getTransaction(), second_tx = ci->getTransaction();
    munit_assert(first_tx->from_bytes(first.m_sweep_tx.data(), first.m_sweep_tx.size()) > 0);
    munit_assert(second_tx->from_bytes(second.m_sweep_tx.data(), second.m_sweep_tx.size()) > 0);
    munit_assert_size(second_tx->m_vin.size(), ==, 1);
    munit_assert_memory_equal(32, second_tx->m_vin[0]->txid(), first_tx->m_vin[0]->txid());
    munit_assert_uint32(second_tx->m_vin[0]->vout(), ==, first_tx->m_vin[0]->vout());
    munit_assert(*second_tx->m_vout[0]->script() == *first_tx->m_vout[0]->script());
    const int64_t first_fee = due - first_tx->m_vout[0]->value();
    const int64_t second_fee = due - second_tx->m_vout[0]->value();
    const int64_t vsize = (int64_t)ci->getTxVSize(second_tx.get(), 0, 0);
    munit_assert(second_fee >= bsx::CoinInterface::feeForVSize(fee_rate * 3, vsize));
    munit_assert(second_fee >= first_fee + bsx::CoinInterface::feeForVSize(1000, vsize));
    ci->m_est_fee_rate = fee_rate * 9;
    munit_assert(0 == module.checkDeposits(module.getTime()));
    munit_assert(loadDeposit(paid).m_sweep_txid == second.m_sweep_txid);

    // The first version is mined though the second replaced it
    history(second.m_sweep_txid, 0);
    const int sweep_height = mineBlock(first.m_sweep_txid)->m_height;
    history(first.m_sweep_txid, sweep_height);
    munit_assert(0 == proofReply(paid, first.m_sweep_txid, sweep_height));
    const bsx::DepositInfo mined = loadDeposit(paid);
    munit_assert(mined.m_sweep_txid == first.m_sweep_txid);
    munit_assert(mined.m_sweep_tx == first.m_sweep_tx);
    munit_assert_size(mined.m_replaced_sweeps.size(), ==, 4 + second.m_sweep_tx.size());
    mineBlock();
    munit_assert(0 == unspentReply(paid, nlohmann::json::array()));
    munit_assert_int(loadDeposit(paid).m_state, ==, bsx::DepositStates::SWEPT);
    module.m_time->m_offset = clock_offset;
    ci->m_est_fee_rate = fee_rate;
    return MUNIT_OK;
}

MunitResult test_wallet_deposit_part_paid_sweep(const MunitParameter params[], void *data)
{
    const bsx::DepositOptions options = setupDeposits();
    auto ci = module.ci(bsx::Coins::LTC);
    std::vector<unsigned char> paid;
    munit_assert(0 == createDeposit(paid, options));
    const std::vector<unsigned char> script = loadDeposit(paid).m_script;
    const int64_t due = loadDeposit(paid).m_amount_due;
    const Payment first = payment(script, {due / 2}), unmined = payment(script, {due}, false);
    munit_assert(0 == unspentReply(paid, nlohmann::json::array({listed(first), listed(unmined)})));
    reveal(paid, first);
    reveal(paid, unmined);
    munit_assert_int(loadDeposit(paid).m_state, ==, bsx::DepositStates::SEEN);
    munit_assert(0 == module.checkDeposits(module.getTime()));
    munit_assert_int(loadDeposit(paid).m_state, ==, bsx::DepositStates::SEEN);

    nlohmann::json jr;
    munit_assert(0 == module.cancelDeposit(jr, paid));
    munit_assert(0 == module.checkDeposits(module.getTime()));
    const bsx::DepositInfo deposit = loadDeposit(paid);
    munit_assert_int(deposit.m_state, ==, bsx::DepositStates::SWEEPING);
    auto sweep = ci->getTransaction();
    munit_assert(sweep->from_bytes(deposit.m_sweep_tx.data(), deposit.m_sweep_tx.size()) > 0);
    munit_assert_size(sweep->m_vin.size(), ==, 1);
    std::vector<unsigned char> first_txid(first.m_txid.rbegin(), first.m_txid.rend());
    munit_assert_memory_equal(32, sweep->m_vin[0]->txid(), first_txid.data());
    const int64_t sweep_fee = due / 2 - sweep->m_vout[0]->value();
    munit_assert(sweep_fee > 100 && sweep_fee < 300);
    return MUNIT_OK;
}

MunitResult test_wallet_deposit_sweep(const MunitParameter params[], void *data)
{
    const bsx::DepositOptions options = setupDeposits();
    auto ci = module.ci(bsx::Coins::LTC);
    const bsx::RequestId open_request(28, 0x71), ended_request(28, 0x72), accepted(28, 0x73);
    saveRequest(open_request, bsx::SwapRequestStates::SENT);
    saveRequest(ended_request, bsx::SwapRequestStates::EXPIRED);
    saveRequest(accepted, bsx::SwapRequestStates::ACCEPT_SENT);

    std::vector<unsigned char> paid;
    munit_assert(0 == createDeposit(paid, options));
    const std::vector<unsigned char> script = loadDeposit(paid).m_script;
    const int64_t due = loadDeposit(paid).m_amount_due;
    const Payment two = payment(script, {due - 10000, 10000}),
                  unmined = payment(script, {3000}, false);
    const nlohmann::json utxos =
        nlohmann::json::array({listed(two, 0), listed(two, 1), listed(unmined)});
    munit_assert(0 == unspentReply(paid, utxos));
    reveal(paid, two);
    reveal(paid, unmined);
    munit_assert_int(loadDeposit(paid).m_state, ==, bsx::DepositStates::RECEIVED);

    bsx::DepositInfo deposit = loadDeposit(paid);
    deposit.m_state = bsx::DepositStates::REQUESTED;
    deposit.m_request_id = open_request;
    storeDeposit(deposit);
    munit_assert(0 == module.checkDeposits(module.getTime()));
    munit_assert_int(loadDeposit(paid).m_state, ==, bsx::DepositStates::REQUESTED);
    deposit.m_request_id = ended_request;
    storeDeposit(deposit);
    munit_assert(0 == module.checkDeposits(module.getTime()));
    munit_assert_int(loadDeposit(paid).m_state, ==, bsx::DepositStates::NO_OFFER);

    nlohmann::json jr;
    munit_assert(0 == module.cancelDeposit(jr, paid));
    munit_assert(loadDeposit(paid).m_expire_at <= module.getTime());
    munit_assert(0 == module.checkDeposits(module.getTime()));
    deposit = loadDeposit(paid);
    munit_assert_int(deposit.m_state, ==, bsx::DepositStates::SWEEPING);

    auto sweep = ci->getTransaction();
    munit_assert(sweep->from_bytes(deposit.m_sweep_tx.data(), deposit.m_sweep_tx.size()) > 0);
    munit_assert_size(sweep->m_vin.size(), ==, 2);
    munit_assert_size(sweep->m_vout.size(), ==, 1);
    std::vector<unsigned char> refund_script, unsigned_tx;
    munit_assert(0 == ci->getScriptForAddress(refund_script, options.m_refund_address));
    munit_assert(*sweep->m_vout[0]->script() == refund_script);
    const int64_t sweep_fee = due - sweep->m_vout[0]->value();
    munit_assert(sweep_fee > 100 && sweep_fee < 300);
    munit_assert(sweep->to_bytes(unsigned_tx, false, /* with_witness */ false) > 0);
    munit_assert(deposit.m_sweep_tx.size() > unsigned_tx.size());

    for (const nlohmann::json &unspent :
         {utxos, nlohmann::json::array(), nlohmann::json::array(), nlohmann::json::array()}) {
        munit_assert(0 == unspentReply(paid, unspent));
        munit_assert_int(loadDeposit(paid).m_state, ==, bsx::DepositStates::SWEEPING);
    }
    auto sweepHistory = [&](int height) {
        const nlohmann::json history = nlohmann::json::array(
            {{{"tx_hash", bsx::hex_str(deposit.m_sweep_txid)}, {"height", height}}});
        munit_assert(0 == depositReply(paid, bsx::ElectrumMessageTypes::DEPOSIT_HISTORY, history));
        return proofReply(paid, deposit.m_sweep_txid, height);
    };
    const int empty_height = mineBlock()->m_height;
    munit_assert(0 == sweepHistory(empty_height));
    mineBlock();
    munit_assert(0 == unspentReply(paid, nlohmann::json::array()));
    munit_assert_int(loadDeposit(paid).m_state, ==, bsx::DepositStates::SWEEPING);
    const int sweep_height = mineBlock(deposit.m_sweep_txid)->m_height;
    munit_assert(0 == sweepHistory(sweep_height));
    munit_assert_int(loadDeposit(paid).m_state, ==, bsx::DepositStates::SWEEPING);
    mineBlock();
    munit_assert(0 == unspentReply(paid, nlohmann::json::array()));
    munit_assert_int(loadDeposit(paid).m_state, ==, bsx::DepositStates::SWEPT);
    int64_t watched_id{0};
    munit_assert_int(0, ==, watchIdOf(watched_id, paid));
    munit_assert(!activeSwaps());

    const Payment late = payment(script, {50000});
    munit_assert(0 == unspentReply(paid, nlohmann::json::array({listed(two, 0), listed(late)})));
    reveal(paid, late);
    munit_assert(0 == module.checkDeposits(module.getTime()));
    deposit = loadDeposit(paid);
    munit_assert_int(deposit.m_state, ==, bsx::DepositStates::SWEEPING);
    auto resweep = ci->getTransaction();
    munit_assert(resweep->from_bytes(deposit.m_sweep_tx.data(), deposit.m_sweep_tx.size()) > 0);
    munit_assert_size(resweep->m_vin.size(), ==, 1);
    std::vector<unsigned char> late_prevout(late.m_txid.rbegin(), late.m_txid.rend());
    munit_assert(memcmp(resweep->m_vin[0]->txid(), late_prevout.data(), 32) == 0);
    const int resweep_height = mineBlock(deposit.m_sweep_txid)->m_height;
    munit_assert(0 == sweepHistory(resweep_height));
    mineBlock();
    munit_assert(0 == unspentReply(paid, nlohmann::json::array()));
    munit_assert(0 == module.checkDeposits(module.getTime()));
    munit_assert_int(loadDeposit(paid).m_state, ==, bsx::DepositStates::SWEPT);

    const Payment last = payment(script, {40000});
    munit_assert(0 == unspentReply(paid, nlohmann::json::array({listed(two, 0), listed(last)})));
    reveal(paid, last);
    munit_assert(0 == module.checkDeposits(module.getTime()));
    deposit = loadDeposit(paid);
    munit_assert_int(deposit.m_state, ==, bsx::DepositStates::SWEEPING);
    munit_assert_size(deposit.m_spent_outpoints.size(), ==, 3 * 36);
    auto third = ci->getTransaction();
    munit_assert(third->from_bytes(deposit.m_sweep_tx.data(), deposit.m_sweep_tx.size()) > 0);
    munit_assert_size(third->m_vin.size(), ==, 1);
    std::vector<unsigned char> last_prevout(last.m_txid.rbegin(), last.m_txid.rend());
    munit_assert(memcmp(third->m_vin[0]->txid(), last_prevout.data(), 32) == 0);

    std::vector<unsigned char> short_paid;
    munit_assert(0 == createDeposit(short_paid, options));
    munit_assert(0 != module.requestDepositAgain(jr, short_paid, 7000));
    const Payment part_paid = payment(loadDeposit(short_paid).m_script, {600000});
    munit_assert(0 == unspentReply(short_paid, nlohmann::json::array({listed(part_paid)})));
    reveal(short_paid, part_paid);
    munit_assert_int(loadDeposit(short_paid).m_state, ==, bsx::DepositStates::SHORT);
    const nlohmann::json jshort = listedDeposit(short_paid);
    munit_assert(jshort["payable"].get<bool>());
    munit_assert(
        jshort["remaining"] ==
        module.formatAmount(bsx::Coins::LTC, loadDeposit(short_paid).m_amount_due - 600000));
    munit_assert(0 == module.requestDepositAgain(jr, short_paid, 7000));
    deposit = loadDeposit(short_paid);
    munit_assert_int(deposit.m_state, ==, bsx::DepositStates::RECEIVED);
    munit_assert_int64(deposit.m_min_amount_to, ==, 7000);
    munit_assert_int64(deposit.m_amount_due, ==, 600000);
    munit_assert(0 != module.requestDepositAgain(jr, short_paid, 7000));
    munit_assert(0 == module.cancelDeposit(jr, short_paid));
    munit_assert(0 == module.checkDeposits(module.getTime()));
    munit_assert_int(loadDeposit(short_paid).m_state, ==, bsx::DepositStates::SWEEPING);

    std::vector<unsigned char> unpaid;
    munit_assert(0 == createDeposit(unpaid, options));
    munit_assert(0 == module.cancelDeposit(jr, unpaid));
    munit_assert_int(loadDeposit(unpaid).m_state, ==, bsx::DepositStates::CANCELLED);
    munit_assert(loadDeposit(unpaid).m_expire_at <= module.getTime());
    munit_assert(0 == unspentReply(unpaid, nlohmann::json::array()));
    munit_assert_int(0, ==, watchIdOf(watched_id, unpaid));
    module.m_time->m_offset += bsx::BSXModule::DEPOSIT_LATE_SECONDS;
    munit_assert(0 == unspentReply(unpaid, nlohmann::json::array()));
    munit_assert_int(2, ==, watchIdOf(watched_id, unpaid));
    module.m_time->m_offset -= bsx::BSXModule::DEPOSIT_LATE_SECONDS;

    std::vector<unsigned char> swapping;
    munit_assert(0 == createDeposit(swapping, options));
    deposit = loadDeposit(swapping);
    deposit.m_state = bsx::DepositStates::REQUESTED;
    deposit.m_request_id = accepted;
    storeDeposit(deposit);
    munit_assert(0 != module.cancelDeposit(jr, swapping));
    munit_assert_int(loadDeposit(swapping).m_state, ==, bsx::DepositStates::REQUESTED);

    return MUNIT_OK;
}

MunitResult test_wallet_deposit_lock_b(const MunitParameter params[], void *data)
{
    const bsx::DepositOptions options = setupDeposits();
    auto ci = module.ci(bsx::Coins::LTC);
    std::vector<unsigned char> paid;
    munit_assert(0 == createDeposit(paid, options));
    const bsx::DepositInfo deposit = loadDeposit(paid);
    const int64_t total = deposit.m_amount_due, fee_rate = 5000;

    std::vector<bsx::SwapFeeOutput> fee_outputs;
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(
            0 == module.getSwapFeeOutputs(fee_outputs, bsx::Coins::LTC, bsx::Coins::BTC, total));
        munit_assert(0 == module.closeDB());
    }
    // Shared with test_handlers.py, where the glue builds this lock a without change
    int64_t lock_fee{0};
    munit_assert(0 == module.depositLockFee(lock_fee, bsx::Coins::LTC, {}, 1, 20000));
    munit_assert_int64(lock_fee, ==, 2440);
    munit_assert(0 == module.depositLockFee(lock_fee, bsx::Coins::LTC, fee_outputs, 1, fee_rate));
    const int64_t amount = bsx::BSXModule::spendAllAmount(total, lock_fee, fee_outputs);

    bsx::SwapInput input;
    input.m_outpoint = ci->getOutpoint();
    memset(input.m_outpoint->txid_data(), 0xb1, 32);
    input.m_output = ci->getOutput();
    input.m_output->setValue(total);
    *input.m_output->script() = deposit.m_script;
    const bsx::RequestId request_id(28, 0x74);
    saveRequest(request_id, bsx::SwapRequestStates::ACCEPT_SENT, {input}, fee_rate);

    bsx::SwapInfo swap_info;
    swap_info.m_request_id = request_id;
    swap_info.m_state = bsx::SwapStates::SCRIPT_COIN_LOCKED;
    swap_info.m_participating = true;
    swap_info.m_coin_from = bsx::Coins::BTC;
    swap_info.m_coin_to = bsx::Coins::LTC;
    swap_info.m_fee_rate_to = 4 * fee_rate;
    munit_assert(
        0 == bsx::decode_hex(swap_info.m_Kbl,
                             "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"));
    munit_assert(
        0 == bsx::decode_hex(swap_info.m_Kbf,
                             "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"));
    munit_assert(0 == ci->getScriptForAddress(swap_info.m_change_script, options.m_refund_address));
    auto saveLockBSwap = [&](const bsx::SwapId &swap_id, int64_t amount_to) {
        swap_info.m_swap_id = swap_id;
        swap_info.m_amount_to = amount_to;
        {
            BSX_SCOPED_LOCK lock(module.m_mtx_db);
            munit_assert(0 == module.openDB());
            std::vector<bsx::SwapFeeOutput> at_amount;
            munit_assert(0 == module.getSwapFeeOutputs(at_amount, bsx::Coins::LTC, bsx::Coins::BTC,
                                                       amount_to));
            std::string str_error;
            munit_assert(0 == module.snapshotSwapFees(
                                  swap_info,
                                  offerPaying(at_amount, bsx::npb::FEE_LOCK_B, bsx::Coins::LTC),
                                  str_error));
            int64_t rowid{0};
            munit_assert(0 == module.saveSwapInfo(rowid, swap_info));
            munit_assert(0 == module.closeDB());
        }
    };
    auto sendLockB = [&](const bsx::SwapId &swap_id, int64_t amount_to) {
        saveLockBSwap(swap_id, amount_to);
        bsx::Action action;
        action.m_linked_id = swap_id;
        return module.sendSwapLockBTx(action);
    };
    auto signLockB = [&](const bsx::SwapId &swap_id, int64_t amount_to) {
        saveLockBSwap(swap_id, amount_to);
        bsx::Action action;
        action.m_linked_id = swap_id;
        return module.signSwapLockBTx(action);
    };
    auto loadLockB = [&](const bsx::SwapId &swap_id, bsx::SwapTx &stx) {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        const int rv =
            module.loadSwapTx(stx, {bsx::FilterData("swap_id", swap_id),
                                    bsx::FilterData("tx_type", int(bsx::TxTypes::B_LOCK))});
        munit_assert(0 == module.closeDB());
        return rv;
    };
    munit_assert_int(bsx::ReturnTypes::REMOVE, ==,
                     sendLockB(bsx::SwapId(28, 0x76), amount + lock_fee / 2));

    auto host = std::make_shared<bsx::HostWallet>(module, ci, module);
    const auto native = module.swapWallet(bsx::Coins::LTC, host);
    munit_assert(native != nullptr);
    auto stateAndEvents = [&](const bsx::SwapId &swap_id, int event_type) {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        bsx::SwapInfo stored;
        std::vector<std::string> fields = {"state"};
        munit_assert(0 == module.loadSwapInfo(stored, swap_id, &fields));
        int64_t events{0};
        munit_assert(0 == module.countEvents(events, {bsx::FilterData("swap_id", swap_id),
                                                      bsx::FilterData("event_type", event_type)}));
        munit_assert(0 == module.closeDB());
        return std::make_pair(stored.m_state, events);
    };
    const int waits = bsx::EventLogTypes::WAITING_FOR_HOST_SIGNATURE;
    host->setSignTxCallback([](std::vector<unsigned char> &, std::string &host_error,
                               const std::string &, const std::vector<unsigned char> &) {
        host_error = "lnd is not running";
        return bsx::BaseWallet::SIGN_LATER;
    });
    const bsx::SwapId waiting(28, 0x77);
    munit_assert_int(bsx::ReturnTypes::RETRY, ==, sendLockB(waiting, amount));
    bsx::Action again;
    again.m_linked_id = waiting;
    munit_assert_int(bsx::ReturnTypes::RETRY, ==, module.sendSwapLockBTx(again));
    const auto waited = stateAndEvents(waiting, waits);
    munit_assert_int(waited.first, ==, bsx::SwapStates::SCRIPT_COIN_LOCKED);
    munit_assert_int64(waited.second, ==, 1);
    bsx::SwapTx unsent;
    const bsx::SwapId ahead_later(28, 0x79);
    munit_assert_int(bsx::ReturnTypes::RETRY, ==, signLockB(ahead_later, amount));
    munit_assert_int(2, ==, loadLockB(ahead_later, unsent));
    munit_assert_int64(stateAndEvents(ahead_later, waits).second, ==, 0);
    host->setSignTxCallback([](std::vector<unsigned char> &, std::string &host_error,
                               const std::string &, const std::vector<unsigned char> &) {
        host_error = "Refusing to sign: over the limit";
        return 1;
    });
    const bsx::SwapId refused(28, 0x78);
    munit_assert_int(bsx::ReturnTypes::REMOVE, ==, sendLockB(refused, amount));
    const auto ended = stateAndEvents(refused, waits);
    munit_assert_int(ended.first, ==, bsx::SwapStates::ERROR);
    munit_assert_int64(ended.second, ==, 0);
    const bsx::SwapId ahead_refused(28, 0x7a);
    munit_assert_int(bsx::ReturnTypes::REMOVE, ==, signLockB(ahead_refused, amount));
    munit_assert_int(2, ==, loadLockB(ahead_refused, unsent));
    const auto dropped = stateAndEvents(ahead_refused, bsx::EventLogTypes::WARNING);
    munit_assert_int(dropped.first, ==, bsx::SwapStates::SCRIPT_COIN_LOCKED);
    munit_assert_int64(dropped.second, ==, 1);
    munit_assert(module.swapWallet(bsx::Coins::LTC, native) == host);

    munit_assert_int(bsx::ReturnTypes::SUCCESS, ==, sendLockB(bsx::SwapId(28, 0x75), amount));

    bsx::SwapTx lock_b;
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == module.loadSwapTx(
                              lock_b, {bsx::FilterData("swap_id", swap_info.m_swap_id),
                                       bsx::FilterData("tx_type", int(bsx::TxTypes::B_LOCK))}));
        munit_assert(0 == module.closeDB());
    }
    auto tx = ci->getTransaction();
    munit_assert(tx->from_bytes(lock_b.m_tx_data.data(), lock_b.m_tx_data.size()) > 0);
    munit_assert_size(tx->m_vin.size(), ==, 1);
    munit_assert_size(tx->m_vout.size(), ==, 1 + fee_outputs.size());
    munit_assert_int64(tx->m_vout[lock_b.m_txout_n]->value(), ==, amount);
    int64_t total_out{0};
    for (const auto &txout : tx->m_vout) {
        total_out += txout->value();
    }
    munit_assert(total - total_out >= lock_fee);
    munit_assert(total - total_out < lock_fee + ci->dustThreshold());
    std::vector<unsigned char> unsigned_tx;
    munit_assert(tx->to_bytes(unsigned_tx, false, /* with_witness */ false) > 0);
    munit_assert(lock_b.m_tx_data.size() > unsigned_tx.size());

    // Signed ahead, then sent with a host that would refuse: the held tx goes as it is
    const bsx::SwapId ahead(28, 0x7b);
    munit_assert_int(bsx::ReturnTypes::REMOVE, ==, signLockB(ahead, amount));
    bsx::SwapTx held;
    munit_assert_int(0, ==, loadLockB(ahead, held));
    munit_assert_int(held.m_state, ==, bsx::TxStates::CREATED);
    auto held_tx = ci->getTransaction();
    munit_assert(held_tx->from_bytes(held.m_tx_data.data(), held.m_tx_data.size()) > 0);
    munit_assert_int64(held_tx->m_vout[held.m_txout_n]->value(), ==, amount);
    munit_assert(module.swapWallet(bsx::Coins::LTC, host) == native);
    bsx::Action send;
    send.m_linked_id = ahead;
    munit_assert_int(bsx::ReturnTypes::REMOVE, !=, module.sendSwapLockBTx(send));
    munit_assert_int(stateAndEvents(ahead, waits).first, ==, bsx::SwapStates::SCRIPT_COIN_LOCKED);
    bsx::SwapTx sent;
    munit_assert_int(0, ==, loadLockB(ahead, sent));
    munit_assert(sent.m_tx_data == held.m_tx_data);
    munit_assert(module.swapWallet(bsx::Coins::LTC, native) == host);

    return MUNIT_OK;
}

static void storeOffer(const bsx::RequestId &request_id, unsigned char id, bool chosen)
{
    bsx::OfferData offer;
    offer.m_offer_id.assign(28, id);
    offer.m_request_id = request_id;
    offer.m_chosen = chosen;
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    munit_assert(0 == module.openDB());
    munit_assert(0 == module.saveOffer(offer));
    munit_assert(0 == module.closeDB());
}

static void storeSwap(const bsx::RequestId &request_id, unsigned char id, int state,
                      bool initiating)
{
    bsx::SwapInfo swap_info;
    swap_info.m_swap_id.assign(28, id);
    swap_info.m_request_id = request_id;
    swap_info.m_offer_id.assign(28, id);
    swap_info.m_state = state;
    swap_info.m_initiating = initiating;
    swap_info.m_participating = !initiating;
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    munit_assert(0 == module.openDB());
    int64_t rowid{0};
    munit_assert(0 == module.saveSwapInfo(rowid, swap_info));
    munit_assert(0 == module.closeDB());
}

static void storeLockTx(unsigned char swap_id, int tx_type, int state)
{
    bsx::SwapTx swap_tx;
    swap_tx.m_swap_id.assign(28, swap_id);
    swap_tx.m_tx_type = tx_type;
    swap_tx.m_state = state;
    swap_tx.m_txid.assign(32, swap_id);
    swap_tx.m_txid[0] = tx_type;
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    munit_assert(0 == module.openDB());
    int64_t rowid{0};
    munit_assert(0 == module.saveSwapTx(rowid, swap_tx));
    munit_assert(0 == module.closeDB());
}

MunitResult test_wallet_deposit_spent(const MunitParameter params[], void *data)
{
    const bsx::DepositOptions options = setupDeposits();
    auto ci = module.ci(bsx::Coins::LTC);
    Payment paid;
    auto requested = [&](const bsx::RequestId &request_id) {
        std::vector<unsigned char> deposit_id;
        munit_assert(0 == createDeposit(deposit_id, options));
        bsx::DepositInfo deposit = loadDeposit(deposit_id);
        paid = payment(deposit.m_script, {deposit.m_amount_due});
        munit_assert(0 == unspentReply(deposit_id, nlohmann::json::array({listed(paid)})));
        reveal(deposit_id, paid);
        deposit = loadDeposit(deposit_id);
        munit_assert_int(deposit.m_state, ==, bsx::DepositStates::RECEIVED);
        deposit.m_state = bsx::DepositStates::REQUESTED;
        deposit.m_request_id = request_id;
        storeDeposit(deposit);
        bsx::SwapInput input;
        input.m_outpoint = ci->getOutpoint();
        std::reverse_copy(paid.m_txid.begin(), paid.m_txid.end(), input.m_outpoint->txid_data());
        input.m_outpoint->setVout(0);
        input.m_output = ci->getOutput();
        input.m_output->setValue(deposit.m_amount_due);
        *input.m_output->script() = deposit.m_script;
        saveRequest(request_id, bsx::SwapRequestStates::ACCEPT_SENT, {input});
        return deposit_id;
    };
    auto checked = [&](const std::vector<unsigned char> &deposit_id) {
        munit_assert(0 == module.checkDeposits(module.getTime()));
        return loadDeposit(deposit_id).m_state;
    };

    const std::vector<unsigned char> leading = requested(bsx::RequestId(28, 0x81));
    const Payment leading_paid = paid;
    munit_assert_int(checked(leading), ==, bsx::DepositStates::REQUESTED);
    storeOffer(bsx::RequestId(28, 0x81), 0x82, true);
    storeSwap(bsx::RequestId(28, 0x81), 0x82, bsx::SwapStates::RECEIVED, true);
    munit_assert_int(checked(leading), ==, bsx::DepositStates::REQUESTED);
    storeLockTx(0x82, bsx::TxTypes::A_LOCK, bsx::TxStates::IN_MEMPOOL);
    munit_assert_int(checked(leading), ==, bsx::DepositStates::REQUESTED);
    storeLockTx(0x82, bsx::TxTypes::A_LOCK, bsx::TxStates::IN_CHAIN);
    munit_assert_int(checked(leading), ==, bsx::DepositStates::SPENT);
    munit_assert_int(checked(leading), ==, bsx::DepositStates::SPENT);
    munit_assert(0 == unspentReply(leading, nlohmann::json::array()));
    int64_t watched_id{0};
    munit_assert_int(0, ==, watchIdOf(watched_id, leading));
    const Payment late = payment(loadDeposit(leading).m_script, {50000});
    munit_assert(
        0 == unspentReply(leading, nlohmann::json::array({listed(leading_paid), listed(late)})));
    reveal(leading, late);
    munit_assert_int(checked(leading), ==, bsx::DepositStates::SWEEPING);
    const bsx::DepositInfo late_swept = loadDeposit(leading);
    auto sweep = ci->getTransaction();
    munit_assert(sweep->from_bytes(late_swept.m_sweep_tx.data(), late_swept.m_sweep_tx.size()) > 0);
    munit_assert_size(sweep->m_vin.size(), ==, 1);
    std::vector<unsigned char> late_prevout(late.m_txid.rbegin(), late.m_txid.rend());
    munit_assert(memcmp(sweep->m_vin[0]->txid(), late_prevout.data(), 32) == 0);

    const std::vector<unsigned char> following = requested(bsx::RequestId(28, 0x84));
    storeOffer(bsx::RequestId(28, 0x84), 0x85, true);
    storeSwap(bsx::RequestId(28, 0x84), 0x85, bsx::SwapStates::SCRIPT_COIN_LOCKED, false);
    storeLockTx(0x85, bsx::TxTypes::A_LOCK, bsx::TxStates::CONFIRMED);
    munit_assert_int(checked(following), ==, bsx::DepositStates::REQUESTED);
    storeLockTx(0x85, bsx::TxTypes::B_LOCK, bsx::TxStates::IN_CHAIN);
    munit_assert_int(checked(following), ==, bsx::DepositStates::SPENT);

    const std::vector<unsigned char> ended = requested(bsx::RequestId(28, 0x87));
    const Payment ended_paid = paid;
    storeOffer(bsx::RequestId(28, 0x87), 0x88, false);
    storeSwap(bsx::RequestId(28, 0x87), 0x88, bsx::SwapStates::EXPIRED, true);
    storeOffer(bsx::RequestId(28, 0x87), 0x89, true);
    munit_assert_int(checked(ended), ==, bsx::DepositStates::REQUESTED);
    const Payment extra = payment(loadDeposit(ended).m_script, {40000});
    munit_assert(0 ==
                 unspentReply(ended, nlohmann::json::array({listed(ended_paid), listed(extra)})));
    reveal(ended, extra);
    storeSwap(bsx::RequestId(28, 0x87), 0x89, bsx::SwapStates::EXPIRED, true);
    munit_assert_int(checked(ended), ==, bsx::DepositStates::NO_OFFER);
    module.m_time->m_offset += bsx::BSXModule::DEPOSIT_VALID_SECONDS;
    munit_assert_int(checked(ended), ==, bsx::DepositStates::SWEEPING);
    module.m_time->m_offset -= bsx::BSXModule::DEPOSIT_VALID_SECONDS;
    const bsx::DepositInfo ended_swept = loadDeposit(ended);
    auto ended_sweep = ci->getTransaction();
    munit_assert(
        ended_sweep->from_bytes(ended_swept.m_sweep_tx.data(), ended_swept.m_sweep_tx.size()) > 0);
    munit_assert_size(ended_sweep->m_vin.size(), ==, 2);

    const std::vector<unsigned char> published = requested(bsx::RequestId(28, 0x8d));
    storeOffer(bsx::RequestId(28, 0x8d), 0x8e, true);
    storeLockTx(0x8e, bsx::TxTypes::A_LOCK, bsx::TxStates::PUBLISHING);
    storeSwap(bsx::RequestId(28, 0x8d), 0x8e, bsx::SwapStates::TIMEDOUT, true);
    munit_assert_int(checked(published), ==, bsx::DepositStates::SWEEPING);

    const std::vector<unsigned char> refunded = requested(bsx::RequestId(28, 0x8a));
    storeOffer(bsx::RequestId(28, 0x8a), 0x8b, true);
    storeSwap(bsx::RequestId(28, 0x8a), 0x8b, bsx::SwapStates::FAILED_REFUNDED, true);
    storeLockTx(0x8b, bsx::TxTypes::A_LOCK, bsx::TxStates::CONFIRMED);
    munit_assert_int(checked(refunded), ==, bsx::DepositStates::SPENT);

    return MUNIT_OK;
}

MunitResult test_wallet_deposit_proof(const MunitParameter params[], void *data)
{
    const int PART = bsx::Coins::PART;
    munit_assert(0 == module.addCi(PART));
    munit_assert(0 == module.addWallet(PART, bsx::WalletTypes::DEBUG_WALLET));
    munit_assert(0 == module.wallet(PART)->setAccountKey(test_account()));
    auto ci = module.ci(PART);
    ci->m_est_fee_rate = 1000;

    std::string fee_address;
    std::vector<unsigned char> script;
    munit_assert(0 == ci->getScriptForPubkeyHash(script, std::vector<unsigned char>(20, 0x11)));
    munit_assert(0 == ci->getAddressForScript(fee_address, script));
    storeFeeRule(PART, fee_address);

    bsx::DepositOptions options;
    options.m_coin_from = PART;
    options.m_amount_from = 1000000;
    options.m_coin_to = bsx::Coins::LTC;
    options.m_min_amount_to = 5000;
    munit_assert(0 == ci->getScriptForPubkeyHash(script, std::vector<unsigned char>(20, 0x22)));
    munit_assert(0 == ci->getAddressForScript(options.m_refund_address, script));
    munit_assert(0 == module.ci(bsx::Coins::LTC)
                          ->encodeSegwitAddress(options.m_address_to, 0,
                                                std::vector<unsigned char>(20, 0x33)));
    std::vector<unsigned char> deposit_id;
    munit_assert(0 == createDeposit(deposit_id, options));
    const bsx::DepositInfo deposit = loadDeposit(deposit_id);

    bsx::SwapInput input;
    input.m_outpoint = ci->getOutpoint();
    memset(input.m_outpoint->txid_data(), 0x5a, 32);
    input.m_outpoint->setVout(0);
    input.m_output = ci->getOutput();
    input.m_output->setValue(deposit.m_amount_due);
    *input.m_output->script() = deposit.m_script;
    unsigned char commitment[32];
    memset(commitment, 0x77, 32);
    std::vector<unsigned char> txb;
    munit_assert(0 == ci->createOwnershipProofTx(txb, {input}, commitment));

    std::map<int, bsx::SwapInput> prevouts{{0, input}};
    std::vector<unsigned char> signed_txb(txb);
    std::string sign_error;
    munit_assert(0 == module.wallet(PART)->signTx(signed_txb, prevouts, sign_error));
    auto signed_tx = ci->getTransaction();
    munit_assert((int)signed_txb.size() ==
                 signed_tx->from_bytes(signed_txb.data(), signed_txb.size()));
    std::vector<std::vector<unsigned char>> witness;
    munit_assert(0 == signed_tx->m_vin[0]->getWitnessData(witness));
    munit_assert_size(witness.size(), ==, 2);
    std::vector<unsigned char> pkh, script_code;
    munit_assert(0 == ci->getPubkeyHash(pkh, witness[1]));
    munit_assert(0 == ci->getScriptForPubkeyHash(script_code, pkh));
    munit_assert(script_code == deposit.m_script);
    munit_assert(0 == ci->verifyTxSignature(txb, witness[0], witness[1].data(), 0, script_code,
                                            deposit.m_amount_due));
    return MUNIT_OK;
}

static MunitTest tests[] = {
    {(char *)"wallet_new_swap_key", test_wallet_new_swap_key, setup_test_wallet,
     teardown_test_wallet, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"wallet_day_key_count", test_wallet_day_key_count, setup_test_wallet,
     teardown_test_wallet, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"wallet_swap_path_keys", test_wallet_swap_path_keys, setup_test_wallet,
     teardown_test_wallet, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"wallet_rederive_after_wipe", test_wallet_rederive_after_wipe, setup_test_wallet,
     teardown_test_wallet, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"wallet_seal_swap_key", test_wallet_seal_swap_key, setup_test_wallet,
     teardown_test_wallet, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"wallet_registry", test_wallet_registry, setup_test_wallet, teardown_test_wallet,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"wallet_debug_keys", test_wallet_debug_keys, setup_test_wallet, teardown_test_wallet,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"wallet_host_extkey_format", test_wallet_host_extkey_format, setup_test_wallet,
     teardown_test_wallet, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"wallet_supplied_extkey", test_wallet_supplied_extkey, setup_test_wallet,
     teardown_test_wallet, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"wallet_account_path", test_wallet_account_path, setup_test_wallet,
     teardown_test_wallet, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"wallet_main_extkey", test_wallet_main_extkey, setup_test_wallet, teardown_test_wallet,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"wallet_mnemonic_restore", test_wallet_mnemonic_restore, setup_test_wallet,
     teardown_test_wallet, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"wallet_new_mnemonic", test_wallet_new_mnemonic, setup_test_wallet,
     teardown_test_wallet, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"wallet_mnemonic_japanese", test_wallet_mnemonic_japanese, setup_test_wallet,
     teardown_test_wallet, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"wallet_mnemonic_store_passphrase", test_wallet_mnemonic_store_passphrase,
     setup_test_wallet, teardown_test_wallet, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"wallet_main_key_password", test_wallet_main_key_password, setup_test_wallet,
     teardown_test_wallet, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"wallet_encrypted_db", test_wallet_encrypted_db, setup_test_wallet,
     teardown_test_wallet, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"wallet_debug_host_keys", test_wallet_debug_host_keys, setup_test_wallet,
     teardown_test_wallet, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"wallet_host_keys", test_wallet_host_keys, setup_test_wallet, teardown_test_wallet,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"wallet_host_sign_tx", test_wallet_host_sign_tx, setup_test_wallet,
     teardown_test_wallet, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"wallet_sign_tx", test_wallet_sign_tx, setup_test_wallet, teardown_test_wallet,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"wallet_deposit_keys", test_wallet_deposit_keys, setup_test_wallet,
     teardown_test_wallet, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"wallet_account_chains", test_wallet_account_chains, setup_test_wallet,
     teardown_test_wallet, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"wallet_outputs", test_wallet_outputs, setup_test_wallet, teardown_test_wallet,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"wallet_account_discovery", test_wallet_account_discovery, setup_test_wallet,
     teardown_test_wallet, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"wallet_account_stake_proof", test_wallet_account_stake_proof, setup_test_wallet,
     teardown_test_wallet, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"wallet_account_balances", test_wallet_account_balances, setup_test_wallet,
     teardown_test_wallet, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"wallet_account_send", test_wallet_account_send, setup_test_wallet,
     teardown_test_wallet, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"wallet_account_pays_deposit", test_wallet_account_pays_deposit, setup_test_wallet,
     teardown_test_wallet, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"wallet_account_receive_history", test_wallet_account_receive_history,
     setup_test_wallet, teardown_test_wallet, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"wallet_account_refused", test_wallet_account_refused, setup_test_wallet,
     teardown_test_wallet, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"wallet_deposit_scan", test_wallet_deposit_scan, setup_test_wallet,
     teardown_test_wallet, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"wallet_deposit_scan_unproven", test_wallet_deposit_scan_unproven, setup_test_wallet,
     teardown_test_wallet, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"wallet_deposit_scan_resumes", test_wallet_deposit_scan_resumes, setup_test_wallet,
     teardown_test_wallet, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"wallet_deposit_recover", test_wallet_deposit_recover, setup_test_wallet,
     teardown_test_wallet, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"wallet_claim_spent_deposit", test_wallet_claim_spent_deposit, setup_test_wallet,
     teardown_test_wallet, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"wallet_deposit_refund_address_open", test_wallet_deposit_refund_address_open,
     setup_test_wallet, teardown_test_wallet, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"wallet_setup_fee_dust", test_wallet_setup_fee_dust, setup_test_wallet,
     teardown_test_wallet, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"wallet_deposit_watch", test_wallet_deposit_watch, setup_test_wallet,
     teardown_test_wallet, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"wallet_deposit_checked", test_wallet_deposit_checked, setup_test_wallet,
     teardown_test_wallet, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"wallet_spend_all_amount", test_wallet_spend_all_amount, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"wallet_deposit_sweep_resigned", test_wallet_deposit_sweep_resigned, setup_test_wallet,
     teardown_test_wallet, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"wallet_deposit_part_paid_sweep", test_wallet_deposit_part_paid_sweep,
     setup_test_wallet, teardown_test_wallet, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"wallet_deposit_sweep", test_wallet_deposit_sweep, setup_test_wallet,
     teardown_test_wallet, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"wallet_deposit_stale_copy", test_wallet_deposit_stale_copy, setup_test_wallet,
     teardown_test_wallet, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"wallet_deposit_lock_b", test_wallet_deposit_lock_b, setup_test_wallet,
     teardown_test_wallet, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"wallet_deposit_spent", test_wallet_deposit_spent, setup_test_wallet,
     teardown_test_wallet, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"wallet_deposit_proof", test_wallet_deposit_proof, setup_test_wallet,
     teardown_test_wallet, MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};

extern "C" const MunitTest *get_wallet_tests() { return tests; }
