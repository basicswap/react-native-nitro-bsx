/*Copyright (c) 2025-2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "munit.h"

#include "coin_config.h"

#include "util/log.h"

#include <filesystem>
#include <psa/crypto.h>
#include <stdlib.h>

namespace fs = std::filesystem;

extern "C" const MunitTest *get_primitives_tests();
extern "C" const MunitTest *get_litecoin_tests();
extern "C" const MunitTest *get_coins_interface_tests();
extern "C" const MunitTest *get_verify_sc_lock_tx_tests();
#if BSX_COIN_PART
extern "C" const MunitTest *get_particl_tests();
#endif
#if BSX_COIN_FIRO
extern "C" const MunitTest *get_firo_tests();
#endif
#if BSX_COIN_XMR
extern "C" const MunitTest *get_xmr_tests();
#endif
#if BSX_WALLET_XMR
extern "C" const MunitTest *get_xmr_daemon_tests();
extern "C" const MunitTest *get_xmr_scanner_tests();
extern "C" const MunitTest *get_xmr_rig_tests();
extern "C" const MunitTest *get_xmr_spend_tests();
extern "C" const MunitTest *get_xmr_module_tests();
extern "C" const MunitTest *get_xmr_chain_tests();
#endif
extern "C" const MunitTest *get_electrum_tests();
extern "C" const MunitTest *get_node_client_tests();
extern "C" const MunitTest *get_tls_tests();
extern "C" const MunitTest *get_socks5_tests();
extern "C" const MunitTest *get_tor_tests();
extern "C" const MunitTest *get_websocket_tests();
extern "C" const MunitTest *get_nostr_tests();
extern "C" const MunitTest *get_smsg_tests();
extern "C" const MunitTest *get_smsg_pow_tests();
extern "C" const MunitTest *get_non_protobuf_tests();
extern "C" const MunitTest *get_module_tests();
extern "C" const MunitTest *get_fees_tests();
extern "C" const MunitTest *get_other_tests();
extern "C" const MunitTest *get_crypto_tests();
extern "C" const MunitTest *get_chacha20_tests();
extern "C" const MunitTest *get_sha512_tests();
extern "C" const MunitTest *get_extkey_tests();
extern "C" const MunitTest *get_mnemonic_tests();
extern "C" const MunitTest *get_encrypted_seed_tests();
extern "C" const MunitTest *get_schema_tests();
extern "C" const MunitTest *get_resume_tests();
extern "C" const MunitTest *get_recovery_tests();
extern "C" const MunitTest *get_confirm_tests();
extern "C" const MunitTest *get_wallet_tests();

// Each test file exposes its full, NULL-terminated MunitTest array via
// get_*_tests(); wrap each as a leaf suite so munit walks the whole array to the
// terminator.
static MunitSuite primitives_group[] = {
    {(char *)"", const_cast<MunitTest *>(get_primitives_tests()), NULL, 1, MUNIT_SUITE_OPTION_NONE},
    {(char *)"", const_cast<MunitTest *>(get_litecoin_tests()), NULL, 1, MUNIT_SUITE_OPTION_NONE},
    {NULL, NULL, NULL, 0, MUNIT_SUITE_OPTION_NONE}};

static MunitSuite coins_group[] = {
    {(char *)"", const_cast<MunitTest *>(get_coins_interface_tests()), NULL, 1,
     MUNIT_SUITE_OPTION_NONE},
    {(char *)"", const_cast<MunitTest *>(get_verify_sc_lock_tx_tests()), NULL, 1,
     MUNIT_SUITE_OPTION_NONE},
#if BSX_COIN_PART
    {(char *)"", const_cast<MunitTest *>(get_particl_tests()), NULL, 1, MUNIT_SUITE_OPTION_NONE},
#endif
#if BSX_COIN_FIRO
    {(char *)"", const_cast<MunitTest *>(get_firo_tests()), NULL, 1, MUNIT_SUITE_OPTION_NONE},
#endif
#if BSX_COIN_XMR
    {(char *)"", const_cast<MunitTest *>(get_xmr_tests()), NULL, 1, MUNIT_SUITE_OPTION_NONE},
#endif
#if BSX_WALLET_XMR
    {(char *)"", const_cast<MunitTest *>(get_xmr_scanner_tests()), NULL, 1,
     MUNIT_SUITE_OPTION_NONE},
    {(char *)"", const_cast<MunitTest *>(get_xmr_rig_tests()), NULL, 1, MUNIT_SUITE_OPTION_NONE},
    {(char *)"", const_cast<MunitTest *>(get_xmr_spend_tests()), NULL, 1, MUNIT_SUITE_OPTION_NONE},
    {(char *)"", const_cast<MunitTest *>(get_xmr_module_tests()), NULL, 1, MUNIT_SUITE_OPTION_NONE},
    {(char *)"", const_cast<MunitTest *>(get_xmr_chain_tests()), NULL, 1, MUNIT_SUITE_OPTION_NONE},
#endif
    {NULL, NULL, NULL, 0, MUNIT_SUITE_OPTION_NONE}};

static MunitSuite network_group[] = {
    {(char *)"", const_cast<MunitTest *>(get_electrum_tests()), NULL, 1, MUNIT_SUITE_OPTION_NONE},
    {(char *)"", const_cast<MunitTest *>(get_node_client_tests()), NULL, 1,
     MUNIT_SUITE_OPTION_NONE},
    {(char *)"", const_cast<MunitTest *>(get_tls_tests()), NULL, 1, MUNIT_SUITE_OPTION_NONE},
    {(char *)"", const_cast<MunitTest *>(get_socks5_tests()), NULL, 1, MUNIT_SUITE_OPTION_NONE},
    {(char *)"", const_cast<MunitTest *>(get_tor_tests()), NULL, 1, MUNIT_SUITE_OPTION_NONE},
    {(char *)"", const_cast<MunitTest *>(get_websocket_tests()), NULL, 1, MUNIT_SUITE_OPTION_NONE},
    {(char *)"", const_cast<MunitTest *>(get_nostr_tests()), NULL, 1, MUNIT_SUITE_OPTION_NONE},
    {(char *)"", const_cast<MunitTest *>(get_smsg_tests()), NULL, 1, MUNIT_SUITE_OPTION_NONE},
    {(char *)"", const_cast<MunitTest *>(get_smsg_pow_tests()), NULL, 1, MUNIT_SUITE_OPTION_NONE},
    {(char *)"", const_cast<MunitTest *>(get_non_protobuf_tests()), NULL, 1,
     MUNIT_SUITE_OPTION_NONE},
#if BSX_WALLET_XMR
    {(char *)"", const_cast<MunitTest *>(get_xmr_daemon_tests()), NULL, 1, MUNIT_SUITE_OPTION_NONE},
#endif
    {NULL, NULL, NULL, 0, MUNIT_SUITE_OPTION_NONE}};

static MunitSuite module_group[] = {
    {(char *)"", const_cast<MunitTest *>(get_module_tests()), NULL, 1, MUNIT_SUITE_OPTION_NONE},
    {(char *)"", const_cast<MunitTest *>(get_fees_tests()), NULL, 1, MUNIT_SUITE_OPTION_NONE},
    {(char *)"", const_cast<MunitTest *>(get_schema_tests()), NULL, 1, MUNIT_SUITE_OPTION_NONE},
    {(char *)"", const_cast<MunitTest *>(get_resume_tests()), NULL, 1, MUNIT_SUITE_OPTION_NONE},
    {(char *)"", const_cast<MunitTest *>(get_recovery_tests()), NULL, 1, MUNIT_SUITE_OPTION_NONE},
    {(char *)"", const_cast<MunitTest *>(get_confirm_tests()), NULL, 1, MUNIT_SUITE_OPTION_NONE},
    {(char *)"", const_cast<MunitTest *>(get_wallet_tests()), NULL, 1, MUNIT_SUITE_OPTION_NONE},
    {NULL, NULL, NULL, 0, MUNIT_SUITE_OPTION_NONE}};

static MunitSuite general_group[] = {
    {(char *)"", const_cast<MunitTest *>(get_other_tests()), NULL, 1, MUNIT_SUITE_OPTION_NONE},
    {(char *)"", const_cast<MunitTest *>(get_crypto_tests()), NULL, 1, MUNIT_SUITE_OPTION_NONE},
    {(char *)"", const_cast<MunitTest *>(get_chacha20_tests()), NULL, 1, MUNIT_SUITE_OPTION_NONE},
    {(char *)"", const_cast<MunitTest *>(get_sha512_tests()), NULL, 1, MUNIT_SUITE_OPTION_NONE},
    {(char *)"", const_cast<MunitTest *>(get_extkey_tests()), NULL, 1, MUNIT_SUITE_OPTION_NONE},
    {(char *)"", const_cast<MunitTest *>(get_mnemonic_tests()), NULL, 1, MUNIT_SUITE_OPTION_NONE},
    {(char *)"", const_cast<MunitTest *>(get_encrypted_seed_tests()), NULL, 1,
     MUNIT_SUITE_OPTION_NONE},
    {NULL, NULL, NULL, 0, MUNIT_SUITE_OPTION_NONE}};

static MunitSuite sub_suites[] = {
    {(char *)"primitives/", NULL, primitives_group, 1, MUNIT_SUITE_OPTION_NONE},
    {(char *)"coins/", NULL, coins_group, 1, MUNIT_SUITE_OPTION_NONE},
    {(char *)"network/", NULL, network_group, 1, MUNIT_SUITE_OPTION_NONE},
    {(char *)"module/", NULL, module_group, 1, MUNIT_SUITE_OPTION_NONE},
    {(char *)"general/", NULL, general_group, 1, MUNIT_SUITE_OPTION_NONE},
    {NULL, NULL, NULL, 0, MUNIT_SUITE_OPTION_NONE}};

static const MunitSuite test_suite = {(char *)"" /* suite prefix */, NULL /* top-level tests */,
                                      sub_suites, 1 /* iterations */, MUNIT_SUITE_OPTION_NONE};

int main(int argc, char *argv[MUNIT_ARRAY_PARAM(argc + 1)])
{
    // Some tests parse a certificate directly, which psa has to be up for.
    psa_crypto_init();

    // munit prints a test's stderr only for a failure or with --show-stderr
    bsx::SetLogStream(stderr);
    const char *env_log_level = getenv("MBSX_LOG_LEVEL");
    bsx::SetLogLevel(env_log_level ? atoi(env_log_level) : bsx::LOG_ERROR);

    std::string test_path = "/tmp/mbsx_unittests";
    if (fs::is_directory(test_path)) {
        try {
            fs::remove_all(test_path);
        } catch (fs::filesystem_error const &ex) {
            fprintf(stderr, "Error deleting directory: %s\n", ex.what());
            exit(1);
        }
    }
    int rv = munit_suite_main(&test_suite, (void *)"mbsx", argc, argv);
    if (rv) {
        fprintf(stderr, "\033[31mTESTS FAILED!\033[0m\n");
    } else {
        printf("\033[32mTESTS PASSED\033[0m\n");
    }
    return rv;
}
