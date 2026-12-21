/*Copyright (c) 2025 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include <cassert>
#include <chrono>
#include <cstdio>
#include <iostream>
#include <memory>
#include <signal.h>
#include <stdlib.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include "BSXModule.h"
#include "arith_uint256.h"
#include "coins/types.h"
#include "crypto/util.h"
#include "debug_rpc.h"
#include "messages_npb.h"
#include "network/bridge.h"
#include "smsg.h"
#include "uint256.h"
#include "util/json.h"
#include "util/log.h"
#include "util/rpc.h"
#include "util/str.h"
#include "util/tinyformat.h"

#include <contrib/nlohmann/json.hpp>

using nlohmann::json;

bool g_running{true};
bsx::BSXModule *g_module{NULL};

void handle_sigint(int sig)
{
    LOGI("Caught SIGINT (%d)", sig);
    g_running = false;
}

int main(int argc, char **argv)
{
    std::unique_ptr<bsx::DebugRpcServer> rpc_server;
    bsx::BSXModule module;
    g_module = &module;

    std::string datadir = "/tmp/mbsx";
    std::string restore_date;
    std::vector<std::string> restore_refunds;
    for (int i = 1; i < argc; i++) {
        std::string arg = argv[i];
        if (arg == "--datadir" && i + 1 < argc) {
            datadir = argv[i + 1];
            i++;
        } else if (arg == "--restore-date" && i + 1 < argc) {
            restore_date = argv[i + 1];
            i++;
        } else if (arg == "--restore-refund" && i + 1 < argc) {
            restore_refunds.push_back(argv[i + 1]);
            i++;
        } else if (arg == "--help") {
            printf("Usage: %s\n", argv[0]);
            printf("\n--help               Print help.\n");
            printf("\n--datadir <path>     Data directory.\n");
            printf("\n--restore-date <yyyy-mm-dd>\n"
                   "                     Restore the key from a mnemonic read from stdin, made\n"
                   "                     on this UTC date, into a data directory with no key.\n");
            printf("\n--restore-refund <coin>=<address>\n"
                   "                     Where the coin's recovered deposits are refunded, with\n"
                   "                     --restore-date. Repeat it for each coin.\n");
            return 0;
        }
    }

    LOGD("Datadir: %s", datadir.c_str());
    module.setDataDir(datadir);
    if (!restore_date.empty()) {
        if (isatty(STDIN_FILENO)) {
            printf("Mnemonic: ");
            fflush(stdout);
        }
        std::string line;
        const bool read = (bool)std::getline(std::cin, line);
        const bsx::SecureString mnemonic(line.begin(), line.end());
        bsx::memory_cleanse(line.data(), line.size());
        if (!read) {
            LOGE("No mnemonic on stdin.");
            return 1;
        }
        const int rv_restore =
            module.setRestoreMnemonic(mnemonic, restore_date, bsx::SecureString(), false);
        if (rv_restore != 0) {
            LOGE("%s", rv_restore == 1   ? "The mnemonic does not decode."
                       : rv_restore == 2 ? "The restore date is not a UTC yyyy-mm-dd up to today."
                                         : "The restore was refused.");
            return 1;
        }
    }
    for (const auto &refund : restore_refunds) {
        const size_t eq = refund.find('=');
        const int coin_type =
            eq == std::string::npos ? 0 : module.coinTypeFromTicker(refund.substr(0, eq).c_str());
        if (coin_type == 0 ||
            0 != module.setRestoreRefundAddress(coin_type, refund.substr(eq + 1))) {
            LOGE("--restore-refund %s: needs --restore-date and a known <coin>=<address>.",
                 refund.c_str());
            return 1;
        }
    }
    int rv = module.initialise();
    if (0 != rv) {
        LOGE("BSX module failed to initialise: %d.", rv);
        return rv;
    }

    if (signal(SIGINT, handle_sigint) == SIG_ERR) {
        LOGE("signal failed: %s.", strerror(errno));
        return 1;
    }

    if (module.m_settings.m_debug_rpc_port) {
        size_t port = module.m_settings.m_debug_rpc_port;
        rpc_server = std::make_unique<bsx::DebugRpcServer>(*g_module);
        rpc_server->start(port);
    }

    int count = 0;
    while (g_running) {
        sleep(1);
        count++;
        if (count % 10 == 0) {
            LOGI("BSXStandalone looping, ctrl+c to exit.");
        }
    }

    if (rpc_server) {
        rpc_server->stop();
    }
    module.finalise();

    LOGI("Done.");
    return 0;
}
