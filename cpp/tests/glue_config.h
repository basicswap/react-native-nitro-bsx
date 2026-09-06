/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "contrib/nlohmann/json.hpp"

#include <filesystem>
#include <fstream>
#include <string>

inline const std::string TEST_BRIDGE_PUBKEY =
    "02af84fc6f5f1ad0b8b58172a0097270fa1525d2fb6fd98473c61dc7384e83c85d";

inline void writeGlueKey(const std::string &dir, const std::string &pubkey_hex = TEST_BRIDGE_PUBKEY)
{
    const std::string path = dir + "/config.json";
    nlohmann::json config = {{"chain", "regtest"}, {"client", "test"}};
    if (std::filesystem::exists(path)) {
        std::ifstream f(path);
        config = nlohmann::json::parse(f, nullptr, false);
        if (config.is_discarded() || !config.is_object()) {
            return;
        }
    }
    config["bridge_pubkey"] = pubkey_hex;
    std::filesystem::create_directories(dir);
    std::ofstream(path) << config.dump();
}
