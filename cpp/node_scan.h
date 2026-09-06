/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace bsx {

// What a node client's scan has found, kept by the module so a start resumes it
struct NodeScan {
    struct Watch {
        int64_t m_since{0};
        int m_from{-1};
    };
    struct Output {
        std::string m_txid;
        int m_n{0};
        std::vector<unsigned char> m_script;
        int64_t m_value{0};
        int m_height{0};
        std::string m_spent_by;
        int m_spent_height{-1};
    };
    // The newest last: its height is the scan's
    std::map<int, std::string> m_block_hashes;
    std::map<std::vector<unsigned char>, Watch> m_watches;
    std::vector<Output> m_outputs;
};

} // namespace bsx
