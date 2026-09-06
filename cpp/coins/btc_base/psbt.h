/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "coins/primitives.h"

#include <cstdint>
#include <map>
#include <vector>

namespace bsx {
namespace btc_base {

namespace PsbtGlobalTypes {
enum PsbtGlobalTypes {
    TX_VERSION = 0x02,
    FALLBACK_LOCKTIME = 0x03,
    INPUT_COUNT = 0x04,
    OUTPUT_COUNT = 0x05,
    VERSION = 0xfb,
};
}

// One global key-value pair, for the fields a chain requires beyond BIP370.
struct PsbtGlobal {
    unsigned char m_type;
    std::vector<unsigned char> m_value;
};

/**
 * Serialise tx and the prevouts it spends as a PSBTv2, for a host that will sign
 * it.  prevouts is keyed by input index and must cover every input.
 *
 * v2 rather than v0 because the only consumer, lnd, cannot read a v0 packet it
 * did not write itself.  Each input carries a witness utxo and nothing else: the
 * host resolves the key from the prevout script.
 *
 * The transaction the host extracts must come back byte-identical, or its txid
 * moves and the module is watching the chain for one that will never appear.
 * Version and locktime survive only because they are written as globals, and
 * input and output order only because psbt entries are positional.
 *
 * @return 0 on success
 */
int makePsbtV2(std::vector<unsigned char> &out, const bsx::Transaction &tx,
               const std::map<int, bsx::SwapInput> &prevouts,
               const std::vector<PsbtGlobal> &extra_globals = {});

} // namespace btc_base
} // namespace bsx
