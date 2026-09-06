/*Copyright (c) 2025-2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "coins/btc_base/primitives.h"
#include "util/log.h"
#if defined(FUZZ_LTC)
#include "coins/ltc/ltc.h"
#include "coins/ltc/primitives.h"
#endif
#if defined(FUZZ_PART)
#include "coins/part/primitives.h"
#endif
#if defined(FUZZ_FIRO)
#include "coins/firo/primitives.h"
#endif

#include <cstdint>
#include <cstdlib>
#include <memory>
#include <vector>

static constexpr int64_t FIRO_PROGPOW_START_TIME = 1635228000;

static std::unique_ptr<bsx::Transaction> makeTransaction(uint8_t coin)
{
    switch (coin) {
#if defined(FUZZ_LTC)
        case 1:
            return std::make_unique<bsx::ltc::Transaction>();
#endif
#if defined(FUZZ_PART)
        case 2:
            return std::make_unique<bsx::part::Transaction>();
#endif
#if defined(FUZZ_FIRO)
        case 3:
            return std::make_unique<bsx::firo::Transaction>();
#endif
        default:
            return std::make_unique<bsx::btc_base::Transaction>();
    }
}

static std::unique_ptr<bsx::BlockHeader> makeHeader(uint8_t coin)
{
    switch (coin) {
#if defined(FUZZ_LTC)
        case 1:
            return std::make_unique<bsx::ltc::BlockHeader>();
#endif
#if defined(FUZZ_PART)
        case 2:
            return std::make_unique<bsx::part::BlockHeader>();
#endif
#if defined(FUZZ_FIRO)
        case 3:
            return std::make_unique<bsx::firo::BlockHeader>(FIRO_PROGPOW_START_TIME);
#endif
        default:
            return std::make_unique<bsx::btc_base::BlockHeader>();
    }
}

static void fuzzTransaction(uint8_t coin, bool allow_witness, const uint8_t *data, size_t size)
{
    auto tx = makeTransaction(coin);
    if (tx->from_bytes(data, size, allow_witness) <= 0) {
        return;
    }
    unsigned char txid[32];
    tx->getTxid(txid);
    std::vector<unsigned char> encoded;
    if (tx->to_bytes(encoded) < 1 || encoded.size() != (size_t)tx->get_bytes_size()) {
        abort();
    }
    // Without inputs the encoding reads as a segwit marker (BIP144), so it can't round trip
    if (tx->m_vin.empty()) {
        return;
    }
    auto again = makeTransaction(coin);
    std::vector<unsigned char> reencoded;
    if (again->from_bytes(encoded.data(), encoded.size(), allow_witness) <= 0 ||
        again->to_bytes(reencoded) < 1 || reencoded != encoded) {
        abort();
    }
}

static void fuzzHeader(uint8_t coin, const uint8_t *data, size_t size)
{
    auto header = makeHeader(coin);
    if (header->from_bytes(data, size) <= 0) {
        return;
    }
    uint256 block_hash;
    header->getBlockHash(block_hash);
    std::vector<unsigned char> encoded;
    if (header->to_bytes(encoded) < 1) {
        abort();
    }
    auto again = makeHeader(coin);
    std::vector<unsigned char> reencoded;
    if (again->from_bytes(encoded.data(), encoded.size()) <= 0 || again->to_bytes(reencoded) < 1 ||
        reencoded != encoded) {
        abort();
    }
}

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
    bsx::SetLogLevel(bsx::LOG_ERROR + 1);
    return 0;
}

// The first byte picks a transaction or a header, the coin, and for a
// transaction whether witness data is allowed.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1) {
        return 0;
    }
    const uint8_t coin = (data[0] >> 1) & 3;
    if (data[0] & 1) {
        fuzzHeader(coin, data + 1, size - 1);
    } else {
        fuzzTransaction(coin, data[0] & 8, data + 1, size - 1);
    }
    return 0;
}
