/*Copyright (c) 2025-2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "messages_npb.h"
#include "util/log.h"

#include <cstdint>
#include <cstdlib>
#include <map>
#include <memory>
#include <vector>

using namespace bsx::npb;

static std::unique_ptr<NonProtobuf> makeMessage(uint8_t kind)
{
    switch (kind % 19) {
        case 0:
            return std::make_unique<Handshake>();
        case 1:
            return std::make_unique<BridgedOffer>();
        case 2:
            return std::make_unique<BridgeAccept>();
        case 3:
            return std::make_unique<PrivateOffer>();
        case 4:
            return std::make_unique<PrivateAccept>();
        case 5:
            return std::make_unique<SwapLockSigs>();
        case 6:
            return std::make_unique<ServerSettings>();
        case 7:
            return std::make_unique<DebugCoins>();
        case 8:
            return std::make_unique<SwapRequest>();
        case 9:
            return std::make_unique<SwapSetup>();
        case 10:
            return std::make_unique<SwapSign>();
        case 11:
            return std::make_unique<RequestRevoke>();
        case 12:
            return std::make_unique<BridgedOfferRevoke>();
        case 13:
            return std::make_unique<HeaderRootRequest>();
        case 14:
            return std::make_unique<HeaderRoot>();
        case 15:
            return std::make_unique<SwapRelease>();
        case 16:
            return std::make_unique<BlockHeader>();
        case 17:
            return std::make_unique<Ack>();
        default:
            return std::make_unique<CoinPrices>();
    }
}

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
    bsx::SetLogLevel(bsx::LOG_ERROR + 1);
    return 0;
}

// The first byte picks the message class, the rest is its encoding. Whatever
// parses must re-encode to bytes that parse back to the same encoding.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1) {
        return 0;
    }
    auto message = makeMessage(data[0]);
    if (0 != message->from_bytes(data + 1, size - 1)) {
        return 0;
    }
    if (auto *prices = dynamic_cast<CoinPrices *>(message.get())) {
        std::map<int, int64_t> unpacked;
        prices->unpack(unpacked);
    }
    if (auto *settings = dynamic_cast<ServerSettings *>(message.get())) {
        std::vector<FeeRule> rules;
        settings->unpackFeeRules(rules);
    }
    if (auto *offer = dynamic_cast<PrivateOffer *>(message.get())) {
        std::vector<FeeOutput> outputs;
        unpackFeeOutputs(outputs, offer->fee_outputs);
    }
    if (auto *offer = dynamic_cast<BridgedOffer *>(message.get())) {
        std::vector<FeeOutput> outputs;
        unpackFeeOutputs(outputs, offer->fee_outputs);
    }
    std::vector<unsigned char> encoded;
    if (0 != message->to_bytes(encoded)) {
        abort();
    }
    auto again = makeMessage(data[0]);
    std::vector<unsigned char> reencoded;
    if (0 != again->from_bytes(encoded.data(), encoded.size()) || 0 != again->to_bytes(reencoded) ||
        reencoded != encoded) {
        abort();
    }
    return 0;
}
