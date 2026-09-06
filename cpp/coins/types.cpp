/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "types.h"
#include "util/str.h"

#include <cstring>

namespace bsx {

namespace Coins {
// Every enum value, not only the coins this build implements: a stored row or a
// received message naming one must still be readable.
struct CoinTicker {
    int coin_type;
    const char *ticker;
};

static const CoinTicker ticker_map[] = {
    {PART, "PART"},
    {BTC, "BTC"},
    {LTC, "LTC"},
    {DCR, "DCR"},
    {NMC, "NMC"},
    {XMR, "XMR"},
    {WOW, "WOW"},
    {PART_BLIND, "PART_BLIND"},
    {PART_ANON, "PART_ANON"},
    {PIVX, "PIVX"},
    {DASH, "DASH"},
    {FIRO, "FIRO"},
    {NAV, "NAV"},
    {LTC_MWEB, "LTC_MWEB"},
    {BCH, "BCH"},
    {DOGE, "DOGE"},
};

const char *to_str(int coin_type)
{
    for (const auto &entry : ticker_map) {
        if (entry.coin_type == coin_type) {
            return entry.ticker;
        }
    }
    return "Unknown";
}

int from_str(const char *coin_ticker)
{
    for (const auto &entry : ticker_map) {
        if (0 == bsx::strnicmp(entry.ticker, coin_ticker, strlen(entry.ticker) + 1)) {
            return entry.coin_type;
        }
    }
    return 0;
}
} // namespace Coins

} // namespace bsx
