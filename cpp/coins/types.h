/*Copyright (c) 2025-2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include <string>

namespace bsx {

namespace Curves {
enum Curves {
    secp256k1 = 1,
    ed25519 = 2,
};
} // namespace Curves

namespace Coins {
enum Coins {
    PART = 1,
    BTC = 2,
    LTC = 3,
    DCR = 4,
    NMC = 5,
    XMR = 6,
    PART_BLIND = 7,
    PART_ANON = 8,
    WOW = 9,
    PIVX = 11,
    DASH = 12,
    FIRO = 13,
    NAV = 14,
    LTC_MWEB = 15,
    BCH = 17,
    DOGE = 18,
};
const char *to_str(int coin_type);
int from_str(const char *coin_ticker);
} // namespace Coins

} // namespace bsx
