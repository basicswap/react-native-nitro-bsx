/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include <coins/btc_base/primitives.h>

namespace bsx {
namespace ltc {

class BlockHeader : public bsx::btc_base::BlockHeader {
  public:
    int getPoWHash(uint256 &pow_hash) const;
};

} // namespace ltc
} // namespace bsx
