/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "primitives.h"

#include <crypto/scrypt.h>
#include <uint256.h>

namespace bsx {
namespace ltc {

int BlockHeader::getPoWHash(uint256 &pow_hash) const
{
    scrypt_1024_1_1_256((const char *)&m_version, (char *)pow_hash.data());
    return 0;
}

} // namespace ltc
} // namespace bsx
