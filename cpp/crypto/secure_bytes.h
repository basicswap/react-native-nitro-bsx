/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "support/allocators/secure.h"

#include <span>
#include <vector>

namespace bsx {

using secure_bytes = std::vector<unsigned char, secure_allocator<unsigned char>>;

} // namespace bsx
