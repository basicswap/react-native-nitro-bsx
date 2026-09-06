/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include <cstdint>
#include <ostream>

#include "span.h"

namespace epee {
struct to_hex {
    static void formatted(std::ostream &out, const span<const std::uint8_t> src)
    {
        static constexpr char hex[] = "0123456789abcdef";
        out.put('<');
        for (const std::uint8_t byte : src) {
            out.put(hex[byte >> 4]);
            out.put(hex[byte & 0x0F]);
        }
        out.put('>');
    }
};
} // namespace epee
