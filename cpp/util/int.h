/*Copyright (c) 2025 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include <cstddef>
#include <cstdint>

namespace bsx {
int decode_compactsize(uint32_t &out, const unsigned char *data, size_t len);
int encode_compactsize(unsigned char *out, uint32_t v);
int bytes_compactsize(uint64_t v);

int decode_varint(uint32_t &out, const unsigned char *data, size_t len);
int decode_varint(int64_t &out, const unsigned char *data, size_t len);
int encode_varint(unsigned char *out, uint32_t v);
} // namespace bsx
