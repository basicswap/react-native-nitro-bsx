/*Copyright (c) 2025 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "int.h"
#include <compat/endian.h>
#include <cstdint>
#include <cstring>

namespace bsx {
int decode_compactsize(uint32_t &out, const unsigned char *data, size_t len)
{
    if (len < 1)
        return 0;
    if (*data < 0xfd) {
        out = *data;
        return 1;
    }
    // Non-canonical sizes are refused, as nodes refuse them, and 0xff sizes don't fit 32 bits
    if (*data == 0xfd && len >= 3) {
        uint16_t t;
        memcpy(&t, data + 1, 2);
        out = le16toh_internal(t);
        return out < 0xfd ? 0 : 3;
    }
    if (*data == 0xfe && len >= 5) {
        uint32_t t;
        memcpy(&t, data + 1, 4);
        out = le32toh_internal(t);
        return out <= 0xffff ? 0 : 5;
    }
    return 0;
}

int encode_compactsize(unsigned char *out, uint32_t v)
{
    if (v < 0xfd) {
        *out = v;
        return 1;
    }
    if (v <= 0xffff) {
        *out = 0xFD;
        uint16_t t = htole16_internal(v);
        memcpy(out + 1, &t, 2);
        return 3;
    }
    *out = 0xFE;
    uint32_t t = htole32_internal(v);
    memcpy(out + 1, &t, 4);
    return 5;
}

int bytes_compactsize(uint64_t v)
{
    if (v < 0xfd) {
        return 1;
    }
    if (v <= 0xffff) {
        return 3;
    }
    if (v <= 0xffffffff) {
        return 5;
    }
    return 9;
}

int decode_varint(uint32_t &out, const unsigned char *data, size_t len)
{
    out = 0;
    int nb = 0;
    for (size_t i = 0; i < len; ++i) {
        unsigned char b = *data;
        out += (uint32_t)(b & 0x7F) << (nb * 7);
        nb++;
        data++;
        if (!(b & 0x80)) {
            break;
        }
        if (nb >= 4 || i == len - 1) {
            return -1; // Too many bytes
        }
    }
    return nb;
}

int decode_varint(int64_t &out, const unsigned char *data, size_t len)
{
    out = 0;
    int nb = 0;
    for (size_t i = 0; i < len; ++i) {
        unsigned char b = *data;
        out += (int64_t)(b & 0x7F) << (nb * 7);
        nb++;
        data++;
        if (!(b & 0x80)) {
            break;
        }
        if (nb >= 8 || i == len - 1) {
            return -1; // Too many bytes
        }
    }
    return nb;
}

int encode_varint(unsigned char *out, uint32_t v)
{
    int nb = 0;
    while (v > 0x7F) {
        *out = (v & 0x07F) | 0x80;
        v = v >> 7;
        nb++;
        out++;
    }
    *out = v;
    nb++;
    return nb;
}
} // namespace bsx
