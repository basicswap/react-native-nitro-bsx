/*Copyright (c) 2025-2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include <cstddef>

namespace bsx {
int sha256(unsigned char *out, const unsigned char *data, size_t data_len);
int double_sha256(unsigned char *out, const unsigned char *data, size_t data_len);
int ripemd160(unsigned char *out, const unsigned char *data, size_t data_len);
int get_pubkeyid(unsigned char *out /* 20 bytes */,
                 const unsigned char *pubkey_data /* 33 bytes */);
int memcmp_nta(const void *cs, const void *ct, size_t count);
void memcpy_reverse(void *d, const void *s, size_t count);
void memory_cleanse(void *ptr, size_t len);

// Wipes a stack buffer on every exit path, which matters in functions that
// return from a dozen places after deriving key material.
class MemoryCleanser {
  public:
    MemoryCleanser(void *ptr, size_t len) : m_ptr(ptr), m_len(len) {}
    ~MemoryCleanser() { memory_cleanse(m_ptr, m_len); }
    MemoryCleanser(const MemoryCleanser &) = delete;
    MemoryCleanser &operator=(const MemoryCleanser &) = delete;

  private:
    void *m_ptr;
    size_t m_len;
};
} // namespace bsx
