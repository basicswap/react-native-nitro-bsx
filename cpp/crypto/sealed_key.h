/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "crypto/chacha20poly1305.h"
#include "crypto/secure_bytes.h"

#include <cstddef>
#include <vector>

namespace bsx {

// A key sealed under a wrapping key the module derives, stored as
//   nonce[12] || ciphertext || tag[16]
// No password stretching: the wrapping key is already uniformly random, unlike
// the seed envelope's passphrase.  Callers pass the row's identity as aad so a
// blob cannot be moved to another row or swap.
namespace sealed_key {

const size_t NONCE_LEN = 12;
const size_t WRAP_KEY_LEN = AEADChaCha20Poly1305::KEYLEN;
const size_t OVERHEAD = NONCE_LEN + AEADChaCha20Poly1305::EXPANSION;

int seal(std::vector<unsigned char> &out, const unsigned char *wrap_key /* WRAP_KEY_LEN */,
         const unsigned char *plain, size_t plain_len, const unsigned char *aad, size_t aad_len);

// 0 ok, 1 bad argument, 2 authentication failed.
int unseal(secure_bytes &out, const unsigned char *wrap_key /* WRAP_KEY_LEN */,
           const std::vector<unsigned char> &sealed, const unsigned char *aad, size_t aad_len);

} // namespace sealed_key
} // namespace bsx
