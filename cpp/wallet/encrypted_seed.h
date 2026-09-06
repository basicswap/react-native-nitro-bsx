/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "crypto/chacha20poly1305.h"
#include "crypto/secure_bytes.h"

#include <cstdint>
#include <vector>

namespace bsx {

// A password-encrypted seed, stored as
//   salt[16] || nonce[12] || iterations[4 LE] || ciphertext || tag[16]
// The 32 byte header is authenticated as additional data, so a flipped
// iteration count fails the tag rather than silently deriving another key.
namespace encrypted_seed {

const size_t SALT_LEN = 16;
const size_t NONCE_LEN = 12;
const size_t ITERATIONS_LEN = 4;
const size_t HEADER_LEN = SALT_LEN + NONCE_LEN + ITERATIONS_LEN;
const size_t OVERHEAD = HEADER_LEN + AEADChaCha20Poly1305::EXPANSION;

const uint32_t DEFAULT_ITERATIONS = 600000;
// Bounds an attacker-supplied envelope: without it a stored count of 2^32-1
// turns opening a wallet into an indefinite hang.
const uint32_t MAX_ITERATIONS = 10000000;

// 0 ok, 1 bad argument or no entropy, 2 authentication failed.
int encrypt(std::vector<unsigned char> &out, const unsigned char *seed, size_t seed_len,
            const SecureString &password, uint32_t iterations = DEFAULT_ITERATIONS);
int decrypt(secure_bytes &out, const std::vector<unsigned char> &envelope,
            const SecureString &password);
// 0 for an envelope too short to hold one
uint32_t iterations(const std::vector<unsigned char> &envelope);

} // namespace encrypted_seed
} // namespace bsx
