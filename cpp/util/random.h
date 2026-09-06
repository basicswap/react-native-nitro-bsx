/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include <cstddef>
#include <random>

namespace bsx {

// Salts, nonces and key material. Unlike RandomContext below this is a CSPRNG.
int get_strong_random_bytes(unsigned char *out, size_t len);
int get_strong_random_int(int &out, int min, int max);

// Use for pseudorandomness only
class RandomContext {
  public:
    int initialise();
    int initialise(int seed);
    int randomInt();
    int randomInt(int min, int max);
    int64_t randomInt64(int64_t min, int64_t max);

    std::mt19937 m_generator;
    std::mt19937_64 m_generator_64;
};
} // namespace bsx
