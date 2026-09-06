/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "crypto/random.h"

#include "util/log.h"
#include "util/random.h"

#include <cstdlib>

extern "C" void generate_random_bytes_not_thread_safe(size_t n, void *result)
{
    if (0 != bsx::get_strong_random_bytes(static_cast<unsigned char *>(result), n)) {
        LOGE("generate_random_bytes_not_thread_safe: get_strong_random_bytes failed");
        abort();
    }
}

extern "C" void add_extra_entropy_not_thread_safe(const void *, size_t) {}
