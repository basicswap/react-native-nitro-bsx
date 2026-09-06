/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "random.h"
#include "log.h"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <bcrypt.h>
#else
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#endif

namespace bsx {

#ifdef _WIN32
int get_strong_random_bytes(unsigned char *out, size_t len)
{
    const NTSTATUS st = BCryptGenRandom(nullptr, out, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (!BCRYPT_SUCCESS(st)) {
        LOGE("BCryptGenRandom failed: 0x%08lx", (unsigned long)st);
        return 1;
    }
    return 0;
}
#else
// urandom rather than random: on Linux and Android the two draw from the same
// pool once seeded, and random blocks on an entropy estimate that says nothing
// useful about the quality of the bytes.
int get_strong_random_bytes(unsigned char *out, size_t len)
{
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd == -1) {
        LOGE("Error opening /dev/urandom");
        return 1;
    }
    size_t offset = 0;
    while (offset < len) {
        ssize_t bytes_read = read(fd, out + offset, len - offset);
        if (bytes_read < 0) {
            if (errno == EINTR) {
                continue;
            }
            LOGE("Error reading /dev/urandom");
            close(fd);
            return 1;
        }
        if (bytes_read == 0) {
            LOGE("Unexpected EOF on /dev/urandom");
            close(fd);
            return 1;
        }
        offset += (size_t)bytes_read;
    }
    close(fd);
    return 0;
}
#endif

int get_strong_random_int(int &out, int min, int max)
{
    if (max < min) {
        return 1;
    }
    const uint64_t range = (uint64_t)((int64_t)max - min) + 1;
    const uint64_t limit = (1ULL << 32) - (1ULL << 32) % range;
    uint32_t r;
    do {
        if (0 != get_strong_random_bytes((unsigned char *)&r, sizeof(r))) {
            return 1;
        }
    } while (r >= limit);
    out = (int)(min + (int64_t)(r % range));
    return 0;
}

int RandomContext::initialise()
{
    LOGI("Seeding random generator from entropy");
#ifdef __EMSCRIPTEN__
    // libc++'s random_device reports no entropy on wasm although it draws from
    // crypto.getRandomValues; seed from the same source directly.
    uint32_t seeds[2];
    if (get_strong_random_bytes((unsigned char *)seeds, sizeof(seeds)) != 0) {
        LOGE("Random device has no entropy.");
        return 1;
    }
    m_generator.seed(seeds[0]);
    m_generator_64.seed(seeds[1]);
#else
    std::random_device rd;
    if (rd.entropy() == 0.0) {
        LOGE("Random device has no entropy.");
        return 1;
    }
    m_generator.seed(rd());
    m_generator_64.seed(rd());
#endif
    return 0;
}

int RandomContext::initialise(int seed)
{
    LOGI("Seeding random generator");
    m_generator.seed(seed);
    m_generator_64.seed(randomInt());
    return 0;
}

int RandomContext::randomInt()
{
    std::uniform_int_distribution<> dis(std::numeric_limits<int>::min(),
                                        std::numeric_limits<int>::max());
    return dis(m_generator);
}

int RandomContext::randomInt(int min, int max)
{
    std::uniform_int_distribution<> dis(min, max);
    return dis(m_generator);
}

int64_t RandomContext::randomInt64(int64_t min, int64_t max)
{
    std::uniform_int_distribution<int64_t> dis(min, max);
    return dis(m_generator_64);
}

} // namespace bsx
