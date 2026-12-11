/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "munit.h"

#include "arith_uint256.h"
#include "crypto/common.h"
#include "smsg_pow.h"
#include "uint256.h"

#include <atomic>
#include <chrono>
#include <cstring>
#include <secp256k1_hash.h>
#include <thread>
#include <vector>

using bsx::smsg::PowPath;

static const PowPath ALL_PATHS[] = {PowPath::PLAIN,   PowPath::SSE2, PowPath::AVX2,
                                    PowPath::X86_SHA, PowPath::NEON, PowPath::ARM_SHA};

// As Particl and basicswap check it: keyed by the message's own nonce, over msg[4:]
static void powHash(unsigned char out[32], const std::vector<unsigned char> &msg, uint32_t nonce)
{
    unsigned char key[32], nb[4];
    WriteLE32(nb, nonce);
    for (int i = 0; i < 32; i += 4) {
        memcpy(key + i, nb, 4);
    }
    secp256k1_hmac_sha256 hmac;
    secp256k1_hmac_sha256_initialize_(&hmac, key, 32);
    secp256k1_hmac_sha256_write_(&hmac, nb, 4);
    secp256k1_hmac_sha256_write_(&hmac, msg.data() + 8, msg.size() - 8);
    secp256k1_hmac_sha256_finalize_(&hmac, out);
}

static bool meets(const unsigned char hash[32], uint32_t compact)
{
    arith_uint256 target;
    target.SetCompact(compact);
    uint256 value;
    memcpy(value.data(), hash, 32);
    return UintToArith256(value) <= target;
}

static std::vector<unsigned char> message(size_t len)
{
    std::vector<unsigned char> msg(len);
    for (size_t i = 0; i < len; ++i) {
        msg[i] = (unsigned char)(i * 131 + 7);
    }
    return msg;
}

static void checkLowest(const std::vector<unsigned char> &msg, uint32_t compact)
{
    const uint32_t nonce = ReadLE32(msg.data() + 4);
    unsigned char hash[32];
    powHash(hash, msg, nonce);
    munit_assert(meets(hash, compact));
    munit_assert_memory_equal(4, msg.data(), hash);
    for (uint32_t n = 0; n < nonce; ++n) {
        powHash(hash, msg, n);
        munit_assert(!meets(hash, compact));
    }
}

MunitResult test_smsg_pow_paths(const MunitParameter params[], void *data)
{
    // About 2^8 attempts, so it stays on the calling thread
    const uint32_t easy = 0x2000ffff;
    for (size_t len : {9, 40, 59, 60, 61, 64, 120, 2000}) {
        std::vector<unsigned char> want = message(len);
        munit_assert_int(
            0, ==, bsx::smsg::setPow(want.data(), want.size(), easy, nullptr, 1, PowPath::PLAIN));
        checkLowest(want, easy);
        for (PowPath path : ALL_PATHS) {
            if (!bsx::smsg::powPathAvailable(path)) {
                continue;
            }
            std::vector<unsigned char> got = message(len);
            munit_assert_int(0, ==,
                             bsx::smsg::setPow(got.data(), got.size(), easy, nullptr, 1, path));
            munit_assert(got == want);
        }
    }

    std::vector<unsigned char> loose = message(300);
    munit_assert_int(0, ==, bsx::smsg::setPow(loose.data(), loose.size(), 0x2100ffff));
    checkLowest(loose, 0x2100ffff);
    munit_assert(bsx::smsg::powPathAvailable(bsx::smsg::bestPowPath()));
    return MUNIT_OK;
}

MunitResult test_smsg_pow_threads(const MunitParameter params[], void *data)
{
    // About 2^14 attempts, past the inline limit, so the threads search it
    const uint32_t harder = 0x1f03ffff;
    std::vector<unsigned char> want = message(2000);
    munit_assert_int(
        0, ==, bsx::smsg::setPow(want.data(), want.size(), harder, nullptr, 1, PowPath::PLAIN));
    checkLowest(want, harder);
    for (PowPath path : ALL_PATHS) {
        if (!bsx::smsg::powPathAvailable(path)) {
            continue;
        }
        for (int threads : {1, 3, 8}) {
            std::vector<unsigned char> got = message(2000);
            munit_assert_int(
                0, ==, bsx::smsg::setPow(got.data(), got.size(), harder, nullptr, threads, path));
            munit_assert(got == want);
        }
    }

    const unsigned int available = std::thread::hardware_concurrency();
    munit_assert_int(bsx::smsg::powThreads(), ==, available > 1 ? (int)available - 1 : 1);
    return MUNIT_OK;
}

MunitResult test_smsg_pow_abort(const MunitParameter params[], void *data)
{
    std::vector<unsigned char> msg = message(2000);
    int abort = 0;
    std::thread stopper([&abort] {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
        __atomic_store_n(&abort, 1, __ATOMIC_RELAXED);
    });
    const auto started = std::chrono::steady_clock::now();
    // About 2^48 attempts: no nonce meets it before the abort
    const int rv = bsx::smsg::setPow(msg.data(), msg.size(), 0x1b00ffff, &abort, 2);
    stopper.join();
    munit_assert_int(rv, ==, 2);
    munit_assert(std::chrono::steady_clock::now() - started < std::chrono::seconds(10));
    return MUNIT_OK;
}

MunitResult test_smsg_pow_refused(const MunitParameter params[], void *data)
{
    std::vector<unsigned char> msg = message(300);
    munit_assert_int(1, ==, bsx::smsg::setPow(nullptr, 300, 0x2000ffff));
    munit_assert_int(1, ==, bsx::smsg::setPow(msg.data(), 8, 0x2000ffff));
    munit_assert_int(1, ==, bsx::smsg::setPow(msg.data(), msg.size(), 0));
    for (PowPath path : ALL_PATHS) {
        if (!bsx::smsg::powPathAvailable(path)) {
            munit_assert_int(
                1, ==, bsx::smsg::setPow(msg.data(), msg.size(), 0x2000ffff, nullptr, 1, path));
        }
    }
    return MUNIT_OK;
}

static MunitTest tests[] = {
    {(char *)"smsg_pow_paths", test_smsg_pow_paths, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"smsg_pow_threads", test_smsg_pow_threads, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"smsg_pow_abort", test_smsg_pow_abort, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"smsg_pow_refused", test_smsg_pow_refused, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};

extern "C" const MunitTest *get_smsg_pow_tests() { return tests; }
