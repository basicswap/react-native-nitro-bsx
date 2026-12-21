/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "munit.h"

#include "crypto/common.h"
#include "util/str.h"
#include "wallet/encrypted_seed.h"

#include <set>
#include <string.h>
#include <string>
#include <vector>

namespace es = bsx::encrypted_seed;

// Real derivation costs ~0.5s a call; the envelope stores the count, so the
// tests use a cheap one and cover the default separately.
static const uint32_t TEST_ITERATIONS = 32;

static std::vector<unsigned char> seed_of(size_t len, unsigned char first = 0)
{
    std::vector<unsigned char> v(len);
    for (size_t i = 0; i < len; ++i) {
        v[i] = (unsigned char)(first + i * 7);
    }
    return v;
}

MunitResult test_encrypted_seed_roundtrip(const MunitParameter params[], void *data)
{
    const bsx::SecureString password = "correct horse battery staple";

    for (size_t len : {1, 16, 32, 63, 64, 65, 128, 512}) {
        std::vector<unsigned char> seed = seed_of(len);
        std::vector<unsigned char> envelope;
        munit_assert(0 ==
                     es::encrypt(envelope, seed.data(), seed.size(), password, TEST_ITERATIONS));
        munit_assert(envelope.size() == len + es::OVERHEAD);

        bsx::secure_bytes recovered;
        munit_assert(0 == es::decrypt(recovered, envelope, password));
        munit_assert(recovered.size() == len);
        munit_assert(0 == memcmp(recovered.data(), seed.data(), len));

        // The seed must not appear anywhere in the envelope. Only meaningful once
        // the seed is long enough that a chance match is not expected.
        if (len >= 16) {
            munit_assert(nullptr == memmem(envelope.data(), envelope.size(), seed.data(), len));
        }
    }

    return MUNIT_OK;
}

MunitResult test_encrypted_seed_reject(const MunitParameter params[], void *data)
{
    const bsx::SecureString password = "correct horse battery staple";
    std::vector<unsigned char> seed = seed_of(64);
    std::vector<unsigned char> envelope;
    munit_assert(0 == es::encrypt(envelope, seed.data(), seed.size(), password, TEST_ITERATIONS));

    bsx::secure_bytes recovered;
    munit_assert(2 == es::decrypt(recovered, envelope, "wrong password"));
    munit_assert(2 == es::decrypt(recovered, envelope, ""));
    munit_assert(2 == es::decrypt(recovered, envelope, "correct horse battery stapl"));

    // Every byte of the envelope is covered: the header by the aad, the rest by
    // the tag. Flipping any one of them must fail authentication.
    for (size_t i = 0; i < envelope.size(); ++i) {
        std::vector<unsigned char> tampered(envelope);
        tampered[i] ^= 0x01;
        int rv = es::decrypt(recovered, tampered, password);
        // A flipped iteration byte can land outside the accepted range, which is
        // refused earlier as a bad argument rather than at the tag.
        munit_assert(rv == 2 || rv == 1);
        munit_assert(rv != 0);
    }

    // Truncation, at the boundary and beyond.
    for (size_t len = 0; len <= es::OVERHEAD; len += 8) {
        std::vector<unsigned char> truncated(envelope.begin(), envelope.begin() + len);
        munit_assert(0 != es::decrypt(recovered, truncated, password));
    }

    // An absurd stored iteration count must be refused, not attempted.
    std::vector<unsigned char> slow(envelope);
    slow[es::SALT_LEN + es::NONCE_LEN + 0] = 0xff;
    slow[es::SALT_LEN + es::NONCE_LEN + 1] = 0xff;
    slow[es::SALT_LEN + es::NONCE_LEN + 2] = 0xff;
    slow[es::SALT_LEN + es::NONCE_LEN + 3] = 0xff;
    munit_assert(1 == es::decrypt(recovered, slow, password));

    std::vector<unsigned char> out;
    munit_assert(0 != es::encrypt(out, seed.data(), 0, password, TEST_ITERATIONS));
    munit_assert(0 != es::encrypt(out, nullptr, 32, password, TEST_ITERATIONS));
    munit_assert(0 != es::encrypt(out, seed.data(), seed.size(), password, 0));
    munit_assert(0 != es::encrypt(out, seed.data(), seed.size(), password, es::MAX_ITERATIONS + 1));

    return MUNIT_OK;
}

MunitResult test_encrypted_seed_salt(const MunitParameter params[], void *data)
{
    const bsx::SecureString password = "correct horse battery staple";
    std::vector<unsigned char> seed = seed_of(64);

    // Same seed and password twice must not produce the same envelope, or the
    // salt and nonce are not doing their job.
    std::set<std::string> headers, ciphertexts;
    for (int i = 0; i < 32; ++i) {
        std::vector<unsigned char> envelope;
        munit_assert(0 ==
                     es::encrypt(envelope, seed.data(), seed.size(), password, TEST_ITERATIONS));
        headers.insert(bsx::hex_str(envelope.data(), es::SALT_LEN + es::NONCE_LEN));
        ciphertexts.insert(bsx::hex_str(envelope.data() + es::HEADER_LEN, seed.size()));

        bsx::secure_bytes recovered;
        munit_assert(0 == es::decrypt(recovered, envelope, password));
        munit_assert(0 == memcmp(recovered.data(), seed.data(), seed.size()));
    }
    munit_assert(headers.size() == 32);
    munit_assert(ciphertexts.size() == 32);

    return MUNIT_OK;
}

MunitResult test_encrypted_seed_default_iterations(const MunitParameter params[], void *data)
{
    const bsx::SecureString password = "correct horse battery staple";
    std::vector<unsigned char> seed = seed_of(64);

    std::vector<unsigned char> envelope;
    munit_assert(0 == es::encrypt(envelope, seed.data(), seed.size(), password));
    munit_assert(ReadLE32(envelope.data() + es::SALT_LEN + es::NONCE_LEN) ==
                 es::DEFAULT_ITERATIONS);

    bsx::secure_bytes recovered;
    munit_assert(0 == es::decrypt(recovered, envelope, password));
    munit_assert(0 == memcmp(recovered.data(), seed.data(), seed.size()));

    return MUNIT_OK;
}

static MunitTest tests[] = {{(char *)"encrypted_seed_roundtrip", test_encrypted_seed_roundtrip,
                             NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
                            {(char *)"encrypted_seed_reject", test_encrypted_seed_reject, NULL,
                             NULL, MUNIT_TEST_OPTION_NONE, NULL},
                            {(char *)"encrypted_seed_salt", test_encrypted_seed_salt, NULL, NULL,
                             MUNIT_TEST_OPTION_NONE, NULL},
                            {(char *)"encrypted_seed_default_iterations",
                             test_encrypted_seed_default_iterations, NULL, NULL,
                             MUNIT_TEST_OPTION_NONE, NULL},
                            {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};

extern "C" const MunitTest *get_encrypted_seed_tests() { return tests; }
