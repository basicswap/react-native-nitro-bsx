/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "munit.h"

#include "crypto/hmac_sha512.h"
#include "crypto/sha512.h"
#include "util/str.h"

#include <string.h>
#include <string>
#include <vector>

static std::vector<unsigned char> from_hex(const std::string &str)
{
    std::vector<unsigned char> v;
    munit_assert(0 == bsx::decode_hex(v, str));
    return v;
}

static std::vector<unsigned char> as_bytes(const std::string &str)
{
    return std::vector<unsigned char>(str.begin(), str.end());
}

static std::vector<unsigned char> repeated(unsigned char byte, size_t count)
{
    return std::vector<unsigned char>(count, byte);
}

static std::string sha512_of(const std::vector<unsigned char> &data)
{
    unsigned char hash[CSHA512::OUTPUT_SIZE];
    CSHA512().Write(data.data(), data.size()).Finalize(hash);
    return bsx::hex_str(hash, sizeof(hash));
}

static std::string hmac_sha512_of(const std::vector<unsigned char> &key,
                                  const std::vector<unsigned char> &data)
{
    unsigned char hash[CHMAC_SHA512::OUTPUT_SIZE];
    CHMAC_SHA512(key.data(), key.size()).Write(data.data(), data.size()).Finalize(hash);
    return bsx::hex_str(hash, sizeof(hash));
}

// FIPS 180-4 / NIST vectors
MunitResult test_sha512(const MunitParameter params[], void *data)
{
    munit_assert(sha512_of({}) ==
                 "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
                 "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e");

    munit_assert(sha512_of(as_bytes("abc")) ==
                 "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
                 "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");

    munit_assert(sha512_of(as_bytes("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")) ==
                 "204a8fc6dda82f0a0ced7beb8e08a41657c16ef468b228a8279be331a703c335"
                 "96fd15c13b1b07f9aa1d3bea57789ca031ad85c7a71dd70354ec631238ca3445");

    // Two blocks: exercises the length encoding straddling a block boundary.
    munit_assert(
        sha512_of(as_bytes("abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
                           "ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu")) ==
        "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018"
        "501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909");

    const std::vector<unsigned char> million_a = repeated('a', 1000000);
    const std::string million_a_hash =
        "e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973eb"
        "de0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b";
    munit_assert(sha512_of(million_a) == million_a_hash);

    // Write() buffers across calls, so odd chunk sizes must give the same digest.
    CSHA512 chunked;
    const size_t sizes[] = {1, 127, 128, 129, 1000, 65536};
    size_t offset = 0, i = 0;
    while (offset < million_a.size()) {
        size_t n = std::min(sizes[i++ % 6], million_a.size() - offset);
        chunked.Write(million_a.data() + offset, n);
        offset += n;
    }
    unsigned char hash[CSHA512::OUTPUT_SIZE];
    chunked.Finalize(hash);
    munit_assert(bsx::hex_str(hash, sizeof(hash)) == million_a_hash);

    // Reset() must leave the hasher indistinguishable from a fresh one.
    CSHA512 reused;
    reused.Write(million_a.data(), million_a.size());
    reused.Reset().Write((const unsigned char *)"abc", 3).Finalize(hash);
    munit_assert(bsx::hex_str(hash, sizeof(hash)) ==
                 "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
                 "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");

    return MUNIT_OK;
}

// RFC 4231 sections 4.2 - 4.8
MunitResult test_hmac_sha512(const MunitParameter params[], void *data)
{
    munit_assert(hmac_sha512_of(repeated(0x0b, 20), as_bytes("Hi There")) ==
                 "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde"
                 "daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854");

    munit_assert(hmac_sha512_of(as_bytes("Jefe"), as_bytes("what do ya want for nothing?")) ==
                 "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554"
                 "9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737");

    munit_assert(hmac_sha512_of(repeated(0xaa, 20), repeated(0xdd, 50)) ==
                 "fa73b0089d56a284efb0f0756c890be9b1b5dbdd8ee81a3655f83e33b2279d39"
                 "bf3e848279a722c806b485a47e67c807b946a337bee8942674278859e13292fb");

    munit_assert(hmac_sha512_of(from_hex("0102030405060708090a0b0c0d0e0f10111213141516171819"),
                                repeated(0xcd, 50)) ==
                 "b0ba465637458c6990e5a8c5f61d4af7e576d97ff94b872de76f8050361ee3db"
                 "a91ca5c11aa25eb4d679275cc5788063a5f19741120c4f2de2adebeb10a298dd");

    // RFC 4231 publishes only the first 128 bits of this one.
    munit_assert(
        hmac_sha512_of(repeated(0x0c, 20), as_bytes("Test With Truncation")).substr(0, 32) ==
        "415fad6271580a531d4179bc891d87a6");

    // Keys longer than the 128-byte block are hashed first.
    munit_assert(
        hmac_sha512_of(repeated(0xaa, 131),
                       as_bytes("Test Using Larger Than Block-Size Key - Hash Key First")) ==
        "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f352"
        "6b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598");

    munit_assert(
        hmac_sha512_of(
            repeated(0xaa, 131),
            as_bytes("This is a test using a larger than block-size key and a larger than "
                     "block-size data. The key needs to be hashed before being used by the "
                     "HMAC algorithm.")) ==
        "e37b6a775dc87dbaa4dfa9f96e5e3ffddebd71f8867289865df5a32d20cdc944"
        "b6022cac3c4982b10d5eeb55c3e4de15134676fb6de0446065c97440fa8c6a58");

    // A key of exactly the block size takes neither the pad nor the hash path.
    munit_assert(hmac_sha512_of(repeated(0xaa, 128), as_bytes("boundary")) !=
                 hmac_sha512_of(repeated(0xaa, 129), as_bytes("boundary")));

    return MUNIT_OK;
}

static MunitTest tests[] = {
    {(char *)"sha512", test_sha512, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"hmac_sha512", test_hmac_sha512, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};

extern "C" const MunitTest *get_sha512_tests() { return tests; }
