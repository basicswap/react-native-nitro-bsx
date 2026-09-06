/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "munit.h"

#include "BSXContext.h"
#include "crypto/extkey.h"
#include "util/base58.h"
#include "util/str.h"

#include <string.h>
#include <string>
#include <vector>

struct PathVector {
    const char *path;
    const char *xprv;
    const char *xpub;
};

// BIP32 test vectors 1-3.
static const char *VECTOR_1_SEED = "000102030405060708090a0b0c0d0e0f";
static const PathVector VECTOR_1[] = {
    {"m",
     "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi",
     "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8"},
    {"m/0h",
     "xprv9uHRZZhk6KAJC1avXpDAp4MDc3sQKNxDiPvvkX8Br5ngLNv1TxvUxt4cV1rGL5hj6KCesnDYUhd7oWgT11eZG7XnxHrnYeSvkzY7d2bhkJ7",
     "xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw"},
    {"m/0h/1",
     "xprv9wTYmMFdV23N2TdNG573QoEsfRrWKQgWeibmLntzniatZvR9BmLnvSxqu53Kw1UmYPxLgboyZQaXwTCg8MSY3H2EU4pWcQDnRnrVA1xe8fs",
     "xpub6ASuArnXKPbfEwhqN6e3mwBcDTgzisQN1wXN9BJcM47sSikHjJf3UFHKkNAWbWMiGj7Wf5uMash7SyYq527Hqck2AxYysAA7xmALppuCkwQ"},
    {"m/0h/1/2h",
     "xprv9z4pot5VBttmtdRTWfWQmoH1taj2axGVzFqSb8C9xaxKymcFzXBDptWmT7FwuEzG3ryjH4ktypQSAewRiNMjANTtpgP4mLTj34bhnZX7UiM",
     "xpub6D4BDPcP2GT577Vvch3R8wDkScZWzQzMMUm3PWbmWvVJrZwQY4VUNgqFJPMM3No2dFDFGTsxxpG5uJh7n7epu4trkrX7x7DogT5Uv6fcLW5"},
    {"m/0h/1/2h/2",
     "xprvA2JDeKCSNNZky6uBCviVfJSKyQ1mDYahRjijr5idH2WwLsEd4Hsb2Tyh8RfQMuPh7f7RtyzTtdrbdqqsunu5Mm3wDvUAKRHSC34sJ7in334",
     "xpub6FHa3pjLCk84BayeJxFW2SP4XRrFd1JYnxeLeU8EqN3vDfZmbqBqaGJAyiLjTAwm6ZLRQUMv1ZACTj37sR62cfN7fe5JnJ7dh8zL4fiyLHV"},
    {"m/0h/1/2h/2/1000000000",
     "xprvA41z7zogVVwxVSgdKUHDy1SKmdb533PjDz7J6N6mV6uS3ze1ai8FHa8kmHScGpWmj4WggLyQjgPie1rFSruoUihUZREPSL39UNdE3BBDu76",
     "xpub6H1LXWLaKsWFhvm6RVpEL9P4KfRZSW7abD2ttkWP3SSQvnyA8FSVqNTEcYFgJS2UaFcxupHiYkro49S8yGasTvXEYBVPamhGW6cFJodrTHy"},
};

static const char *VECTOR_2_SEED =
    "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c99969390"
    "8d8a8784817e7b7875726f6c696663605d5a5754514e4b484542";
static const PathVector VECTOR_2[] = {
    {"m",
     "xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U",
     "xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB"},
    {"m/0",
     "xprv9vHkqa6EV4sPZHYqZznhT2NPtPCjKuDKGY38FBWLvgaDx45zo9WQRUT3dKYnjwih2yJD9mkrocEZXo1ex8G81dwSM1fwqWpWkeS3v86pgKt",
     "xpub69H7F5d8KSRgmmdJg2KhpAK8SR3DjMwAdkxj3ZuxV27CprR9LgpeyGmXUbC6wb7ERfvrnKZjXoUmmDznezpbZb7ap6r1D3tgFxHmwMkQTPH"},
    {"m/0/2147483647h",
     "xprv9wSp6B7kry3Vj9m1zSnLvN3xH8RdsPP1Mh7fAaR7aRLcQMKTR2vidYEeEg2mUCTAwCd6vnxVrcjfy2kRgVsFawNzmjuHc2YmYRmagcEPdU9",
     "xpub6ASAVgeehLbnwdqV6UKMHVzgqAG8Gr6riv3Fxxpj8ksbH9ebxaEyBLZ85ySDhKiLDBrQSARLq1uNRts8RuJiHjaDMBU4Zn9h8LZNnBC5y4a"},
    {"m/0/2147483647h/1",
     "xprv9zFnWC6h2cLgpmSA46vutJzBcfJ8yaJGg8cX1e5StJh45BBciYTRXSd25UEPVuesF9yog62tGAQtHjXajPPdbRCHuWS6T8XA2ECKADdw4Ef",
     "xpub6DF8uhdarytz3FWdA8TvFSvvAh8dP3283MY7p2V4SeE2wyWmG5mg5EwVvmdMVCQcoNJxGoWaU9DCWh89LojfZ537wTfunKau47EL2dhHKon"},
    {"m/0/2147483647h/1/2147483646h",
     "xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc",
     "xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL"},
    {"m/0/2147483647h/1/2147483646h/2",
     "xprvA2nrNbFZABcdryreWet9Ea4LvTJcGsqrMzxHx98MMrotbir7yrKCEXw7nadnHM8Dq38EGfSh6dqA9QWTyefMLEcBYJUuekgW4BYPJcr9E7j",
     "xpub6FnCn6nSzZAw5Tw7cgR9bi15UV96gLZhjDstkXXxvCLsUXBGXPdSnLFbdpq8p9HmGsApME5hQTZ3emM2rnY5agb9rXpVGyy3bdW6EEgAtqt"},
};

// Retention of a leading zero byte in the seed's private key.
static const char *VECTOR_3_SEED =
    "4b381541583be4423346c643850da4b320e46a87ae3d2a4e6da11eba819cd4acba45d239319a"
    "c14f863b8d5ab5a0d0c64d2e8a1e7d1457df2e5a3c51c73235be";
static const PathVector VECTOR_3[] = {
    {"m",
     "xprv9s21ZrQH143K25QhxbucbDDuQ4naNntJRi4KUfWT7xo4EKsHt2QJDu7KXp1A3u7Bi1j8ph3EGsZ9Xvz9dGuVrtHHs7pXeTzjuxBrCmmhgC6",
     "xpub661MyMwAqRbcEZVB4dScxMAdx6d4nFc9nvyvH3v4gJL378CSRZiYmhRoP7mBy6gSPSCYk6SzXPTf3ND1cZAceL7SfJ1Z3GC8vBgp2epUt13"},
    {"m/0h",
     "xprv9uPDJpEQgRQfDcW7BkF7eTya6RPxXeJCqCJGHuCJ4GiRVLzkTXBAJMu2qaMWPrS7AANYqdq6vcBcBUdJCVVFceUvJFjaPdGZ2y9WACViL4L",
     "xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y"},
};

// The published vectors are base58check over version || payload; the module
// serialises the 74-byte payload alone, so strip the 4-byte version.
static std::string payload_of(const char *base58)
{
    std::vector<unsigned char> decoded;
    munit_assert(DecodeBase58Check(base58, decoded, 78));
    munit_assert(decoded.size() == 4 + bsx::ExtKey::SERIALISED_SIZE);
    return bsx::hex_str(decoded.data() + 4, bsx::ExtKey::SERIALISED_SIZE);
}

static void check_vector(const bsx::BSXContext &ctx, const char *seed_hex, const PathVector *paths,
                         size_t paths_len)
{
    std::vector<unsigned char> seed;
    munit_assert(0 == bsx::decode_hex(seed, seed_hex));

    bsx::ExtKey root(ctx);
    munit_assert(0 == root.setSeed(seed.data(), seed.size()));

    unsigned char buf[bsx::ExtKey::SERIALISED_SIZE];
    for (size_t i = 0; i < paths_len; ++i) {
        bsx::ExtKey derived(ctx);
        munit_assert(0 == root.derivePath(derived, paths[i].path));

        munit_assert(0 == derived.encodeV(buf));
        munit_assert(bsx::hex_str(buf, sizeof(buf)) == payload_of(paths[i].xprv));

        munit_assert(0 == derived.encodeP(buf));
        munit_assert(bsx::hex_str(buf, sizeof(buf)) == payload_of(paths[i].xpub));
    }
}

MunitResult test_extkey_vectors(const MunitParameter params[], void *data)
{
    bsx::BSXContext ctx;
    check_vector(ctx, VECTOR_1_SEED, VECTOR_1, sizeof(VECTOR_1) / sizeof(VECTOR_1[0]));
    check_vector(ctx, VECTOR_2_SEED, VECTOR_2, sizeof(VECTOR_2) / sizeof(VECTOR_2[0]));
    check_vector(ctx, VECTOR_3_SEED, VECTOR_3, sizeof(VECTOR_3) / sizeof(VECTOR_3[0]));
    return MUNIT_OK;
}

// The property the whole wallet design rests on: the module holds an account
// xpub and derives the same pubkeys the host derives privately.
MunitResult test_extkey_neuter(const MunitParameter params[], void *data)
{
    bsx::BSXContext ctx;
    std::vector<unsigned char> seed;
    munit_assert(0 == bsx::decode_hex(seed, VECTOR_1_SEED));

    bsx::ExtKey root(ctx);
    munit_assert(0 == root.setSeed(seed.data(), seed.size()));

    // The hardened break: an account below which derivation is public.
    bsx::ExtKey account(ctx);
    munit_assert(0 == root.derivePath(account, "m/84h/2h/0h"));
    munit_assert(account.haveKey());

    bsx::ExtKey account_pub(account);
    munit_assert(0 == account_pub.neuter());
    munit_assert(!account_pub.haveKey());

    unsigned char priv_serialised[bsx::ExtKey::SERIALISED_SIZE];
    unsigned char pub_serialised[bsx::ExtKey::SERIALISED_SIZE];
    for (uint32_t change = 0; change < 2; ++change) {
        for (uint32_t index = 0; index < 8; ++index) {
            bsx::ExtKey from_priv(ctx), from_pub(ctx);
            munit_assert(0 == account.derive(from_priv, change));
            munit_assert(0 == from_priv.derive(from_priv, index));
            munit_assert(0 == account_pub.derive(from_pub, change));
            munit_assert(0 == from_pub.derive(from_pub, index));

            munit_assert(from_priv.haveKey());
            munit_assert(!from_pub.haveKey());

            munit_assert(0 == from_priv.encodeP(priv_serialised));
            munit_assert(0 == from_pub.encodeP(pub_serialised));
            munit_assert(0 == memcmp(priv_serialised, pub_serialised, sizeof(priv_serialised)));
        }
    }

    // Hardened derivation from a neutered node must fail, not return garbage.
    bsx::ExtKey unreachable(ctx);
    munit_assert(0 != account_pub.derive(unreachable, bsx::hardened(0)));
    munit_assert(0 != account_pub.derivePath(unreachable, "0h"));
    munit_assert(0 != account_pub.encodeV(priv_serialised));
    munit_assert(0 != account_pub.neuter());

    return MUNIT_OK;
}

MunitResult test_extkey_serialise(const MunitParameter params[], void *data)
{
    bsx::BSXContext ctx;
    std::vector<unsigned char> seed;
    munit_assert(0 == bsx::decode_hex(seed, VECTOR_1_SEED));

    bsx::ExtKey root(ctx);
    munit_assert(0 == root.setSeed(seed.data(), seed.size()));

    bsx::ExtKey node(ctx);
    munit_assert(0 == root.derivePath(node, "m/44h/2h/0h/0/7"));

    // A decoded key must derive identically to the one it was encoded from.
    unsigned char serialised[bsx::ExtKey::SERIALISED_SIZE];
    unsigned char round_trip[bsx::ExtKey::SERIALISED_SIZE];
    for (bool as_private : {true, false}) {
        munit_assert(0 == (as_private ? node.encodeV(serialised) : node.encodeP(serialised)));

        bsx::ExtKey decoded(ctx);
        munit_assert(0 == decoded.decode(serialised));
        munit_assert(decoded.haveKey() == as_private);
        munit_assert(decoded.depth() == node.depth());
        munit_assert(decoded.childNo() == node.childNo());

        munit_assert(0 == (as_private ? decoded.encodeV(round_trip) : decoded.encodeP(round_trip)));
        munit_assert(0 == memcmp(serialised, round_trip, sizeof(serialised)));

        bsx::ExtKey child_a(ctx), child_b(ctx);
        munit_assert(0 == node.derive(child_a, 3));
        munit_assert(0 == decoded.derive(child_b, 3));
        munit_assert(0 == child_a.encodeP(serialised));
        munit_assert(0 == child_b.encodeP(round_trip));
        munit_assert(0 == memcmp(serialised, round_trip, sizeof(serialised)));
    }

    // A public payload must carry a compressed pubkey prefix.
    munit_assert(0 == node.encodeP(serialised));
    serialised[41] = 0x04;
    bsx::ExtKey bad(ctx);
    munit_assert(0 != bad.decode(serialised));

    return MUNIT_OK;
}

MunitResult test_extkey_paths(const MunitParameter params[], void *data)
{
    bsx::BSXContext ctx;
    std::vector<unsigned char> seed;
    munit_assert(0 == bsx::decode_hex(seed, VECTOR_1_SEED));

    bsx::ExtKey root(ctx), a(ctx), b(ctx);
    munit_assert(0 == root.setSeed(seed.data(), seed.size()));

    unsigned char buf_a[bsx::ExtKey::SERIALISED_SIZE];
    unsigned char buf_b[bsx::ExtKey::SERIALISED_SIZE];

    // The three hardened spellings, the optional leading level, and the two
    // path shapes basicswap uses.
    const char *equivalent[][2] = {
        {"m/0h/1", "m/0'/1"},
        {"m/0h/1", "0h/1"},
        {"m/0H/1", "m/0h/1"},
        {"44445555h/1h/2/3", "s/44445555h/1h/2/3"},
        {"44445556h/1h/0h/0", "44445556'/1'/0'/0"},
    };
    for (auto &pair : equivalent) {
        munit_assert(0 == root.derivePath(a, pair[0]));
        munit_assert(0 == root.derivePath(b, pair[1]));
        munit_assert(0 == a.encodeV(buf_a));
        munit_assert(0 == b.encodeV(buf_b));
        munit_assert(0 == memcmp(buf_a, buf_b, sizeof(buf_a)));
    }

    const char *rejected[] = {"", "m/", "m//0", "m/x", "m/-1", "m/0/", "m/4294967296", "m/1.5"};
    for (const char *path : rejected) {
        munit_assert(0 != root.derivePath(a, path));
    }

    // derivePath is just repeated derive.
    munit_assert(0 == root.derivePath(a, "m/5h/6"));
    munit_assert(0 == root.derive(b, bsx::hardened(5)));
    munit_assert(0 == b.derive(b, 6));
    munit_assert(0 == a.encodeV(buf_a));
    munit_assert(0 == b.encodeV(buf_b));
    munit_assert(0 == memcmp(buf_a, buf_b, sizeof(buf_a)));

    return MUNIT_OK;
}

static MunitTest tests[] = {
    {(char *)"extkey_vectors", test_extkey_vectors, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"extkey_neuter", test_extkey_neuter, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"extkey_serialise", test_extkey_serialise, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"extkey_paths", test_extkey_paths, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};

extern "C" const MunitTest *get_extkey_tests() { return tests; }
