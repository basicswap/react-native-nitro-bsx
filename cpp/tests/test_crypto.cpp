/*Copyright (c) 2025 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "munit.h"

#include "BSXContext.h"
#include "crypto/merkle.h"
#include "crypto/util.h"
#include "support/locked_secret.h"
#include "util/int.h"
#include "util/log.h"
#include "util/str.h"
#include <array>
#include <cstring>
#include <secp256k1.h>
#include <stdio.h>
#include <string>
#include <vector>

MunitResult test_crypto(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    std::string str_test_key_0 = "002a54c05d802210d63d0a1f9fd04eb9520e65d5db4eaabd8fcb47ddd144afe7";
    std::string str_test_key_1 = "0b4c6e34c21b910f92c7985a8093de526f5f8677a112a8c672d1098139b70e0f";

    std::vector<unsigned char> vk0, pk0, pk0e;
    munit_assert(0 == bsx::decode_hex(vk0, str_test_key_0));

    munit_assert(0 == context.getPubkey(pk0, vk0));
    munit_assert(bsx::hex_str(pk0) ==
                 "02af84fc6f5f1ad0b8b58172a0097270fa1525d2fb6fd98473c61dc7384e83c85d");
    munit_assert(0 == context.getPubkeyED25519(pk0e, vk0));
    munit_assert(bsx::hex_str(pk0e) ==
                 "6075005c74dd291c5fafb03e3a0a86804cc8b0cb840754311830f049cb5296af");

    std::vector<unsigned char> vk1, pk1;
    munit_assert(0 == bsx::decode_hex(vk1, str_test_key_1));
    munit_assert(0 == context.getPubkey(pk1, vk1));

    unsigned char hash[32] = {0};
    const char *hash_sha256_msg = "SHA256 is considered to be safe";
    munit_assert(
        0 == bsx::sha256(hash, (const unsigned char *)hash_sha256_msg, strlen(hash_sha256_msg)));
    munit_assert(bsx::hex_str(hash, 32) ==
                 "6819d915c73f4d1e77e4e1b52d1fa0f9cf9beaead3939f15874bd988e2a23630");

    const char *hash_ripemd160_msg = "RIPEMD160 is considered to be safe";
    munit_assert(0 == bsx::ripemd160(hash, (const unsigned char *)hash_ripemd160_msg,
                                     strlen(hash_ripemd160_msg)));
    munit_assert(bsx::hex_str(hash, 20) == "a7d78608c7af8a8e728778e81576870734122b66");

    std::vector<unsigned char> sig;
    munit_assert(0 == context.signECDSA(sig, hash, vk0.data()));
    munit_assert(sig.size() == 70);
    munit_assert(0 == context.verifyECDSA(hash, pk0.data(), sig.data(), sig.size()));

    {
        // The malleated high-S twin verifies mathematically but is unrelayable;
        // verifyECDSA must reject it rather than normalize it into passing.
        static const unsigned char order[32] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                                                0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
                                                0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b,
                                                0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41};
        secp256k1_context *sctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
        secp256k1_ecdsa_signature parsed;
        unsigned char compact[64];
        munit_assert(1 ==
                     secp256k1_ecdsa_signature_parse_der(sctx, &parsed, sig.data(), sig.size()));
        munit_assert(1 == secp256k1_ecdsa_signature_serialize_compact(sctx, compact, &parsed));
        int borrow = 0;
        for (int i = 31; i >= 0; i--) {
            const int d = (int)order[i] - (int)compact[32 + i] - borrow;
            borrow = d < 0 ? 1 : 0;
            compact[32 + i] = (unsigned char)(d + (borrow ? 256 : 0));
        }
        munit_assert(borrow == 0);
        munit_assert(1 == secp256k1_ecdsa_signature_parse_compact(sctx, &parsed, compact));
        unsigned char high_der[72];
        size_t high_der_len = sizeof(high_der);
        munit_assert(
            1 == secp256k1_ecdsa_signature_serialize_der(sctx, high_der, &high_der_len, &parsed));
        munit_assert(0 != context.verifyECDSA(hash, pk0.data(), high_der, high_der_len));
        secp256k1_context_destroy(sctx);
    }

    std::vector<unsigned char> csig;
    munit_assert(0 == context.signCompact(csig, hash, vk0.data()));
    munit_assert(0 == context.verifyCompact(hash, pk0.data(), csig.data()));
    munit_assert(0 != context.verifyCompact(hash, pk1.data(), csig.data()));

    std::vector<unsigned char> ct;
    bsx::secure_bytes vk_rec;
    munit_assert(0 == context.signTxOtVES(ct, hash, vk0.data(), pk1.data()));
    munit_assert(0 == context.verifyTxOtVES(hash, pk0.data(), pk1.data(), ct));
    munit_assert(0 == context.decryptOtVES(sig, vk1.data(), ct));
    munit_assert(0 == context.verifyECDSA(hash, pk0.data(), sig.data(), sig.size()));
    munit_assert(0 == context.recoverEncKey(vk_rec, ct, sig, pk1.data()));
    munit_assert(std::ranges::equal(vk_rec, vk1));

    return MUNIT_OK;
}

static uint256 merkleParent(const uint256 &left, const uint256 &right)
{
    unsigned char node[64];
    memcpy(node, left.data(), 32);
    memcpy(node + 32, right.data(), 32);
    uint256 out;
    munit_assert(0 == bsx::double_sha256(out.data(), node, sizeof(node)));
    return out;
}

MunitResult test_merkle_branch(const MunitParameter params[], void *data)
{
    const auto never_tx = [](const unsigned char *, size_t) { return false; };
    const auto always_tx = [](const unsigned char *, size_t) { return true; };
    uint256 a, b, c, root;
    memset(a.data(), 0xa1, 32);
    memset(b.data(), 0xb2, 32);
    memset(c.data(), 0xc3, 32);
    const uint256 ab = merkleParent(a, b);
    const uint256 cc = merkleParent(c, c);
    const uint256 tree_root = merkleParent(ab, cc);

    munit_assert(0 == bsx::hash_merkle_root(root, {b, cc}, a, 0, never_tx));
    munit_assert(root == tree_root);
    munit_assert(0 == bsx::hash_merkle_root(root, {a, cc}, b, 1, never_tx));
    munit_assert(root == tree_root);
    munit_assert(0 == bsx::hash_merkle_root(root, {c, ab}, c, 2, never_tx));
    munit_assert(root == tree_root);
    munit_assert(0 != bsx::hash_merkle_root(root, {c, ab}, c, 3, never_tx));

    munit_assert(0 != bsx::hash_merkle_root(root, {b, cc}, a, 4, never_tx));
    munit_assert(0 != bsx::hash_merkle_root(root, {b, cc}, a, -1, never_tx));

    std::vector<uint256> branch(bsx::MAX_MERKLE_BRANCH, b);
    munit_assert(0 == bsx::hash_merkle_root(root, branch, a, 0, never_tx));
    branch.push_back(b);
    munit_assert(0 != bsx::hash_merkle_root(root, branch, a, 0, never_tx));

    munit_assert(0 != bsx::hash_merkle_root(root, {b, cc}, a, 0, always_tx));
    munit_assert(0 == bsx::hash_merkle_root(root, {}, a, 0, always_tx));
    munit_assert(root == a);

    return MUNIT_OK;
}

MunitResult test_locked_secret(const MunitParameter params[], void *data)
{
    bsx::LockedSecret<std::array<unsigned char, 32>> secret;
    munit_assert(!secret);

    auto &held = secret.emplace();
    munit_assert(!!secret);
    for (const unsigned char byte : held) {
        munit_assert(byte == 0);
    }
    memset(held.data(), 0xab, held.size());
    munit_assert((*secret)[31] == 0xab);

    secret.emplace()[0] = 1;
    munit_assert((*secret)[0] == 1);
    munit_assert((*secret)[31] == 0);

    secret.reset();
    munit_assert(!secret);
    secret.reset();

    static int destroyed = 0;
    struct Counted {
        ~Counted() { destroyed++; }
        unsigned char m_bytes[64]{};
    };
    {
        bsx::LockedSecret<Counted> counted;
        counted.emplace();
        counted.emplace();
        munit_assert(destroyed == 1);
    }
    munit_assert(destroyed == 2);

    return MUNIT_OK;
}

static MunitTest tests[] = {
    {(char *)"crypto", test_crypto, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"merkle_branch", test_merkle_branch, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"locked_secret", test_locked_secret, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};

extern "C" const MunitTest *get_crypto_tests() { return tests; }
