/*Copyright (c) 2025 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "munit.h"

#include "BSXContext.h"
#include "crypto/aes.h"
#include "crypto/common.h"
#include "smsg.h"
#include "util/log.h"
#include "util/str.h"

#include <functional>
#include <secp256k1_ecdh.h>
#include <secp256k1_ed25519.h>
#include <secp256k1_hash.h>
#include <stdio.h>
#include <string>
#include <vector>

// Re-encrypts msg's plaintext after change(), as its recipient can, keeping the signed header
static std::vector<unsigned char>
reencrypt(const std::vector<unsigned char> &msg, const std::vector<unsigned char> &vk_to,
          bsx::BSXContext &context, const std::function<void(std::vector<unsigned char> &)> &change,
          uint32_t size_delta = 0)
{
    secp256k1_pubkey R;
    unsigned char p[32], h[64];
    munit_assert(secp256k1_ec_pubkey_parse(context.m_ctx, &R, msg.data() + 39, 33));
    munit_assert(secp256k1_ecdh(context.m_ctx, p, &R, vk_to.data(), nullptr, nullptr));
    munit_assert(0 == crypto_hash_sha512(h, p, 32));
    std::vector<unsigned char> plain(msg.size() - 108);
    AES256CBCDecrypt dec(h, msg.data() + 23, true);
    plain.resize(dec.Decrypt(msg.data() + 108, msg.size() - 108, plain.data()));
    change(plain);
    std::vector<unsigned char> out(msg.begin(), msg.begin() + 108);
    out.resize(108 + plain.size() + 16 - plain.size() % 16);
    AES256CBCEncrypt enc(h, msg.data() + 23, true);
    out.resize(108 + enc.Encrypt(plain.data(), plain.size(), out.data() + 108));
    WriteLE32(out.data() + 104, out.size() - 108 + size_delta);
    secp256k1_hmac_sha256 hmac;
    secp256k1_hmac_sha256_initialize_(&hmac, h + 32, 32);
    secp256k1_hmac_sha256_write_(&hmac, out.data() + 8, 64);
    secp256k1_hmac_sha256_write_(&hmac, out.data() + 104, out.size() - 104);
    secp256k1_hmac_sha256_finalize_(&hmac, out.data() + 72);
    return out;
}

MunitResult test_smsg(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    std::string str_test_key_0 = "002a54c05d802210d63d0a1f9fd04eb9520e65d5db4eaabd8fcb47ddd144afe7";
    std::string str_test_key_1 = "06198da09ca0a6fc822800d94a537a52e6c09e7e0ce772aac848405ebb4d9da1";

    std::vector<unsigned char> vk0, vk1, pk0, pk1;
    int rv = bsx::decode_hex(vk0, str_test_key_0);
    munit_assert(rv == 0);
    munit_assert(0 == bsx::decode_hex(vk1, str_test_key_1));

    munit_assert(0 == context.getPubkey(pk0, vk0));
    munit_assert(0 == context.getPubkey(pk1, vk1));

    std::vector<unsigned char> smsg_msg;
    std::string str_id, str_decoded, str_pk, test_message = "A message to test smsg";
    std::vector<unsigned char> vec_message(test_message.begin(), test_message.end());
    bsx::smsg::EncryptOptions encrypt_options;
    encrypt_options.timestamp = 1500296400;

    munit_assert(0 ==
                 bsx::smsg::encrypt(smsg_msg, vk0, pk1, vec_message, &context, &encrypt_options));

    std::vector<unsigned char> msg_id(28);
    munit_assert(0 == bsx::smsg::getID(msg_id.data(), smsg_msg.data(), smsg_msg.size()));

    munit_assert(0 == bsx::encode_hex(str_id, msg_id));
    munit_assert(str_id == "00000000596cb4d081f672a77cb17d06ded863091242086d28e4d631");

    std::vector<unsigned char> msg_decoded, pk_out;
    munit_assert(0 == bsx::smsg::decrypt(msg_decoded, pk_out, vk1, smsg_msg, &context));
    str_decoded.assign(msg_decoded.begin(), msg_decoded.end());
    munit_assert(test_message == str_decoded);
    munit_assert(pk_out == pk0);
    munit_assert(0 == bsx::encode_hex(str_pk, pk_out));
    munit_assert(str_pk == "02af84fc6f5f1ad0b8b58172a0097270fa1525d2fb6fd98473c61dc7384e83c85d");

    int64_t timestamp{0};
    munit_assert(0 == bsx::smsg::getTimestamp(timestamp, smsg_msg.data(), smsg_msg.size()));
    munit_assert(encrypt_options.timestamp == timestamp);

    // Short input must be refused rather than read past the end.
    unsigned char short_id[bsx::smsg::SMSG_ID_LEN];
    for (size_t len = 0; len <= 108; len += 27) {
        munit_assert(0 != bsx::smsg::getID(short_id, smsg_msg.data(), len));
        munit_assert(0 != bsx::smsg::getTimestamp(timestamp, smsg_msg.data(), len));
    }

    std::vector<unsigned char> short_msg(smsg_msg.begin(), smsg_msg.begin() + 108);
    std::vector<unsigned char> out_decoded, pk_short;
    munit_assert(0 != bsx::smsg::decrypt(out_decoded, pk_short, vk1, short_msg, &context));

    std::vector<unsigned char> unknown_msg(smsg_msg);
    for (auto [major, minor] : std::vector<std::pair<uint8_t, uint8_t>>{
             {2, 1}, {3, 2}, {0, 2}, {1, 2}, {2, 0}, {2, 4}, {255, 2}}) {
        unknown_msg[8] = major;
        unknown_msg[9] = minor;
        munit_assert(3 == bsx::smsg::decrypt(out_decoded, pk_short, vk1, unknown_msg, &context));
    }
    // Relabelled as 2.3, the MAC over the version refuses it
    unknown_msg[8] = 2;
    unknown_msg[9] = 3;
    munit_assert(2 == bsx::smsg::decrypt(out_decoded, pk_short, vk1, unknown_msg, &context));

    int32_t ttl{0};
    munit_assert(0 == bsx::smsg::getTTL(ttl, smsg_msg.data(), smsg_msg.size()));
    munit_assert(ttl == encrypt_options.ttl);
    const int64_t expires_at = encrypt_options.timestamp + encrypt_options.ttl + 600;
    munit_assert(!bsx::smsg::expired(smsg_msg.data(), smsg_msg.size(), expires_at, 600));
    munit_assert(bsx::smsg::expired(smsg_msg.data(), smsg_msg.size(), expires_at + 1, 600));
    munit_assert(bsx::smsg::expired(smsg_msg.data(), 108, encrypt_options.timestamp, 600));
    std::vector<unsigned char> longer_ttl(smsg_msg);
    longer_ttl[19] ^= 1;
    munit_assert(2 == bsx::smsg::decrypt(out_decoded, pk_short, vk1, longer_ttl, &context));

    // Signed by key 0 for key 1's pubkey, then encrypted to key 2 instead.
    std::vector<unsigned char> vk2(32, 0x22), rewrapped;
    munit_assert(
        0 ==
        bsx::decode_hex(
            rewrapped,
            "d647cab844130300020200d0b46c5900000000100e00002d8dce2bd786d7193d3d3b6bf0eadfff032eee6865a6fbf2fe0cfd3ef54b281cf2ddf4ec36de72fdd7939893275bd30c063b817b677ddb781b4d5ac54142df268aa6c7b8ff63897f6074f3dfac42d9aa5f8000000005adfc8df325f115ad0b7368127f0941bb7d993a7a6405e8fd74a07dc42118cd7da5b483c5304ac22469a0aafb80c110335b5eddd4c847efc32438d662b8114c47a602d89d991d7295799a18fa93a54b90126a04125eaf1a625e5d1fbe5bc090bf4a5a03e4ef7feec3195716d6fe428f5bed9c593b16467ced58d1eff8738dea"));
    munit_assert(1 == bsx::smsg::decrypt(out_decoded, pk_short, vk2, rewrapped, &context));

    // The unmodified message still decrypts, so the check is not rejecting everything.
    munit_assert(0 == bsx::smsg::decrypt(out_decoded, pk_short, vk1, smsg_msg, &context));

    std::vector<unsigned char> bad_key(31, 0);
    munit_assert(0 != bsx::smsg::decrypt(out_decoded, pk_short, bad_key, smsg_msg, &context));
    munit_assert(0 != bsx::smsg::encrypt(out_decoded, bad_key, pk1, vec_message, &context,
                                         &encrypt_options));

    bsx::smsg::EncryptOptions options_23 = encrypt_options;
    options_23.minor_version = 3;
    std::vector<unsigned char> msg_23, sig_23, pk_as_22;
    munit_assert(0 == bsx::smsg::encrypt(msg_23, vk0, pk1, vec_message, &context, &options_23));
    munit_assert(msg_23[8] == 2 && msg_23[9] == 3);
    munit_assert(0 == bsx::smsg::decrypt(out_decoded, pk_short, vk1, msg_23, &context, &sig_23));
    munit_assert(out_decoded == vec_message);
    munit_assert(pk_short == pk0);
    munit_assert(0 != bsx::smsg::recoverSender(pk_as_22, sig_23.data(), options_23.timestamp,
                                               pk1.data(), vec_message.data(), vec_message.size(),
                                               &context) ||
                 pk_as_22 != pk0);
    std::vector<unsigned char> longer_ttl_23(msg_23);
    longer_ttl_23[19] ^= 1;
    munit_assert(2 == bsx::smsg::decrypt(out_decoded, pk_short, vk1, longer_ttl_23, &context));
    munit_assert(0 != bsx::smsg::decrypt(out_decoded, pk_short, vk2, msg_23, &context));
    // Every plaintext field the 2.3 signature leaves out has one valid value
    const size_t sig_ofs = 2 + 20;
    munit_assert(msg_23 == reencrypt(msg_23, vk1, context, [](auto &) {}));
    std::vector<unsigned char> copy_23 = reencrypt(msg_23, vk1, context, [&](auto &pt) {
        WriteLE32(&pt[sig_ofs + 65], ReadLE32(&pt[sig_ofs + 65]) + 1);
    });
    munit_assert(1 == bsx::smsg::decrypt(out_decoded, pk_short, vk1, copy_23, &context));
    copy_23 = reencrypt(msg_23, vk1, context, [](auto &) {}, 16);
    munit_assert(1 == bsx::smsg::decrypt(out_decoded, pk_short, vk1, copy_23, &context));
    copy_23 = reencrypt(msg_23, vk1, context, [&](auto &pt) { pt[sig_ofs] += 4; });
    munit_assert(1 == bsx::smsg::decrypt(out_decoded, pk_short, vk1, copy_23, &context));
    copy_23 = reencrypt(msg_23, vk1, context, [&](auto &pt) {
        static const unsigned char n[32] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                                            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
                                            0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B,
                                            0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41};
        int borrow = 0;
        for (int i = 31; i >= 0; i--) {
            int d = n[i] - pt[sig_ofs + 33 + i] - borrow;
            borrow = d < 0;
            pt[sig_ofs + 33 + i] = (unsigned char)(d + (borrow ? 256 : 0));
        }
        pt[sig_ofs] = 31 + ((pt[sig_ofs] - 31) ^ 1);
    });
    munit_assert(1 == bsx::smsg::decrypt(out_decoded, pk_short, vk1, copy_23, &context));

    for (uint8_t minor : {0, 1, 4}) {
        options_23.minor_version = minor;
        munit_assert(0 !=
                     bsx::smsg::encrypt(out_decoded, vk0, pk1, vec_message, &context, &options_23));
    }

    bsx::smsg::EncryptOptions bad_options;
    bad_options.timestamp = 0;
    munit_assert(0 !=
                 bsx::smsg::encrypt(out_decoded, vk0, pk1, vec_message, &context, &bad_options));
    munit_assert(0 != bsx::smsg::encrypt(out_decoded, vk0, pk1, vec_message, &context, nullptr));

    return MUNIT_OK;
}

static MunitTest tests[] = {{(char *)"smsg", test_smsg, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
                            {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};

extern "C" const MunitTest *get_smsg_tests() { return tests; }
