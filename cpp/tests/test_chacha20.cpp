/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "munit.h"

#include "crypto/chacha20.h"
#include "crypto/chacha20poly1305.h"
#include "crypto/poly1305.h"
#include "util/str.h"

#include <algorithm>
#include <string.h>
#include <string>
#include <vector>

// RFC 8439 test vectors.
static const char *RFC8439_SUNSCREEN =
    "Ladies and Gentlemen of the class of '99: If I could offer you only one "
    "tip for the future, sunscreen would be it.";

static std::vector<unsigned char> from_hex(const std::string &str)
{
    std::vector<unsigned char> v;
    munit_assert(0 == bsx::decode_hex(v, str));
    return v;
}

static std::vector<unsigned char> as_bytes(const char *str)
{
    return std::vector<unsigned char>(str, str + strlen(str));
}

// RFC 8439 section 2.3.2
MunitResult test_chacha20_block(const MunitParameter params[], void *data)
{
    auto key = from_hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");

    ChaCha20Aligned cipher(key.data());
    cipher.Seek({0x09000000, 0x4a000000ULL}, 1);

    unsigned char ks[ChaCha20Aligned::BLOCKLEN];
    cipher.Keystream(ks, sizeof(ks));
    munit_assert(bsx::hex_str(ks, sizeof(ks)) == "10f1e7e4d13b5915500fdd1fa32071c4"
                                                 "c7d1f4c733c068030422aa9ac3d46c4e"
                                                 "d2826446079faa0914c2d705d98b02a2"
                                                 "b5129cd1de164eb9cbd083e8a2503c4e");

    return MUNIT_OK;
}

// RFC 8439 section 2.4.2
MunitResult test_chacha20_encrypt(const MunitParameter params[], void *data)
{
    auto key = from_hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    auto plain = as_bytes(RFC8439_SUNSCREEN);
    const std::string expected = "6e2e359a2568f98041ba0728dd0d6981"
                                 "e97e7aec1d4360c20a27afccfd9fae0b"
                                 "f91b65c5524733ab8f593dabcd62b357"
                                 "1639d624e65152ab8f530c359f0861d8"
                                 "07ca0dbf500d6a6156a38e088a22b65e"
                                 "52bc514d16ccf806818ce91ab7793736"
                                 "5af90bbf74a35be6b40b8eedf2785e42"
                                 "874d";

    munit_assert(plain.size() == 114);

    std::vector<unsigned char> out(plain.size());
    ChaCha20 cipher(key.data());
    cipher.Seek({0, 0x4a000000ULL}, 1);
    cipher.Crypt(plain.data(), plain.size(), out.data());
    munit_assert(bsx::hex_str(out) == expected);

    // Decryption is the same operation over the same keystream position.
    std::vector<unsigned char> back(plain.size());
    cipher.Seek({0, 0x4a000000ULL}, 1);
    cipher.Crypt(out.data(), out.size(), back.data());
    munit_assert(back == plain);

    // The unaligned path keeps a partial block between calls, so splitting the
    // message on non-block boundaries must not change the output.
    const size_t chunks[] = {1, 7, 63, 64, 65, 13};
    std::vector<unsigned char> chunked(plain.size());
    cipher.Seek({0, 0x4a000000ULL}, 1);
    size_t offset = 0, i = 0;
    while (offset < plain.size()) {
        size_t n = std::min(chunks[i++ % 6], plain.size() - offset);
        cipher.Crypt(plain.data() + offset, n, chunked.data() + offset);
        offset += n;
    }
    munit_assert(chunked == out);

    return MUNIT_OK;
}

// RFC 8439 section 2.5.2
MunitResult test_poly1305(const MunitParameter params[], void *data)
{
    auto key = from_hex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b");
    auto msg = as_bytes("Cryptographic Forum Research Group");

    unsigned char tag[Poly1305::TAGLEN];
    Poly1305 poly(key.data());
    poly.Update(msg.data(), msg.size());
    poly.Finalize(tag);
    munit_assert(bsx::hex_str(tag, sizeof(tag)) == "a8061dc1305136c6c22b8baf0c0127a9");

    // Update() buffers across calls; a byte at a time must give the same tag.
    unsigned char tag_split[Poly1305::TAGLEN];
    Poly1305 poly_split(key.data());
    for (size_t i = 0; i < msg.size(); ++i) {
        poly_split.Update(msg.data() + i, 1);
    }
    poly_split.Finalize(tag_split);
    munit_assert(0 == memcmp(tag, tag_split, sizeof(tag)));

    return MUNIT_OK;
}

// RFC 8439 section 2.8.2
MunitResult test_chacha20poly1305_aead(const MunitParameter params[], void *data)
{
    auto key = from_hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    auto aad = from_hex("50515253c0c1c2c3c4c5c6c7");
    auto plain = as_bytes(RFC8439_SUNSCREEN);
    const AEADChaCha20Poly1305::Nonce96 nonce{0x00000007, 0x4746454443424140ULL};
    const std::string expected =
        "d31a8d34648e60db7b86afbc53ef7ec2"
        "a4aded51296e08fea9e2b5a736ee62d6"
        "3dbea45e8ca9671282fafb69da92728b"
        "1a71de0a9e060b2905d6a5b67ecd3b36"
        "92ddbd7f2d778b8c9803aee328091b58"
        "fab324e4fad675945585808b4831d7bc"
        "3ff4def08e4b7a9de576d26586cec64b"
        "6116"
        "1ae10b594f09e26a7e902ecbd0600691"; // the last 16 bytes are the tag

    AEADChaCha20Poly1305 aead(key.data());
    std::vector<unsigned char> cipher(plain.size() + AEADChaCha20Poly1305::EXPANSION);
    aead.Encrypt(plain.data(), plain.size(), aad.data(), aad.size(), nonce, cipher.data());
    munit_assert(bsx::hex_str(cipher) == expected);

    std::vector<unsigned char> back(plain.size());
    munit_assert(true == aead.Decrypt(cipher.data(), cipher.size(), aad.data(), aad.size(), nonce,
                                      back.data()));
    munit_assert(back == plain);

    return MUNIT_OK;
}

MunitResult test_chacha20poly1305_reject(const MunitParameter params[], void *data)
{
    auto key = from_hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    auto aad = from_hex("50515253c0c1c2c3c4c5c6c7");
    auto plain = as_bytes(RFC8439_SUNSCREEN);
    const AEADChaCha20Poly1305::Nonce96 nonce{0x00000007, 0x4746454443424140ULL};

    AEADChaCha20Poly1305 aead(key.data());
    std::vector<unsigned char> cipher(plain.size() + AEADChaCha20Poly1305::EXPANSION);
    aead.Encrypt(plain.data(), plain.size(), aad.data(), aad.size(), nonce, cipher.data());

    std::vector<unsigned char> back(plain.size());

    // Every one of these must fail authentication rather than return plaintext.
    auto tampered = cipher;
    tampered[0] ^= 1;
    munit_assert(false == aead.Decrypt(tampered.data(), tampered.size(), aad.data(), aad.size(),
                                       nonce, back.data()));

    tampered = cipher;
    tampered[tampered.size() - 1] ^= 1;
    munit_assert(false == aead.Decrypt(tampered.data(), tampered.size(), aad.data(), aad.size(),
                                       nonce, back.data()));

    auto bad_aad = aad;
    bad_aad[0] ^= 1;
    munit_assert(false == aead.Decrypt(cipher.data(), cipher.size(), bad_aad.data(), bad_aad.size(),
                                       nonce, back.data()));

    munit_assert(false == aead.Decrypt(cipher.data(), cipher.size(), aad.data(), aad.size(),
                                       {0x00000008, 0x4746454443424140ULL}, back.data()));

    // Shorter than a tag: must be refused, not underflow into a huge length.
    munit_assert(false == aead.Decrypt(cipher.data(), AEADChaCha20Poly1305::EXPANSION - 1,
                                       aad.data(), aad.size(), nonce, back.data()));

    // The rejections above must not have written anything to back.
    munit_assert(back == std::vector<unsigned char>(plain.size()));

    munit_assert(true == aead.Decrypt(cipher.data(), cipher.size(), aad.data(), aad.size(), nonce,
                                      back.data()));
    munit_assert(back == plain);

    return MUNIT_OK;
}

MunitResult test_chacha20poly1305_roundtrip(const MunitParameter params[], void *data)
{
    auto key = from_hex("0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0");
    AEADChaCha20Poly1305 aead(key.data());

    // Lengths either side of the 64-byte block boundary, plus the empty message.
    for (size_t len = 0; len <= 200; ++len) {
        std::vector<unsigned char> plain(len), aad(len % 32), cipher(len + 16), back(len);
        for (size_t i = 0; i < len; ++i) {
            plain[i] = (unsigned char)(i * 7 + 1);
        }
        for (size_t i = 0; i < aad.size(); ++i) {
            aad[i] = (unsigned char)(i * 3 + 2);
        }
        const AEADChaCha20Poly1305::Nonce96 nonce{(uint32_t)len, len * 0x0101010101ULL};

        aead.Encrypt(plain.data(), plain.size(), aad.data(), aad.size(), nonce, cipher.data());
        munit_assert(true == aead.Decrypt(cipher.data(), cipher.size(), aad.data(), aad.size(),
                                          nonce, back.data()));
        munit_assert(back == plain);
    }

    return MUNIT_OK;
}

static MunitTest tests[] = {
    {(char *)"chacha20_block", test_chacha20_block, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"chacha20_encrypt", test_chacha20_encrypt, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"poly1305", test_poly1305, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"chacha20poly1305_aead", test_chacha20poly1305_aead, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"chacha20poly1305_reject", test_chacha20poly1305_reject, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"chacha20poly1305_roundtrip", test_chacha20poly1305_roundtrip, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};

extern "C" const MunitTest *get_chacha20_tests() { return tests; }
