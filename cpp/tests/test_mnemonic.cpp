/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "munit.h"

#include "BSXContext.h"
#include "contrib/nlohmann/json.hpp"
#include "contrib/unilib/uninorms.h"
#include "contrib/unilib/utf8.h"
#include "crypto/extkey.h"
#include "mnemonic/mnemonic.h"
#include "support/allocators/secure.h"
#include "util/base58.h"
#include "util/str.h"

#include <fstream>
#include <stdexcept>
#include <string.h>
#include <string>
#include <vector>

namespace mn = bsx::mnemonic;

using json = nlohmann::json;
using secure_bytes = std::vector<uint8_t, bsx::secure_allocator<uint8_t>>;

static int decode_hex_secure(secure_bytes &out, const std::string &str)
{
    std::vector<unsigned char> tmp;
    int rv = bsx::decode_hex(tmp, str);
    out.assign(tmp.begin(), tmp.end());
    return rv;
}

static std::string hex_of(const secure_bytes &v) { return bsx::hex_str(v.data(), v.size()); }

// BIP39 vectors; seeds are over the reference passphrase "TREZOR".
struct MnemonicVector {
    const char *entropy;
    const char *words;
    const char *seed;
};

static const MnemonicVector VECTORS[] = {
    {"00000000000000000000000000000000",
     "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
     "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e5349553"
     "1f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04"},
    {"7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
     "legal winner thank year wave sausage worth useful legal winner thank yellow",
     "2e8905819b8723fe2c1d161860e5ee1830318dbf49a83bd451cfb8440c28bd6f"
     "a457fe1296106559a3c80937a1c1069be3a3a5bd381ee6260e8d9739fce1f607"},
    {"80808080808080808080808080808080",
     "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
     "d71de856f81a8acc65e6fc851a38d4d7ec216fd0796d0a6827a3ad6ed5511a30"
     "fa280f12eb2e47ed2ac03b5c462a0358d18d69fe4f985ec81778c1b370b652a8"},
    {"ffffffffffffffffffffffffffffffff", "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong",
     "ac27495480225222079d7be181583751e86f571027b0497b5b5d11218e0a8a13"
     "332572917f0f8e5a589620c6f15b11c61dee327651a14c34e18231052e48c069"},
    {"000000000000000000000000000000000000000000000000",
     "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon "
     "abandon abandon abandon abandon abandon abandon agent",
     "035895f2f481b1b0f01fcf8c289c794660b289981a78f8106447707fdd9666ca"
     "06da5a9a565181599b79f53b844d8a71dd9f439c52a3d7b3e8a79c906ac845fa"},
    {"808080808080808080808080808080808080808080808080",
     "letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount "
     "doctor acoustic avoid letter always",
     "107d7c02a5aa6f38c58083ff74f04c607c2d2c0ecc55501dadd72d025b751bc2"
     "7fe913ffb796f841c49b1d33b610cf0e91d3aa239027f5e99fe4ce9e5088cd65"},
    {"0000000000000000000000000000000000000000000000000000000000000000",
     "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon "
     "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon "
     "abandon art",
     "bda85446c68413707090a52022edd26a1c9462295029f2e60cd7c4f2bbd30971"
     "70af7a4d73245cafa9c3cca8d561a7c3de6f5d4a10be8ed2a5e608d68f92fcc8"},
    {"f30f8c1da665478f49b001d94c5fc452",
     "vessel ladder alter error federal sibling chat ability sun glass valve picture",
     "2aaa9242daafcee6aa9d7269f17d4efe271e1b9a529178d7dc139cd18747090b"
     "f9d60295d0ce74309a78852a9caadf0af48aae1c6253839624076224374bc63f"},
    {"9e885d952ad362caeb4efe34a8e91bd2",
     "ozone drill grab fiber curtain grace pudding thank cruise elder eight picnic",
     "274ddc525802f7c828d8ef7ddbcdc5304e87ac3535913611fbbfa986d0c9e547"
     "6c91689f9c8a54fd55bd38606aa6a8595ad213d4c9c9f9aca3fb217069a41028"},
};

MunitResult test_mnemonic_vectors(const MunitParameter params[], void *data)
{
    for (const MnemonicVector &v : VECTORS) {
        secure_bytes entropy;
        munit_assert(0 == decode_hex_secure(entropy, v.entropy));

        bsx::SecureString words;
        std::string error;
        munit_assert(0 == mn::Encode(mn::WLL_ENGLISH, entropy, words, error));
        munit_assert(words == v.words);

        int language = mn::WLL_ENGLISH;
        secure_bytes decoded;
        munit_assert(0 == mn::Decode(language, v.words, decoded, error));
        munit_assert(decoded == entropy);

        // Language -1 asks for detection rather than asserting one.
        language = -1;
        decoded.clear();
        munit_assert(0 == mn::Decode(language, v.words, decoded, error));
        munit_assert(language == mn::WLL_ENGLISH);
        munit_assert(decoded == entropy);

        secure_bytes seed;
        munit_assert(0 == mn::ToSeed(v.words, "TREZOR", seed));
        munit_assert(seed.size() == 64);
        munit_assert(hex_of(seed) == v.seed);
    }
    return MUNIT_OK;
}

// Unedited upstream files: python-mnemonic v0.21 vectors.json, bip32JP test_JP_BIP39.json
static json load_vectors(const char *name)
{
    std::ifstream file(std::string(BSX_TEST_DIR) + "/" + name);
    if (!file) {
        munit_errorf("%s not found", name);
    }
    return json::parse(file);
}

static bsx::SecureString secure_of(const json &value)
{
    const std::string &s = value.get_ref<const std::string &>();
    return bsx::SecureString(s.begin(), s.end());
}

static bsx::SecureString nfkd_of(const bsx::SecureString &in)
{
    bsx::SecureU32String u32;
    ufal::unilib::utf8::decode(in, u32);
    ufal::unilib::uninorms::nfkd(u32);
    bsx::SecureString out;
    ufal::unilib::utf8::encode(u32, out);
    return out;
}

static void check_upstream_vector(const bsx::BSXContext &ctx, int language, const json &entropy_hex,
                                  const json &words_json, bool composed_words,
                                  const bsx::SecureString &passphrase, const json &seed_hex,
                                  const json &xprv)
{
    const bsx::SecureString words = secure_of(words_json);

    secure_bytes entropy;
    munit_assert(0 == decode_hex_secure(entropy, entropy_hex.get<std::string>()));

    bsx::SecureString encoded;
    std::string error;
    munit_assert(0 == mn::Encode(language, entropy, encoded, error));
    if (composed_words) {
        munit_assert(nfkd_of(encoded) == nfkd_of(words));
    } else {
        munit_assert(encoded == words);
    }

    int decode_language = language;
    secure_bytes decoded;
    munit_assert(0 == mn::Decode(decode_language, words, decoded, error));
    munit_assert(decoded == entropy);

    decode_language = -1;
    decoded.clear();
    munit_assert(0 == mn::Decode(decode_language, words, decoded, error));
    munit_assert(decode_language == language);
    munit_assert(decoded == entropy);

    secure_bytes seed;
    munit_assert(0 == mn::ToSeed(words, passphrase, seed));
    munit_assert(hex_of(seed) == seed_hex.get<std::string>());

    bsx::ExtKey root(ctx);
    munit_assert(0 == root.setSeed(seed.data(), seed.size()));
    std::vector<unsigned char> serialised = {0x04, 0x88, 0xad, 0xe4};
    serialised.resize(4 + bsx::ExtKey::SERIALISED_SIZE);
    munit_assert(0 == root.encodeV(serialised.data() + 4));
    munit_assert(EncodeBase58Check(serialised) == xprv.get<std::string>());
}

MunitResult test_mnemonic_upstream_vectors(const MunitParameter params[], void *data)
{
    bsx::BSXContext ctx;

    size_t enabled = 0;
    for (int l = 1; l < mn::WLL_MAX; ++l) {
        enabled += mn::HaveLanguage(l);
    }

    // Some Trezor section names are not module tags (chinese_simplified)
    size_t ran = 0;
    const json trezor = load_vectors("bip39_vectors.json");
    for (const auto &section : trezor.items()) {
        int language;
        try {
            language = mn::GetLanguageOffset(section.key());
        } catch (const std::runtime_error &) {
            continue;
        }
        ++ran;
        munit_assert(section.value().size() == 24);
        for (const json &v : section.value()) {
            check_upstream_vector(ctx, language, v[0], v[1], false, "TREZOR", v[2], v[3]);
        }
    }
    munit_assert(ran == enabled);

    const json bip32jp = load_vectors("bip39_vectors_bip32jp.json");
    munit_assert(bip32jp.size() == 24);
    // bip32JP writes its phrases in NFC, the word list is NFKD
    for (const json &v : bip32jp) {
        check_upstream_vector(ctx, mn::WLL_JAPANESE, v["entropy"], v["mnemonic"], true,
                              secure_of(v["passphrase"]), v["seed"], v["bip32_xprv"]);
    }

    return MUNIT_OK;
}

MunitResult test_mnemonic_reject(const MunitParameter params[], void *data)
{
    std::string error;
    secure_bytes entropy;
    int language;

    // Last word carries the checksum; swapping it for another valid word breaks it.
    language = mn::WLL_ENGLISH;
    munit_assert(
        0 !=
        mn::Decode(
            language,
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon "
            "abandon",
            entropy, error));

    language = mn::WLL_ENGLISH;
    munit_assert(
        0 !=
        mn::Decode(
            language,
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon "
            "notaword",
            entropy, error));

    for (const char *short_phrase :
         {"abandon abandon about", "zoo zoo zoo", "abandon about",
          "abandon abandon abandon abandon", "abandon abandon abandon abandon abandon abandon"}) {
        language = mn::WLL_ENGLISH;
        munit_assert(0 != mn::Decode(language, short_phrase, entropy, error));
    }

    // Doubled separator is rejected rather than silently collapsed.
    language = mn::WLL_ENGLISH;
    munit_assert(
        0 !=
        mn::Decode(
            language,
            "abandon  abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon "
            "about",
            entropy, error));

    // A checksum failure must still be a failure when the language is detected.
    language = -1;
    munit_assert(0 != mn::Decode(language, "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo",
                                 entropy, error));

    munit_assert(!error.empty());

    // Entropy must be a whole number of bytes divisible by 4.
    bsx::SecureString words;
    secure_bytes bad_entropy(3, 0);
    munit_assert(0 != mn::Encode(mn::WLL_ENGLISH, bad_entropy, words, error) || words.empty());

    // A language that is not compiled in must fail, not fall back to English.
    secure_bytes entropy16(16, 0);
    munit_assert(0 != mn::Encode(mn::WLL_KOREAN, entropy16, words, error));
    munit_assert(0 != mn::Encode(0, entropy16, words, error));
    munit_assert(0 != mn::Encode(mn::WLL_MAX, entropy16, words, error));

    return MUNIT_OK;
}

// The reason unilib is vendored: BIP39 hashes the NFKD form of both the
// mnemonic and the passphrase, so the same passphrase typed in composed or
// decomposed form has to reach the same seed.
MunitResult test_mnemonic_normalise(const MunitParameter params[], void *data)
{
    const bsx::SecureString words =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon "
        "about";
    const std::string expected = "f37f8652bf7004d4bd4ba7702e70e647f54965758656423dde58d64fa725c1e8"
                                 "be1b0416864e10f714c0730e46f9676079b4fd4f72fcf0c09a120ae65589c091";

    const bsx::SecureString composed = "\xc3\xa9";    // U+00E9
    const bsx::SecureString decomposed = "e\xcc\x81"; // U+0065 U+0301

    secure_bytes seed_composed, seed_decomposed;
    munit_assert(0 == mn::ToSeed(words, composed, seed_composed));
    munit_assert(0 == mn::ToSeed(words, decomposed, seed_decomposed));
    munit_assert(hex_of(seed_composed) == expected);
    munit_assert(seed_composed == seed_decomposed);

    // Surrounding whitespace must not change the seed either.
    secure_bytes seed_plain, seed_padded;
    munit_assert(0 == mn::ToSeed(words, "", seed_plain));
    munit_assert(0 == mn::ToSeed(bsx::SecureString("  ") + words + "  ", "", seed_padded));
    munit_assert(hex_of(seed_plain) ==
                 "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc1"
                 "9a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4");
    munit_assert(seed_plain == seed_padded);

    return MUNIT_OK;
}

MunitResult test_mnemonic_language(const MunitParameter params[], void *data)
{
    munit_assert(mn::HaveLanguage(mn::WLL_ENGLISH));
    munit_assert(mn::HaveLanguage(mn::WLL_JAPANESE));
    for (int l = mn::WLL_FRENCH; l < mn::WLL_MAX; ++l) {
        if (l != mn::WLL_JAPANESE) {
            munit_assert(!mn::HaveLanguage(l));
        }
    }

    munit_assert(mn::ListEnabledLanguages(",") == "english,japanese");
    munit_assert(mn::GetLanguageOffset("english") == mn::WLL_ENGLISH);
    munit_assert(mn::GetLanguageOffset("japanese") == mn::WLL_JAPANESE);
    munit_assert(mn::GetLanguage(mn::WLL_ENGLISH) == "English");
    munit_assert(mn::GetLanguage(mn::WLL_JAPANESE) == "Japanese");
    munit_assert(mn::GetLanguage(mn::WLL_KOREAN) == "Unknown");

    bsx::SecureString word;
    std::string error;
    munit_assert(0 == mn::GetWord(mn::WLL_ENGLISH, 0, word, error));
    munit_assert(word == "abandon");
    munit_assert(0 == mn::GetWord(mn::WLL_ENGLISH, 2047, word, error));
    munit_assert(word == "zoo");
    munit_assert(0 != mn::GetWord(mn::WLL_ENGLISH, 2048, word, error));
    munit_assert(0 != mn::GetWord(mn::WLL_KOREAN, 0, word, error));

    munit_assert(mn::DetectLanguage("zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong") ==
                 mn::WLL_ENGLISH);
    munit_assert(mn::DetectLanguage("nonsense words that are in no list at all here") !=
                 mn::WLL_ENGLISH);

    return MUNIT_OK;
}

static MunitTest tests[] = {
    {(char *)"mnemonic_vectors", test_mnemonic_vectors, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"mnemonic_upstream_vectors", test_mnemonic_upstream_vectors, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"mnemonic_reject", test_mnemonic_reject, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"mnemonic_normalise", test_mnemonic_normalise, NULL, NULL, MUNIT_TEST_OPTION_NONE,
     NULL},
    {(char *)"mnemonic_language", test_mnemonic_language, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};

extern "C" const MunitTest *get_mnemonic_tests() { return tests; }
