// Copyright (c) 2014-2015 The ShadowCoin developers
// Copyright (c) 2017-2026 The Particl Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "mnemonic.h"
#include "crypto/hmac_sha512.h"
#include "crypto/util.h"
#include "support/cleanse.h"
#include "util/str.h"
#include "util/tinyformat.h"

#include "contrib/unilib/uninorms.h"
#include "contrib/unilib/utf8.h"

#include <cstring>

#define ENABLE_BIP39_ENGLISH
#define ENABLE_BIP39_JAPANESE

#ifdef ENABLE_BIP39_ENGLISH
#include "wordlists/english.h"
#else
unsigned char *english_txt = nullptr;
uint32_t english_txt_len = 0;
#endif
#ifdef ENABLE_BIP39_FRENCH
#include "wordlists/french.h"
#else
unsigned char *french_txt = nullptr;
uint32_t french_txt_len = 0;
#endif
#ifdef ENABLE_BIP39_JAPANESE
#include "wordlists/japanese.h"
#else
unsigned char *japanese_txt = nullptr;
uint32_t japanese_txt_len = 0;
#endif
#ifdef ENABLE_BIP39_SPANISH
#include "wordlists/spanish.h"
#else
unsigned char *spanish_txt = nullptr;
uint32_t spanish_txt_len = 0;
#endif
#ifdef ENABLE_BIP39_CHINESE_S
#include "wordlists/chinese_simplified.h"
#else
unsigned char *chinese_simplified_txt = nullptr;
uint32_t chinese_simplified_txt_len = 0;
#endif
#ifdef ENABLE_BIP39_CHINESE_T
#include "wordlists/chinese_traditional.h"
#else
unsigned char *chinese_traditional_txt = nullptr;
uint32_t chinese_traditional_txt_len = 0;
#endif
#ifdef ENABLE_BIP39_ITALIAN
#include "wordlists/italian.h"
#else
unsigned char *italian_txt = nullptr;
uint32_t italian_txt_len = 0;
#endif
#ifdef ENABLE_BIP39_KOREAN
#include "wordlists/korean.h"
#else
unsigned char *korean_txt = nullptr;
uint32_t korean_txt_len = 0;
#endif
#ifdef ENABLE_BIP39_CZECH
#include "wordlists/czech.h"
#else
unsigned char *czech_txt = nullptr;
uint32_t czech_txt_len = 0;
#endif

namespace bsx {
namespace mnemonic {

static const unsigned char *mnLanguages[] =
{
    nullptr,
    english_txt,
    french_txt,
    japanese_txt,
    spanish_txt,
    chinese_simplified_txt,
    chinese_traditional_txt,
    italian_txt,
    korean_txt,
    czech_txt,
};

static const uint32_t mnLanguageLens[] =
{
    0,
    english_txt_len,
    french_txt_len,
    japanese_txt_len,
    spanish_txt_len,
    chinese_simplified_txt_len,
    chinese_traditional_txt_len,
    italian_txt_len,
    korean_txt_len,
    czech_txt_len,
};

const char *mnLanguagesDesc[WLL_MAX] =
{
    nullptr,
    "English",
    "French",
    "Japanese",
    "Spanish",
    "Chinese Simplified",
    "Chinese Traditional",
    "Italian",
    "Korean",
    "Czech",
};

const char *mnLanguagesTag[WLL_MAX] =
{
    nullptr,
    "english",
    "french",
    "japanese",
    "spanish",
    "chinese_s",
    "chinese_t",
    "italian",
    "korean",
    "czech",
};

static inline bool IsSpace(char c) noexcept
{
    return c == ' ' || c == '\f' || c == '\n' || c == '\r' || c == '\t' || c == '\v';
}

static SecureString &LTrimWhitespace(SecureString &s)
{
    SecureString::iterator i;
    for (i = s.begin(); i != s.end(); ++i) {
        if (!IsSpace(*i)) {
            break;
        }
    }
    if (i != s.begin()) {
        s.erase(s.begin(), i);
    }
    return s;
}

static SecureString &RTrimWhitespace(SecureString &s)
{
    SecureString::reverse_iterator i;
    for (i = s.rbegin(); i != s.rend(); ++i) {
        if (!IsSpace(*i)) {
            break;
        }
    }
    if (i != s.rbegin()) {
        s.erase(i.base(), s.end());
    }
    return s;
}

SecureString &TrimWhitespace(SecureString &s)
{
    LTrimWhitespace(s);
    RTrimWhitespace(s);
    return s;
}

static void NormaliseUnicode(SecureString &str)
{
    if (str.size() < 1) {
        return;
    }
    SecureU32String u32;
    ufal::unilib::utf8::decode(str, u32);
    ufal::unilib::uninorms::nfkd(u32);
    ufal::unilib::utf8::encode(u32, str);
}

static void NormaliseInput(SecureString &str)
{
    TrimWhitespace(str);
    NormaliseUnicode(str);
}

static void ReplaceStrInPlace(SecureString &subject, const std::string search, const std::string replace)
{
    size_t pos = 0;
    while ((pos = subject.find(search, pos)) != SecureString::npos) {
         subject.replace(pos, search.length(), replace);
         pos += replace.length();
    }
}

int GetWord(int o, const char *pwl, int max, SecureString &sWord)
{
    sWord = "";
    char *pt = (char*)pwl;
    while (o > 0) {
        if (*pt == '\n') {
            o--;
        }
        pt++;
        if (pt >= pwl + max) {
            return 1;
        }
    }

    while (pt < (pwl + max)) {
        if (*pt == '\n') {
            return 0;
        }
        sWord += *pt;
        pt++;
    }

    return 1;
}

int GetWordOffset(const char *p, const char *pwl, int max, int &o)
{
    // List must end with \n
    const char *pt = pwl;
    int l = strlen(p);
    int i = 0;
    int c = 0;
    int f = 1;
    while (pt < (pwl + max)) {
        if (*pt == '\n') {
            if (f && c == l) { // found
                o = i;
                return 0;
            }
            i++;
            c = 0;
            f = 1;
        } else {
            if (c >= l) {
                f = 0;
            } else
            if (f && *(p + c) != *pt) {
                f = 0;
            }
            c++;
        }
        pt++;
    }
    return 1;
}

int GetWordOffsets(int nLanguage, const SecureString &sWordList, std::vector<int, secure_allocator<int>> &vWordInts, std::string &sError)
{
    if (nLanguage < 1 || nLanguage >= WLL_MAX || !HaveLanguage(nLanguage)) {
        sError = "Unknown language";
        return 1;
    }
    const char *pwl = (const char*) mnLanguages[nLanguage];
    int m = mnLanguageLens[nLanguage];
    char tmp[4096]; // msan
    memset(tmp, 0, sizeof(tmp));
    if (sWordList.size() >= 4096) {
        return 1;
    }
    memcpy(tmp, sWordList.c_str(), sWordList.size() + 1);

    char *p, *token;
    p = strtok_r(tmp, " ", &token);
    while (p != nullptr) {
        int ofs;
        if (0 != GetWordOffset(p, pwl, m, ofs)) {
            sError = strprintf("Unknown word: %s", p);
            memory_cleanse(tmp, sizeof(tmp));
            return 3;
        }

        vWordInts.push_back(ofs);
        p = strtok_r(nullptr, " ", &token);
    }
    memory_cleanse(tmp, sizeof(tmp));
    return 0;
}

int CountLanguageWords(const char *pwl, int max) {
    // List must end with \n
    int num_words = 0;
    const char *pt = pwl;
    while (pt < (pwl + max)) {
        if (*pt == '\n') {
            num_words++;
        }
        pt++;
    }
    return num_words;
}

int GetLanguageOffset(std::string sIn)
{
    int nLanguage = -1;
    sIn = to_lower(sIn);

    for (size_t k = 1; k < WLL_MAX; ++k) {
        if (sIn != mnLanguagesTag[k]) {
            continue;
        }
        nLanguage = k;
        break;
    }

    if (nLanguage < 1 || nLanguage >= WLL_MAX || !HaveLanguage(nLanguage)) {
        throw std::runtime_error("Unknown language.");
    }

    return nLanguage;
}

int DetectLanguage(const SecureString &sWordList)
{
    // Try detect the language
    // Tolerate spelling mistakes, will be reported in other functions
    char tmp[2048];
    memset(tmp, 0, sizeof(tmp)); // msan
    if (sWordList.size() >= sizeof(tmp)) {
        return -1;
    }

    for (int l = 1; l < WLL_MAX; ++l) {
        const char *pwl = (const char*) mnLanguages[l];
        if (!pwl) {
            continue;
        }
        int m = mnLanguageLens[l];
        memcpy(tmp, sWordList.c_str(), sWordList.size() + 1);

        // The Chinese dialects have many words in common, match full phrase
        int maxTries = (l == WLL_CHINESE_S || l == WLL_CHINESE_T) ? 24 : 8;

        int nHit = 0;
        int nMiss = 0;
        char *p, *token;
        p = strtok_r(tmp, " ", &token);
        while (p != nullptr) {
            int ofs;
            if (0 == GetWordOffset(p, pwl, m, ofs)) {
                nHit++;
            } else {
                nMiss++;
            }

            if (!maxTries--) {
                break;
            }
            p = strtok_r(nullptr, " ", &token);
        }

        // Chinese dialects overlap too much to tolerate failures
        if ((l == WLL_CHINESE_S || l == WLL_CHINESE_T) &&
            nMiss > 0) {
            continue;
        }

        if (nHit > nMiss && nMiss < 2) { // tolerate max 2 failures
            memory_cleanse(tmp, sizeof(tmp));
            return l;
        }
    }

    memory_cleanse(tmp, sizeof(tmp));
    return 0;
}

int Encode(int nLanguage, const std::vector<uint8_t, secure_allocator<uint8_t>> &vEntropy, SecureString &sWordList, std::string &sError)
{

    sWordList = "";

    if (nLanguage < 1 || nLanguage >= WLL_MAX || !mnLanguages[nLanguage]) {
        sError = "Unknown language.";
        return 1;
    }

    // Checksum is 1st n bytes of the sha256 hash
    uint8_t hash[32];
    sha256(hash, vEntropy.data(), vEntropy.size());

    int nCsSize = vEntropy.size() / 4; // 32 / 8
    if (nCsSize < 1 || nCsSize > 256) {
        sError = "Entropy bytes out of range.";
        return 2;
    }

    std::vector<uint8_t, secure_allocator<uint8_t>> vIn = vEntropy;

    int ncb = nCsSize/8;
    int r = nCsSize % 8;
    if (r != 0) {
        ncb++;
    }
    std::vector<uint8_t, secure_allocator<uint8_t>> vTmp(32);
    memcpy(&vTmp[0], &hash, ncb);
    memset(&vTmp[ncb], 0, 32-ncb);
    memory_cleanse(hash, sizeof(hash));

    vIn.insert(vIn.end(), vTmp.begin(), vTmp.end());

    std::vector<int, secure_allocator<int>> vWord;

    int nBits = vEntropy.size() * 8 + nCsSize;

    int i = 0;
    while (i < nBits) {
        int o = 0;
        int s = i / 8;
        int r = i % 8;

        uint8_t b1 = vIn[s];
        uint8_t b2 = vIn[s+1];

        o = (b1 << r) & 0xFF;
        o = o << (11 - 8);

        if (r > 5) {
            uint8_t b3 = vIn[s+2];
            o |= (b2 << (r-5));
            o |= (b3 >> (8-(r-5)));
        } else {
            o |= (int(b2)) >> ((8 - (11 - 8))-r);
        }

        o = o & 0x7FF;

        vWord.push_back(o);
        i += 11;
    }

    const char *pwl = (const char*) mnLanguages[nLanguage];
    int m = mnLanguageLens[nLanguage];

    for (size_t k = 0; k < vWord.size(); ++k) {
        int o = vWord[k];

        SecureString sWord;
        if (0 != GetWord(o, pwl, m, sWord)) {
            sError = strprintf("Word extract failed %d, language %d.", o, nLanguage);
            return 3;
        }

        if (sWordList != "") {
            sWordList += " ";
        }
        sWordList += sWord;
    }

    if (nLanguage == WLL_JAPANESE) {
        ReplaceStrInPlace(sWordList, " ", "\u3000");
    }

    return 0;
}

int Decode(int &nLanguage, const SecureString &sWordListIn, std::vector<uint8_t, secure_allocator<uint8_t>> &vEntropy, std::string &sError, bool fIgnoreChecksum)
{

    SecureString sWordList = sWordListIn;
    NormaliseInput(sWordList);

    if (nLanguage == -1) {
        nLanguage = DetectLanguage(sWordList);
    }

    if (nLanguage < 1 || nLanguage >= WLL_MAX || !mnLanguages[nLanguage]) {
        sError = "Unknown language";
        return 1;
    }

    if (sWordList.size() >= 2048) {
        sError = "Word List too long.";
        return 2;
    }

    if (strstr(sWordList.c_str(), "  ") != nullptr) {
        sError = "Multiple spaces between words";
        return 4;
    }

    std::vector<int, secure_allocator<int>> vWordInts;
    int rv = GetWordOffsets(nLanguage, sWordList, vWordInts, sError);
    if (0 != rv) {
        return rv;
    }

    if (!fIgnoreChecksum) {
        size_t num_words = vWordInts.size();
        if (num_words != 12 && num_words != 15 && num_words != 18 &&
            num_words != 21 && num_words != 24) {
            sError = "Invalid number of words";
            return 4;
        }
    }

    int nBits = vWordInts.size() * 11;
    int nBytes = nBits/8 + (nBits % 8 == 0 ? 0 : 1);
    vEntropy.resize(nBytes);

    memset(vEntropy.data(), 0, nBytes);

    int i = 0;
    size_t wl = vWordInts.size();
    size_t el = vEntropy.size();
    for (size_t k = 0; k < wl; ++k) {
        int o = vWordInts[k];

        int s = i / 8;
        int r = i % 8;

        vEntropy[s] |= (o >> (r+3)) & 0x7FF;

        if (s < int(el)-1) {
            if (r > 5) {
                vEntropy[s+1] |= (uint8_t) ((o >> (r-5))) & 0x7FF;
                if (s < int(el)-2) {
                    vEntropy[s+2] |= (uint8_t) (o << (8-(r-5))) & 0x7FF;
                }
            } else {
                vEntropy[s+1] |= (uint8_t) (o << (5-r)) & 0x7FF;
            }
        }
        i += 11;
    }

    if (fIgnoreChecksum) {
        return 0;
    }

    // Checksum
    int nLenChecksum = nBits / 32;
    int nLenEntropy = nBits - nLenChecksum;

    int nBytesEntropy = nLenEntropy / 8;
    int nBytesChecksum = nLenChecksum / 8 + (nLenChecksum % 8 == 0 ? 0 : 1);

    std::vector<uint8_t, secure_allocator<uint8_t>> vCS, vCSTest;

    vCS.resize(nBytesChecksum);
    memcpy(vCS.data(), &vEntropy[nBytesEntropy], nBytesChecksum);

    vEntropy.resize(nBytesEntropy);

    uint8_t hash[32];
    sha256(hash, vEntropy.data(), vEntropy.size());

    vCSTest.resize(nBytesChecksum);
    memcpy(vCSTest.data(), &hash, nBytesChecksum);
    memory_cleanse(hash, sizeof(hash));

    int r = nLenChecksum % 8;
    if (r > 0) {
        vCSTest[nBytesChecksum-1] &= (((1<<r)-1) << (8-r));
    }
    if (vCSTest != vCS) {
        sError = "Checksum mismatch.";
        return 5;
    }

    return 0;
};

static int mnemonicKdf(const uint8_t *password, size_t lenPassword,
    const uint8_t *salt, size_t lenSalt, size_t nIterations, uint8_t *out)
{
    /*
    https://tools.ietf.org/html/rfc2898
    5.2 PBKDF2

    F (P, S, c, i) = U_1 \xor U_2 \xor ... \xor U_c
    where
        U_1 = PRF (P, S || INT (i)) ,
        U_2 = PRF (P, U_1) ,
        ...
        U_c = PRF (P, U_{c-1}) .
    */

    // Output length is always 64bytes, only 1 block

    if (nIterations < 1) {
        return 1;
    }

    uint8_t r[64];

    const unsigned char one_be[4] = {0, 0, 0, 1};
    CHMAC_SHA512 ctx(password, lenPassword);
    CHMAC_SHA512 ctx_state = ctx;
    ctx.Write(salt, lenSalt);
    ctx.Write(one_be, 4);
    ctx.Finalize(r);
    memcpy(out, r, 64);

    for (size_t k = 1; k < nIterations; ++k) {
        ctx= ctx_state;
        ctx.Write(r, 64);
        ctx.Finalize(r);

        for (size_t i = 0; i < 64; ++i) {
            out[i] ^= r[i];
        }
    }
    memory_cleanse(r, sizeof(r));

    return 0;
};

int ToSeed(const SecureString &sMnemonic, const SecureString &sPasswordIn, std::vector<uint8_t, secure_allocator<uint8_t>> &vSeed)
{

    vSeed.resize(64);

    SecureString sWordList = sMnemonic, sPassword = sPasswordIn;
    NormaliseInput(sWordList);
    NormaliseInput(sPassword);

    if (strstr(sWordList.c_str(), "  ") != nullptr) {
        return 1;
    }

    int nIterations = 2048;

    SecureString sSalt = SecureString("mnemonic") + sPassword;

    if (0 != mnemonicKdf((uint8_t*)sWordList.data(), sWordList.size(),
        (uint8_t*)sSalt.data(), sSalt.size(), nIterations, &vSeed[0])) {
        return 1;
    }

    return 0;
};

int AddChecksum(int nLanguage, const SecureString &sWordListIn, SecureString &sWordListOut, std::string &sError)
{
    SecureString sWordList = sWordListIn;
    NormaliseInput(sWordList);

    sWordListOut = "";
    if (nLanguage == -1) {
        nLanguage = DetectLanguage(sWordList); // Needed here for MnemonicEncode, MnemonicDecode will complain if in error
    }

    int rv;
    std::vector<uint8_t, secure_allocator<uint8_t>> vEntropy;
    if (0 != (rv = Decode(nLanguage, sWordList, vEntropy, sError, true))) {
        return rv;
    }
    if (0 != (rv = Encode(nLanguage, vEntropy, sWordListOut, sError))) {
        return rv;
    }
    if (0 != (rv = Decode(nLanguage, sWordListOut, vEntropy, sError))) {
        return rv;
    }

    return 0;
};

int GetWord(int nLanguage, int nWord, SecureString &sWord, std::string &sError)
{
    if (nLanguage < 1 || nLanguage >= WLL_MAX || !mnLanguages[nLanguage]) {
        sError = "Unknown language.";
        return 1;
    }

    const char *pwl = (const char*) mnLanguages[nLanguage];
    int m = mnLanguageLens[nLanguage];

    if (0 != GetWord(nWord, pwl, m, sWord)) {
        sError = strprintf("Word extract failed %d, language %d.", nWord, nLanguage);
        return 3;
    }

    return 0;
};

std::string GetLanguage(int nLanguage)
{
    if (nLanguage < 1 || nLanguage >= WLL_MAX || !mnLanguages[nLanguage]) {
        return "Unknown";
    }

    return mnLanguagesDesc[nLanguage];
};

std::string ListEnabledLanguages(std::string separator)
{
    std::string enabled_languages;
    for (size_t k = 1; k < WLL_MAX; ++k) {
        if (!HaveLanguage(k)) {
            continue;
        }
        if (enabled_languages.size()) {
            enabled_languages += separator;
        }
        enabled_languages += mnLanguagesTag[k];
    }
    return enabled_languages;
};

bool HaveLanguage(int nLanguage){
    return mnLanguages[nLanguage];
}

} // namespace mnemonic
} // namespace bsx