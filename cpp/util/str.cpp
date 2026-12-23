/*Copyright (c) 2025-2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "str.h"
#include "strencodings.h"
#include "tinyformat.h"
#include <ctime>
#include <stdint.h>
#include <string.h>

static const signed char p_util_hexdigit[256] = {
    -1,  -1,  -1,  -1, -1, -1,  -1,  -1,  -1,  -1,  -1,  -1, -1, -1, -1, -1, -1, -1,  -1,  -1,
    -1,  -1,  -1,  -1, -1, -1,  -1,  -1,  -1,  -1,  -1,  -1, -1, -1, -1, -1, -1, -1,  -1,  -1,
    -1,  -1,  -1,  -1, -1, -1,  -1,  -1,  0,   1,   2,   3,  4,  5,  6,  7,  8,  9,   -1,  -1,
    -1,  -1,  -1,  -1, -1, 0xa, 0xb, 0xc, 0xd, 0xe, 0xf, -1, -1, -1, -1, -1, -1, -1,  -1,  -1,
    -1,  -1,  -1,  -1, -1, -1,  -1,  -1,  -1,  -1,  -1,  -1, -1, -1, -1, -1, -1, 0xa, 0xb, 0xc,
    0xd, 0xe, 0xf, -1, -1, -1,  -1,  -1,  -1,  -1,  -1,  -1, -1, -1, -1, -1, -1, -1,  -1,  -1,
    -1,  -1,  -1,  -1, -1, -1,  -1,  -1,  -1,  -1,  -1,  -1, -1, -1, -1, -1, -1, -1,  -1,  -1,
    -1,  -1,  -1,  -1, -1, -1,  -1,  -1,  -1,  -1,  -1,  -1, -1, -1, -1, -1, -1, -1,  -1,  -1,
    -1,  -1,  -1,  -1, -1, -1,  -1,  -1,  -1,  -1,  -1,  -1, -1, -1, -1, -1, -1, -1,  -1,  -1,
    -1,  -1,  -1,  -1, -1, -1,  -1,  -1,  -1,  -1,  -1,  -1, -1, -1, -1, -1, -1, -1,  -1,  -1,
    -1,  -1,  -1,  -1, -1, -1,  -1,  -1,  -1,  -1,  -1,  -1, -1, -1, -1, -1, -1, -1,  -1,  -1,
    -1,  -1,  -1,  -1, -1, -1,  -1,  -1,  -1,  -1,  -1,  -1, -1, -1, -1, -1, -1, -1,  -1,  -1,
    -1,  -1,  -1,  -1, -1, -1,  -1,  -1,  -1,  -1,  -1,  -1, -1, -1, -1, -1,
};

signed char HexDigit(char c) { return p_util_hexdigit[(unsigned char)c]; }

namespace bsx {

static const char hexmap[16] = {'0', '1', '2', '3', '4', '5', '6', '7',
                                '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'};

template <typename T> static int decode_hex_into(T &vch, const std::string &str)
{
    vch.clear();
    vch.reserve(str.size() / 2);

    if (str.size() % 2 != 0) {
        return -1;
    }
    auto it = str.begin();
    while (it != str.end()) {
        auto c1 = HexDigit(*(it++));
        if (it == str.end()) {
            return -1;
        }
        auto c2 = HexDigit(*(it++));
        if (c1 < 0 || c2 < 0) {
            return -2;
        }
        vch.push_back(uint8_t(c1 << 4) | uint8_t(c2));
    }
    return 0;
}

int decode_hex(std::vector<unsigned char> &vch, const std::string &str)
{
    return decode_hex_into(vch, str);
}

int decode_hex(secure_bytes &vch, const std::string &str) { return decode_hex_into(vch, str); }

int encode_hex(std::string &str, const std::vector<unsigned char> &vch)
{
    str.clear();
    str.reserve(vch.size() * 2);

    for (size_t i = 0; i < vch.size(); ++i) {
        unsigned char v = vch[i];
        str.push_back(hexmap[v >> 4]);
        str.push_back(hexmap[v & 15]);
    }
    return 0;
}

std::string hex_str(const std::vector<unsigned char> &vch)
{
    std::string rv;
    encode_hex(rv, vch);
    return rv;
}

std::string hex_str(const unsigned char *data, size_t size)
{
    std::string str;
    str.resize(size * 2);

    for (size_t i = 0; i < size; ++i) {
        unsigned char v = *(data + i);
        str[i * 2] = hexmap[v >> 4];
        str[i * 2 + 1] = hexmap[v & 15];
    }
    return str;
}

std::string hex_str_r(const unsigned char *data, size_t size)
{
    std::string str;
    str.resize(size * 2);

    for (int i = size - 1; i >= 0; i--) {
        unsigned char v = *(data + i);
        str[(31 - i) * 2] = hexmap[v >> 4];
        str[(31 - i) * 2 + 1] = hexmap[v & 15];
    }
    return str;
}

std::string unix_to_iso(time_t timestamp)
{
    char time_str[std::size("yyyy-mm-ddThh:mm:ss")];
    strftime(time_str, std::size(time_str), "%FT%T", gmtime(&timestamp));
    return std::string(time_str);
}

std::string unix_to_iso_date(time_t timestamp)
{
    return unix_to_iso(timestamp).substr(0, std::size("yyyy-mm-dd") - 1);
}

int iso_date_to_unix(int64_t &out, const std::string &date)
{
    if (date.size() != std::size("yyyy-mm-dd") - 1 || date[4] != '-' || date[7] != '-') {
        return 1;
    }
    const auto year = ToIntegral<uint16_t>(date.substr(0, 4));
    const auto month = ToIntegral<uint8_t>(date.substr(5, 2));
    const auto day = ToIntegral<uint8_t>(date.substr(8, 2));
    if (!year || !month || !day) {
        return 1;
    }
    struct tm t{};
    t.tm_year = *year - 1900;
    t.tm_mon = *month - 1;
    t.tm_mday = *day;
#ifdef _WIN32
    const time_t value = _mkgmtime(&t);
#else
    const time_t value = timegm(&t);
#endif
    // timegm normalises an impossible date (02-30) into another one
    if (value < 0 || unix_to_iso_date(value) != date) {
        return 1;
    }
    out = value;
    return 0;
}

std::string format_amount(int64_t amount, int scale, int display_scale)
{
    int64_t ep = 1;
    for (int i = 0; i < scale; ++i)
        ep *= 10;

    int64_t n = amount < 0 ? -amount : amount;
    int64_t quotient = n / ep;
    int64_t remainder = n % ep;

    if (display_scale < scale) {
        int64_t dep = 1;
        for (int i = 0; i < scale - display_scale; ++i)
            dep *= 10;
        remainder /= dep;
    } else if (display_scale > scale) {
        for (int i = 0; i < display_scale - scale; ++i)
            remainder *= 10;
    }

    std::string rv = strprintf("%d.%0*d", quotient, display_scale, remainder);
    if (amount < 0) {
        rv = "-" + rv;
    }
    return rv;
}

std::string to_lower(const std::string &str)
{
    std::string rv;
    for (const auto c : str) {
        rv += to_lower(c);
    }
    return rv;
}

int strnicmp(const char *s1, const char *s2, size_t n)
{
    unsigned char u1, u2;

    while (n-- > 0) {
        u1 = to_lower((unsigned char)*s1++);
        u2 = to_lower((unsigned char)*s2++);
        if (u1 != u2) {
            return u1 - u2;
        }
        if (u1 == '\0') {
            return 0;
        }
    }
    return 0;
}

char *strnstr(const char *haystack, const char *needle, size_t len)
{
    size_t i, needle_len;
    if (0 == (needle_len = strlen(needle))) {
        return (char *)haystack;
    }
    if (needle_len > len) {
        return NULL;
    }

    for (i = 0; i <= len - needle_len; i++) {
        if ((*haystack == *needle) && (0 == strncmp(haystack, needle, needle_len))) {
            return (char *)haystack;
        }
        haystack++;
    }
    return NULL;
}

char *strnistr(const char *haystack, const char *needle, size_t len)
{
    size_t i, needle_len;
    if (0 == (needle_len = strlen(needle))) {
        return (char *)haystack;
    }
    if (needle_len > len) {
        return NULL;
    }

    for (i = 0; i <= len - needle_len; i++) {
        if (0 == strnicmp(haystack, needle, needle_len)) {
            return (char *)haystack;
        }
        haystack++;
    }
    return NULL;
}

char *strnchr(const char *haystack, char needle, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        if ((*haystack == needle)) {
            return (char *)haystack;
        }
        haystack++;
    }
    return NULL;
}

void reverse_in_place(unsigned char *data, size_t len)
{
    for (size_t i = 0; i < len / 2; i++) {
        unsigned char temp = data[i];
        data[i] = data[len - 1 - i];
        data[len - 1 - i] = temp;
    }
}

} // namespace bsx
