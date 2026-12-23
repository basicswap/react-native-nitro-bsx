/*Copyright (c) 2025-2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "crypto/secure_bytes.h"

#include <string>
#include <string_view>
#include <vector>

signed char HexDigit(char c);
/**
 * Tests if the given character is a whitespace character. The whitespace characters
 * are: space, form-feed ('\f'), newline ('\n'), carriage return ('\r'), horizontal
 * tab ('\t'), and vertical tab ('\v').
 *
 * This function is locale independent. Under the C locale this function gives the
 * same result as std::isspace.
 *
 * @param[in] c     character to test
 * @return          true if the argument is a whitespace character; otherwise false
 */
constexpr inline bool IsSpace(char c) noexcept
{
    return c == ' ' || c == '\f' || c == '\n' || c == '\r' || c == '\t' || c == '\v';
}
[[nodiscard]] inline std::string_view TrimStringView(std::string_view str,
                                                     std::string_view pattern = " \f\n\r\t\v")
{
    std::string::size_type front = str.find_first_not_of(pattern);
    if (front == std::string::npos) {
        return {};
    }
    std::string::size_type end = str.find_last_not_of(pattern);
    return str.substr(front, end - front + 1);
}
namespace bsx {

int decode_hex(std::vector<unsigned char> &vch, const std::string &str);
int decode_hex(secure_bytes &vch, const std::string &str);
int encode_hex(std::string &str, const std::vector<unsigned char> &vch);

std::string hex_str(const std::vector<unsigned char> &vch);
std::string hex_str(const unsigned char *data, size_t size);
std::string hex_str_r(const unsigned char *data, size_t size);

std::string unix_to_iso(time_t timestamp);
// "yyyy-mm-dd" in UTC, a date standing for its 00:00 UTC
std::string unix_to_iso_date(time_t timestamp);
int iso_date_to_unix(int64_t &out, const std::string &date);

std::string format_amount(int64_t amount, int scale, int display_scale);

constexpr char to_lower(char c) { return (c >= 'A' && c <= 'Z' ? (c - 'A') + 'a' : c); }
std::string to_lower(const std::string &str);
int strnicmp(const char *s1, const char *s2, size_t n);
char *strnstr(const char *haystack, const char *needle, size_t len);
char *strnistr(const char *haystack, const char *needle, size_t len);
char *strnchr(const char *haystack, char needle, size_t len);

void reverse_in_place(unsigned char *data, size_t len);

} // namespace bsx
