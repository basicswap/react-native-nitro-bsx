/*Copyright (c) 2025 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "debug.h"

#include "log.h"
#include "str.h"

#include <cstdint>
#include <string>
#include <vector>

namespace bsx {
void log_hex(const char *tag, const unsigned char *data, size_t len)
{
    std::vector<uint8_t> v(data, data + len);
    std::string s;
    encode_hex(s, v);
    LOGD("log_hex %s %s", tag, s.c_str());
}

} // namespace bsx
