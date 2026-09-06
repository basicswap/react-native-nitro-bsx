/*Copyright (c) 2025-2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "util/base58.h"
#include "util/bech32.h"
#include "util/log.h"
#include "util/str.h"

#include <cstdint>
#include <string>
#include <vector>

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
    bsx::SetLogLevel(bsx::LOG_ERROR + 1);
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const std::string str(reinterpret_cast<const char *>(data), size);
    std::vector<unsigned char> out;
    (void)DecodeBase58(str, out, 1000);
    (void)DecodeBase58Check(str, out, 1000);
    bech32::Decode(str);
    bech32::Decode(str, bech32::CharLimit::BECH32_BTC);
    bsx::decode_hex(out, str);
    return 0;
}
