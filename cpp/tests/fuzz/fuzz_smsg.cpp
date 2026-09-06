/*Copyright (c) 2025-2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "BSXContext.h"
#include "smsg.h"
#include "util/log.h"

#include <cstdint>
#include <vector>

static bsx::BSXContext *context;
static const std::vector<unsigned char> key(32, 0x11);

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
    bsx::SetLogLevel(bsx::LOG_ERROR + 1);
    context = new bsx::BSXContext();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    unsigned char id[28];
    int64_t timestamp;
    bsx::smsg::getID(id, data, size);
    bsx::smsg::getTimestamp(timestamp, data, size);
    const std::vector<unsigned char> msg(data, data + size);
    std::vector<unsigned char> out, pk_from;
    bsx::smsg::decrypt(out, pk_from, key, msg, context);
    return 0;
}
