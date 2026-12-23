/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include <vector>

// The smsg id a test logs a sent message under, which the server's ack it feeds back names
inline std::vector<unsigned char> testSmsgId(const std::vector<unsigned char> &subject_id,
                                             int msg_type)
{
    std::vector<unsigned char> smsg_id(28, 0xa5);
    for (size_t i = 0; i < smsg_id.size() && i < subject_id.size(); ++i) {
        smsg_id[i] ^= subject_id[i];
    }
    smsg_id[27] ^= (unsigned char)msg_type;
    return smsg_id;
}
