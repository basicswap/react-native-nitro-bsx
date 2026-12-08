/*Copyright (c) 2025 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include <cstdint>
#include <span>
#include <vector>

namespace bsx {
class BSXContext;
namespace smsg {
const int SMSG_ID_LEN = 28; // timestamp + hash
class EncryptOptions {
  public:
    bool deterministic = true;
    int64_t timestamp = 0;
    int32_t ttl = 60 * 60;
    int32_t difficulty_target = 0x1EFFFFFF;
    uint8_t minor_version = 2;
};

int getID(unsigned char *out, const unsigned char *msg, size_t msg_len);
int getTimestamp(int64_t &out, const unsigned char *msg, size_t msg_len);
int getTTL(int32_t &out, const unsigned char *msg, size_t msg_len);
bool expired(const unsigned char *msg, size_t msg_len, int64_t now, int64_t clock_skew);

int encrypt(std::vector<unsigned char> &out, std::span<const unsigned char> key_from,
            const std::vector<unsigned char> &pk_to, const std::vector<unsigned char> &msg,
            BSXContext *bsxm, EncryptOptions *options = NULL);

// sig_out, when set, takes the sender's 65-byte signature over the bound hash
int decrypt(std::vector<unsigned char> &out, std::vector<unsigned char> &pk_from,
            std::span<const unsigned char> key, const std::vector<unsigned char> &msg,
            BSXContext *bsxm, std::vector<unsigned char> *sig_out = nullptr);

// The pubkey whose 65-byte sig signed msg to pk_to at timestamp, as smsg 2.2 binds them
int recoverSender(std::vector<unsigned char> &pk_from, const unsigned char *sig, int64_t timestamp,
                  const unsigned char *pk_to, const unsigned char *msg, size_t msg_len,
                  BSXContext *bsxm);

} // namespace smsg
} // namespace bsx
