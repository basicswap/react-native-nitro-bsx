/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include <crypto/merkle.h>
#include <secp256k1_hash.h>

#include <cstring>

namespace bsx {

int hash_merkle_root(uint256 &out, const std::vector<uint256> &hashes, const uint256 &txid,
                     int tx_pos, const std::function<bool(const unsigned char *, size_t)> &is_tx)
{
    if (tx_pos < 0 || hashes.size() > MAX_MERKLE_BRANCH) {
        return 1;
    }
    secp256k1_sha256 sha;
    unsigned char inner_node[64];
    out = txid;
    for (const auto &hash : hashes) {
        if (tx_pos & 1) {
            if (hash == out) {
                return 1;
            }
            memcpy(inner_node, hash.data(), 32);
            memcpy(inner_node + 32, out.data(), 32);
        } else {
            memcpy(inner_node, out.data(), 32);
            memcpy(inner_node + 32, hash.data(), 32);
        }
        if (is_tx(inner_node, sizeof(inner_node))) {
            return 1;
        }
        secp256k1_sha256_initialize(&sha);
        secp256k1_sha256_write_(&sha, inner_node, sizeof(inner_node));
        secp256k1_sha256_finalize_(&sha, out.data());

        secp256k1_sha256_initialize(&sha);
        secp256k1_sha256_write_(&sha, out.data(), 32);
        secp256k1_sha256_finalize_(&sha, out.data());
        tx_pos >>= 1;
    }

    return tx_pos == 0 ? 0 : 1;
}
} // namespace bsx
