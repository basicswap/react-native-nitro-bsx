/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "crypto/secure_bytes.h"
#include "wallet/xmr/scanner.h"

#include <array>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace bsx {
namespace xmr {

// wallet2's get_reserve_proof (V2). spend_keys[i] is the spend secret of the address outputs[i] was
// paid to, the main address's or a subaddress's; the main address signs too, as wallet2's always does.
int reserveProof(std::string &proof, const secure_bytes &spend_key, const secure_bytes &view_key,
                 const std::vector<ScannedOutput> &outputs,
                 const std::vector<secure_bytes> &spend_keys, const std::string &message);
// Over outputs received at the wallet's main address.
int reserveProof(std::string &proof, const secure_bytes &spend_key, const secure_bytes &view_key,
                 const std::vector<ScannedOutput> &outputs, const std::string &message);
struct ReserveProofEntry {
    std::array<unsigned char, 32> txid{}, shared_secret{}, key_image{};
    uint64_t index{0};
    std::array<unsigned char, 64> shared_secret_sig{}, key_image_sig{};
};
struct ReserveProof {
    std::vector<ReserveProofEntry> entries;
    // Each address that signs: its spend public key and signature
    std::vector<std::pair<std::array<unsigned char, 32>, std::array<unsigned char, 64>>> signers;
};
struct ReserveProofResult {
    bool good{false};
    uint64_t total{0}, spent{0};
};

// check_reserve_proof's reading of a V2 proof: refuses one it can't read, a duplicate output, key
// image or signer, or an invalid key image.
int parseReserveProof(ReserveProof &proof, std::string &error, const std::string &text);
// The rest of check_reserve_proof, given the daemons' answers: txs[i] is entry i's mined tx, its
// txid already checked, and spent[i] whether its key image is spent. 1 with error where wallet2
// throws; a signature that doesn't check leaves good false.
int checkReserveProof(ReserveProofResult &result, std::string &error, const Interface &ci,
                      const ReserveProof &proof, std::span<const unsigned char> spend_pubkey,
                      std::span<const unsigned char> view_pubkey, const std::string &message,
                      const std::vector<Tx> &txs, const std::vector<bool> &spent);
// Each output's key image, for outputs received at the main address of spend_key.
int keyImages(std::vector<std::vector<unsigned char>> &images, const secure_bytes &spend_key,
              const std::vector<ScannedOutput> &outputs);

} // namespace xmr
} // namespace bsx
