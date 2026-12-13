/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "crypto/secure_bytes.h"
#include "wallet/xmr/scanner.h"

#include <string>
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
// Each output's key image, for outputs received at the main address of spend_key.
int keyImages(std::vector<std::vector<unsigned char>> &images, const secure_bytes &spend_key,
              const std::vector<ScannedOutput> &outputs);

} // namespace xmr
} // namespace bsx
