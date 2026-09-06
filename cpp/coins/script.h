/*Copyright (c) 2025 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

namespace bsx {

struct SignatureHashes {
    bool m_hashed_prevouts{false};
    bool m_hashed_sequence{false};
    bool m_hashed_outputs{false};
    unsigned char m_hash_prevouts[32];
    unsigned char m_hash_sequence[32];
    unsigned char m_hash_outputs[32];
};

} // namespace bsx
