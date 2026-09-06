/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include <coins/chainparams.h>

#include <cstring>

namespace bsx {

int ChainParams::getBase58Prefix(std::vector<unsigned char> &out, int type) const
{
    if (type >= (int)m_base58Prefixes.size()) {
        return 1;
    }
    out = m_base58Prefixes[type];
    return 0;
}

int ChainParams::getBech32Prefix(std::vector<unsigned char> &out, int type) const
{
    if (type >= (int)m_bech32Prefixes.size()) {
        return 1;
    }
    out = m_bech32Prefixes[type];
    return 0;
}

int ChainParams::getAddressPrefixType(int &prefix_type, int &prefix_len,
                                      const std::vector<unsigned char> &address_data) const
{
    for (int i = 0; i < (int)m_base58Prefixes.size(); i++) {
        const auto &prefix = m_base58Prefixes[i];
        if (address_data.size() < prefix.size()) {
            continue;
        }
        if (memcmp(prefix.data(), address_data.data(), prefix.size()) != 0) {
            continue;
        }
        prefix_type = i;
        prefix_len = prefix.size();
        return 0;
    }
    return 1;
}

} // namespace bsx
