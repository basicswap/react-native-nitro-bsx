/*Copyright (c) 2025-2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "ltc.h"

#include <coins/btc_base/psbt.h>
#include <util/log.h>

namespace bsx {
namespace ltc {

// Only an empty MWEB body is read, so a tx carrying one is refused
int Transaction::readExtension(unsigned char flags, const unsigned char *data, size_t &o,
                               size_t data_len)
{
    if (flags & MWEB_FLAG) {
        if (o >= data_len || data[o] != 0) {
            return -1;
        }
        ++o;
        m_hogex = true;
        flags &= ~MWEB_FLAG;
    }
    return flags == 0 ? 0 : -1;
}

void Transaction::writeExtension(std::vector<unsigned char> &out) const
{
    if (m_hogex) {
        out.push_back(0);
    }
}

// The mweb kernel count is required of every v2 packet, mweb or not: ltcd
// treats it as one of the fields that must be present before it will accept one,
// and there is no BIP370 equivalent to carry it.
int Interface::makePsbt(std::vector<unsigned char> &out, const bsx::Transaction &tx,
                        const std::map<int, bsx::SwapInput> &prevouts) const
{
    const unsigned char MWEB_KERNEL_COUNT = 0x92;
    const std::vector<btc_base::PsbtGlobal> extra_globals{{MWEB_KERNEL_COUNT, {0x00}}};
    return btc_base::makePsbtV2(out, tx, prevouts, extra_globals);
}

int Interface::retargetLookback(int height) const
{
    const int interval = m_chain_params->retargetInterval();
    return height == interval ? interval - 1 : interval;
}

bool Interface::checkBlockHeader(int height, std::shared_ptr<bsx::BlockHeader> header) const
{
    auto *ltc_header = dynamic_cast<const bsx::ltc::BlockHeader *>(header.get());
    if (!ltc_header) {
        LOGE("Invalid %s header class!", coinTicker());
        return false;
    }
    uint256 pow_hash;
    int rv = ltc_header->getPoWHash(pow_hash);
    if (rv != 0) {
        LOGE("Invalid %s header getPoWHash failed!", coinTicker());
        return false;
    }

    return checkProofOfWork(pow_hash, header->getBits());
}
} // namespace ltc
} // namespace bsx
