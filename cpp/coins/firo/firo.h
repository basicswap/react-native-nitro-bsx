/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include <coins/btc_base/interface.h>
#include <coins/btc_base/primitives.h>
#include <coins/firo/chainparams.h>
#include <coins/firo/primitives.h>

namespace bsx {
class BSXContext;
namespace firo {

class Interface : public btc_base::Interface {
  public:
    Interface(BSXContext *context, int chain_type,
              std::unique_ptr<bsx::ChainParams> chain_params = nullptr)
        : btc_base::Interface(context, chain_type,
                              chain_params ? std::move(chain_params)
                                           : std::make_unique<firo::ChainParams>(chain_type)) {};
    int coinType() const override { return Coins::FIRO; };
    int txVersion() const override { return 2; };
    int witnessScaleFactor() const override { return 1; };
    // Firo's IsDust is disabled
    int64_t dustRelayFee() const override { return 0; }
    int64_t MaxMoney() const override { return 21400000 * Coin(); }
    int64_t targetSpacing() const override { return 150; }
    const char *coinTicker() const override { return "FIRO"; }
    uint32_t mainnetSlip44() const override { return 136; }
    size_t estLockBSpendTxVSize() const override { return 192; }
    bool canHoldLockA() const override { return false; }

    std::shared_ptr<bsx::Transaction> getTransaction() const override
    {
        auto tx = static_pointer_cast<bsx::Transaction>(std::make_shared<Transaction>());
        tx->setVersion(txVersion());
        return tx;
    }
    std::shared_ptr<bsx::BlockHeader> getBlockHeader() const override;

    int getScriptForPubkeyHash(std::vector<unsigned char> &script_dest,
                               const std::vector<unsigned char> &pkh) const override;
    uint32_t accountPurpose() const override { return 44; }
    int setInputSignature(btc_base::Input &txin, std::vector<unsigned char> &&sig,
                          const std::vector<unsigned char> &pubkey) const override;
    int getPubkeyHashFromScript(std::vector<unsigned char> &pkh,
                                const std::vector<unsigned char> &script) const override;

    int getSignatureHash(unsigned char *out, const std::vector<unsigned char> &prevout_script,
                         const bsx::Transaction *ptx, unsigned int input_n, int hash_type,
                         int64_t prevout_value, SignatureHashes &hashes) const override;
    int setBLockSpendSignature(bsx::Input &txin, const std::vector<unsigned char> &sig,
                               const std::vector<unsigned char> &pubkey) const override;

  protected:
    // Hash linkage only, as electrum-firo: neither FiroPoW nor the difficulty is checked.
    bool checkBlockHeaderContext(const BlockIndex &prev,
                                 std::shared_ptr<bsx::BlockHeader> header) const override
        REQUIRES(m_mtx_chain)
    {
        return true;
    }
    bool dissentCarriesWork(int height, std::shared_ptr<bsx::BlockHeader> header,
                            const bsx::BlockHeader &contradicted) const override
    {
        return true;
    }

  private:
    bool checkBlockHeader(int height, std::shared_ptr<bsx::BlockHeader> header) const override
    {
        return true;
    }
};

} // namespace firo
} // namespace bsx
