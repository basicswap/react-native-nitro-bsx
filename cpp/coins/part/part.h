/*Copyright (c) 2025-2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include <coins/btc_base/interface.h>
#include <coins/part/chainparams.h>
#include <coins/part/primitives.h>
#include <coins/part/stake.h>

namespace bsx {
namespace part {

struct StealthAddress {
    std::array<unsigned char, 33> m_scan_pubkey{};
    std::array<unsigned char, 33> m_spend_pubkey{};
    uint8_t m_prefix_bits{0};
    uint32_t m_prefix_bitfield{0};
};

struct StakeRejection {
    int height{-1};
    uint256 block_hash;
    std::string source_txid;
    std::string reason;
    // The reason is in the block itself, not in what the server sent with it
    bool invalid_block{false};
    int64_t time{0};
    const ChainClient *server{nullptr};
    std::string server_host;
};

class Interface : public btc_base::Interface {
  public:
    Interface(BSXContext *context, int chain_type,
              std::unique_ptr<bsx::ChainParams> chain_params = nullptr)
        : btc_base::Interface(context, chain_type,
                              chain_params ? std::move(chain_params)
                                           : std::make_unique<part::ChainParams>(chain_type))
    {
    }
    int coinType() const override { return Coins::PART; }
    const char *coinTicker() const override { return "PART"; }
    uint32_t mainnetSlip44() const override { return 44; }
    int txVersion() const override { return 0xA0; }
    int witnessScaleFactor() const override { return 2; }
    size_t getWitnessStackSerialisedLength(
        std::vector<std::vector<unsigned char>> &witness_stack) const override;
    size_t getWitnessStackSerialisedLength(
        std::vector<std::vector<std::vector<unsigned char>>> &witness_stacks) const override;
    size_t estLockTxVSize() const override { return 138; }
    size_t estLockASpendTxVSize() const override { return 200; }
    size_t estLockBSpendTxVSize() const override { return 138; }

    std::shared_ptr<bsx::Transaction> getTransaction() const override
    {
        auto tx = static_pointer_cast<bsx::Transaction>(std::make_shared<Transaction>());
        tx->setVersion(txVersion());
        return tx;
    }
    std::shared_ptr<bsx::BlockHeader> getBlockHeader() const override
    {
        return static_pointer_cast<bsx::BlockHeader>(std::make_shared<BlockHeader>());
    }
    int getScriptForPubkeyHash(std::vector<unsigned char> &script_dest,
                               const std::vector<unsigned char> &pkh) const override;
    int getPubkeyHashFromScript(std::vector<unsigned char> &pkh,
                                const std::vector<unsigned char> &script) const override;
    uint32_t accountPurpose() const override { return 44; }
    std::string sendAddressRefusal(const std::string &address) const override;
    int addPaymentOutputs(bsx::Transaction &tx, const std::string &address,
                          int64_t value) const override;
    int decodeStealthAddress(StealthAddress &sx, const std::string &address) const;

    int getSignatureHash(unsigned char *out, const std::vector<unsigned char> &prevout_script,
                         const bsx::Transaction *ptx, unsigned int input_n, int hash_type,
                         int64_t prevout_value, SignatureHashes &hashes) const override;

    bool verifiesStake() const override { return m_verify_stake; };
    bool relayFeeWithoutEstimate() const override { return true; }
    // basicswap's default Particl override_feerate; the regtest rig's nodes run without it
    int64_t minFeeRate() const override
    {
        return chainType() == ChainParams::REGTEST ? 1000 : 200000;
    }
    int64_t targetSpacing() const override;
    void setVerifyStake(bool verify) override { m_verify_stake = verify; };
    int verifiedHeight() override REQUIRES(m_db->m_mtx_db);
    void getStakeStatus(nlohmann::json &j) override REQUIRES(m_db->m_mtx_db);
    bool needsChainCommitment(int anchor_height) override REQUIRES(m_db->m_mtx_db);
    int setChainCommitment(int height, const std::vector<unsigned char> &modifier,
                           const std::vector<unsigned char> &frontier, int64_t parent_time) override
        REQUIRES(m_db->m_mtx_db);
    int holdChainCommitment(int height, const std::vector<unsigned char> &modifier,
                            const std::vector<unsigned char> &frontier,
                            int64_t parent_time) override REQUIRES(m_db->m_mtx_db);
    int pendingChainCommitment() override REQUIRES(m_db->m_mtx_db);
    int askChainCommitment(ElectrumClient &client) override REQUIRES(m_db->m_mtx_db);
    CommitmentReply checkChainCommitmentReply(const ElectrumResponse &response,
                                              std::string &detail) override
        REQUIRES(m_db->m_mtx_db);
    int applyChainCommitment() override REQUIRES(m_db->m_mtx_db);
    void dropChainCommitment() override REQUIRES(m_db->m_mtx_db);
    void requestStakeProofs() override REQUIRES(m_mtx_chain, m_db->m_mtx_db);
    int processStakeProofs(std::shared_ptr<ElectrumResponse> response) override
        REQUIRES(m_db->m_mtx_db);

    int stakeTargetRequired(int height, uint32_t &bits) REQUIRES(m_mtx_chain);

    StakeRejection stakeRejection() LOCKS_EXCLUDED(m_mtx_chain);
    void failedBlocksCleared() override REQUIRES(m_mtx_chain, m_db->m_mtx_db);

    static constexpr int STAKE_PROOFS_PER_REQUEST = 100;
    static_assert(StakeHistory::MAX_ENTRIES >= (size_t)STAKE_PROOFS_PER_REQUEST,
                  "a source above the request's commitment must still be in the stake history");
    static constexpr int64_t STAKE_REJECTION_RETRY_SECONDS = 3600;
    // A full node allows 15 s against network-adjusted time; the module's own clock gets more slack
    static constexpr int64_t STAKE_MAX_FUTURE_SECONDS = 60;

  protected:
    bool checkBlockHeaderContext(const BlockIndex &prev,
                                 std::shared_ptr<bsx::BlockHeader> header) const override
        REQUIRES(m_mtx_chain);
    bool dissentCarriesWork(int height, std::shared_ptr<bsx::BlockHeader> header,
                            const bsx::BlockHeader &contradicted) const override
    {
        return true;
    }

  private:
    bool checkBlockHeader(int height, std::shared_ptr<bsx::BlockHeader> header) const override;
    int targetRequiredAfter(const BlockIndex &prev, uint32_t &bits) const REQUIRES(m_mtx_chain);
    int verifiedHeightLocked() REQUIRES(m_mtx_chain, m_db->m_mtx_db);
    bool stakeRejectionCurrent() REQUIRES(m_mtx_chain);
    void loadStakeState() REQUIRES(m_mtx_chain, m_db->m_mtx_db);
    int saveStakeState() REQUIRES(m_mtx_chain, m_db->m_mtx_db);
    bool verifyStakeProof(const nlohmann::json &proof, BlockIndex *block_index,
                          StakeRejection &rejection) REQUIRES(m_mtx_chain);
    void recordVerifiedBlock(const uint256 &block_hash) REQUIRES(m_mtx_chain);
    void resetStakeState() REQUIRES(m_mtx_chain);
    bool rewindToBestChain() REQUIRES(m_mtx_chain);
    bool onBestChain(int height, const uint256 &hash) REQUIRES(m_mtx_chain);

    bool m_verify_stake{true};
    bool m_stake_state_loaded{false};
    MerkleFrontier m_frontier GUARDED_BY(m_mtx_chain);
    int m_verified_height GUARDED_BY(m_mtx_chain){-1};
    uint256 m_verified_modifier GUARDED_BY(m_mtx_chain);
    uint256 m_verified_hash GUARDED_BY(m_mtx_chain);
    StakeHistory m_stake_history GUARDED_BY(m_mtx_chain);
    StakeRejection m_stake_rejection GUARDED_BY(m_mtx_chain);
    int m_commit_height GUARDED_BY(m_mtx_chain){-1};
    int64_t m_commit_parent_time GUARDED_BY(m_mtx_chain){0};
    struct PendingCommitment {
        int m_height{-1};
        MerkleFrontier m_frontier;
        uint256 m_modifier;
        int64_t m_parent_time{0};
    };
    PendingCommitment m_pending_commitment GUARDED_BY(m_mtx_chain);
    int stageChainCommitment(int height, const std::vector<unsigned char> &modifier,
                             const std::vector<unsigned char> &frontier, int64_t parent_time)
        REQUIRES(m_db->m_mtx_db);
    bool commitmentFitsAnchor(int height) REQUIRES(m_mtx_chain);
    // The batch in flight was proven against the frontier as it stood when asked
    int64_t m_stake_request_id GUARDED_BY(m_mtx_chain){0};
    int64_t m_stake_request_counter GUARDED_BY(m_mtx_chain){0};
    int m_request_cp_height GUARDED_BY(m_mtx_chain){-1};
    uint256 m_request_root GUARDED_BY(m_mtx_chain);
    uint256 m_request_block_hash GUARDED_BY(m_mtx_chain);
};

} // namespace part
} // namespace bsx
