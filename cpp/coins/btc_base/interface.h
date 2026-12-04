/*Copyright (c) 2025-2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "bsx/swap.h"
#include "bsx/types.h"
#include "coins/interface.h"
#include "coins/types.h"
#include <coins/btc/chainparams.h>

#include <map>
#include <memory>
#include <vector>

namespace bsx {
class BSXContext;
struct SignatureHashes;
namespace btc_base {

class OutPoint;
class Output;
class Transaction;
class BlockHeader;

class Input;

class Interface : public CoinInterface {
  public:
    Interface(BSXContext *context, int chain_type, std::unique_ptr<bsx::ChainParams> chain_params)
        : CoinInterface(context, chain_type, std::move(chain_params)) {};

    int64_t dustThreshold() const override;
    // Bitcoin Core's GetDustThreshold
    int64_t outputDustThreshold(const std::vector<unsigned char> &script) const override;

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

    int getPubkey(std::vector<unsigned char> &out, std::span<const unsigned char> k) const override;
    int getPubkeyHash(std::vector<unsigned char> &out,
                      const std::vector<unsigned char> &pk) const override;

    int sumKeys(secure_bytes &out, std::span<const unsigned char> a,
                std::span<const unsigned char> b) const override;
    int sumPubkeys(std::vector<unsigned char> &out, const std::vector<unsigned char> &A,
                   const std::vector<unsigned char> &B) const override;

    int getExpectedSequence(uint32_t &sequence, int lock_type, int lock_value,
                            std::string &str_error) const override;
    int decodeSequence(int &lock_value, uint32_t sequence) const override;

    int getScriptScriptSig(std::vector<unsigned char> &script_sig,
                           const std::vector<unsigned char> &script) const;
    int decodeAddress(int &address_type, std::vector<unsigned char> &address_data,
                      const std::string &address) const override;
    std::string addressRefusal(const std::string &address) const override;
    int encodeSegwitAddress(std::string &address, int version,
                            const std::vector<unsigned char> &program) const override;
    int findTxSpendableOutput(int &out_n, const std::vector<unsigned char> &tx_data) override;
    bool canSendMercyTx() const override { return true; }
    int getMercyPrevout(int &n, const std::vector<unsigned char> &swipe_tx_data) override;
    int getMercyWatchVouts(std::vector<int> &vouts,
                           const std::vector<unsigned char> &swipe_tx_data) override;
    int createMercyTx(std::vector<unsigned char> &out,
                      const std::vector<unsigned char> &swipe_tx_data,
                      std::span<const unsigned char> keyshare,
                      const std::vector<unsigned char> &script_to,
                      const std::span<const unsigned char> key, int64_t fee_rate,
                      std::string &str_error) override;
    int getMercyKeyshare(std::vector<unsigned char> &keyshare,
                         const std::vector<unsigned char> &tx_data) override;
    int getScriptForAddress(std::vector<unsigned char> &script_dest,
                            const std::string &address) const override;
    // The witness, or the scriptSig on a chain without segwit
    virtual int setInputSignature(btc_base::Input &txin, std::vector<unsigned char> &&sig,
                                  const std::vector<unsigned char> &pubkey) const;
    int getAddressForScript(std::string &address,
                            const std::vector<unsigned char> &script) const override;
    int getScriptDest(std::vector<unsigned char> &script_dest,
                      const std::vector<unsigned char> &script) const override;
    int getScriptForPubkeyHash(std::vector<unsigned char> &script_dest,
                               const std::vector<unsigned char> &pkh) const override;
    int getPubkeyHashFromScript(std::vector<unsigned char> &pkh,
                                const std::vector<unsigned char> &script) const override;
    uint32_t accountPurpose() const override { return 84; }
    int convertScriptForThisChain(std::vector<unsigned char> &script_dest,
                                  const std::vector<unsigned char> &script) const override;
    int getScriptLockTxScript(std::vector<unsigned char> &lock_script, const unsigned char *Kal,
                              const unsigned char *Kaf) const override;
    int getScriptLockRefundTxScript(std::vector<unsigned char> &refund_script,
                                    const unsigned char *Kal, const unsigned char *Kaf,
                                    int csv_val) const override;
    int getScriptLockTxDummyWitness(std::vector<std::vector<unsigned char>> &witness_stack,
                                    const std::vector<unsigned char> &script) const;
    int getScriptLockRefundTxDummyWitness(std::vector<std::vector<unsigned char>> &witness_stack,
                                          const std::vector<unsigned char> &script) const;
    int
    getScriptLockRefundSwipeTxDummyWitness(std::vector<std::vector<unsigned char>> &witness_stack,
                                           const std::vector<unsigned char> &script) const;
    int
    getP2WPKHDummyWitness(std::vector<std::vector<unsigned char>> &witness_stack) const override;
    virtual size_t
    getWitnessStackSerialisedLength(std::vector<std::vector<unsigned char>> &witness_stack) const;
    size_t getWitnessStackSerialisedLength(
        std::vector<std::vector<std::vector<unsigned char>>> &witness_stacks) const override;
    size_t getTxVSize(const bsx::Transaction *tx, size_t add_bytes,
                      size_t add_witness_bytes) const override;
    size_t estLockTxVSize() const override { return 110; }
    size_t estLockASpendTxVSize() const override { return 147; }
    size_t estLockBSpendTxVSize() const override { return 110; }
    int getSignatureScript(std::vector<unsigned char> &prev_script,
                           const std::vector<unsigned char> &script_pubkey) const;
    virtual int setBLockSpendSignature(bsx::Input &txin, const std::vector<unsigned char> &sig,
                                       const std::vector<unsigned char> &pubkey) const;

    int getSignatureHash(unsigned char *out, const std::vector<unsigned char> &prevout_script,
                         const bsx::Transaction *ptx, unsigned int input_n, int hash_type,
                         int64_t prevout_value, SignatureHashes &hashes) const override;
    int getTxSignature(std::vector<unsigned char> &sig, SignatureHashes &hash_cache,
                       std::span<const unsigned char> vk, const std::vector<unsigned char> &txb,
                       int input_n, const std::vector<unsigned char> &prevout_script,
                       int64_t prevout_value) const override;
    int verifyTxSignature(const std::vector<unsigned char> &txb,
                          const std::vector<unsigned char> &sig, const unsigned char *K,
                          int input_n, const std::vector<unsigned char> &prevout_script,
                          int64_t prevout_value) const override;

    int signTxOtVES(std::vector<unsigned char> &ct, const std::vector<unsigned char> &txb,
                    const unsigned char *ks, const unsigned char *Ke, int input_n,
                    const std::vector<unsigned char> &prevout_script,
                    int64_t prevout_value) const override;
    int verifyTxOtVES(const std::vector<unsigned char> &txb, const std::vector<unsigned char> &ct,
                      const unsigned char *Ks, const unsigned char *Ke, int input_n,
                      const std::vector<unsigned char> &prevout_script,
                      int64_t prevout_value) const override;
    int decryptOtVES(std::vector<unsigned char> &sig, const unsigned char *ke,
                     const std::vector<unsigned char> &ct) const override;
    int recoverEncKey(secure_bytes &ke, const std::vector<unsigned char> &ct,
                      const std::vector<unsigned char> &sig,
                      const unsigned char *Ke) const override;

    int signKeyProof(std::vector<unsigned char> &proof, std::span<const unsigned char> key,
                     std::string_view message, std::span<const unsigned char> context) override;
    int verifyKeyProof(std::vector<unsigned char> &pubkey, const std::vector<unsigned char> &proof,
                       std::string_view message, std::span<const unsigned char> context) override;

    int getTxVout(const Transaction &tx, const std::vector<unsigned char> &script_dest);
    int getTxVout(const bsx::Transaction *tx, const std::vector<unsigned char> &script_dest);
    int getLockTxOutpoint(bsx::OutPoint *prevout, const SwapInfo &swap_info,
                          const bsx::Transaction *tx_lock, std::string &str_error);

    int signTx(std::vector<unsigned char> &txb, std::map<int, SwapInput> &mprevouts,
               const std::vector<std::span<const unsigned char>> &vkeys) override;

    int verifySCLockTx(SwapInfo &swap_info, std::string &str_error) override;
    int verifySCLockTxInputs(SwapInfo &swap_info, const std::vector<unsigned char> &utxo_data,
                             std::string &str_error) override;
    int verifySCLockTxOutputs(SwapInfo &swap_info,
                              const std::vector<SwapFeeOutput> &expected_fee_outputs,
                              const std::vector<SwapInput> &request_outputs, int64_t lock_fee_rate,
                              std::string &str_error) override;
    int verifyTxFeeOutputs(const std::vector<unsigned char> &tx_data,
                           const std::vector<SwapFeeOutput> &fee_outputs,
                           std::string &str_error) override;
    int getLockRefundTxFee(int64_t &fee, int64_t locked_coin,
                           const std::vector<unsigned char> &tx_lock_refund_bytes,
                           std::string &str_error) const;
    int verifySCLockSpendTx(SwapInfo &swap_info, const std::vector<SwapFeeOutput> &fee_outputs,
                            std::string &str_error) override;
    int verifySCLockRefundTx(const SwapInfo &swap_info, std::string &str_error) override;
    int verifySCLockRefundSpendTx(const SwapInfo &swap_info, std::string &str_error) override;

    int extractTxSig(std::vector<unsigned char> &out, size_t witness_element,
                     const std::vector<unsigned char> &tx_data, std::string &str_error) override;

    int setSCLockSpendTxSig(SwapTx &stx, const SwapInfo &swap_info,
                            std::span<const unsigned char> ka, std::span<const unsigned char> kb,
                            std::string &str_error) const override;

    int setSCLockRefundTxSig(std::vector<unsigned char> &out, const SwapInfo &swap_info,
                             std::string &str_error) const override;

    int setSCLockRefundSpendTxSig(std::vector<unsigned char> &out, const SwapInfo &swap_info,
                                  std::span<const unsigned char> ka,
                                  std::span<const unsigned char> kb,
                                  std::string &str_error) const override;

    int createALockRefundSwipeTx(SwapTx &stx_lock_a_refund_swipe, const SwapInfo &swap_info,
                                 std::span<const unsigned char> ka,
                                 const std::vector<unsigned char> &script_to,
                                 std::string &str_error) override;
    int createBLockSpendTx(SwapTx &stx_lock_b_spend, const SwapInfo &swap_info,
                           const SwapTx &lock_b_tx,
                           const std::vector<std::span<const unsigned char>> &vkeys,
                           std::string &str_error, bool refund = false,
                           const std::vector<SwapFeeOutput> &fee_outputs = {}) override;
    bool checkProofOfWork(uint256 block_hash, int nbits) const override;
    uint32_t calculateNextWorkRequired(uint32_t last_bits, int64_t last_time,
                                       int64_t first_time) const;
    int nextWorkRequired(uint32_t &bits, const BlockIndex &prev, int64_t block_time) const;

  protected:
    virtual int retargetLookback(int height) const;
    virtual bool retargetShiftsNearLimit() const { return false; }
    bool checkBlockHeaderContext(const BlockIndex &prev,
                                 std::shared_ptr<bsx::BlockHeader> header) const override
        REQUIRES(m_mtx_chain);
    bool dissentCarriesWork(int height, std::shared_ptr<bsx::BlockHeader> header,
                            const bsx::BlockHeader &contradicted) const override;

  private:
    bool checkBlockHeader(int height, std::shared_ptr<bsx::BlockHeader> header) const override;
};

} // namespace btc_base
} // namespace bsx
