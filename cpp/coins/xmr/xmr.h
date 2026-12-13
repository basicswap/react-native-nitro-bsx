/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include <coins/interface.h>
#include <coins/xmr/chainparams.h>
#include <coins/xmr/tx.h>

#include <limits>

namespace bsx {
class BSXContext;
namespace xmr {

// A destination is a kind byte, then the spend and view public keys.
namespace DestKinds {
enum DestKinds {
    STANDARD = 0,
    SUBADDRESS = 1,
    INTEGRATED = 2,
};
} // namespace DestKinds
static constexpr size_t DEST_SIZE = 65;

class Interface : public CoinInterface {
  public:
    static constexpr size_t DLEAG_BITS = 252;

    Interface(BSXContext *context, int chain_type)
        : CoinInterface(context, chain_type, std::make_unique<xmr::ChainParams>(chain_type))
    {
        m_blocks_confirmed = 3;
    };

    int coinType() const override { return Coins::XMR; }
    const char *coinTicker() const override { return "XMR"; }
    uint32_t mainnetSlip44() const override { return 128; }
    int curveType() const override { return Curves::ed25519; }
    int txVersion() const override { return 2; }
    int witnessScaleFactor() const override { return 1; }
    int64_t Coin() const override { return 1000000000000; }
    int64_t MaxMoney() const override { return std::numeric_limits<int64_t>::max(); }
    int exp() const override { return 12; }
    int64_t dustThreshold() const override { return 0; }
    bool canHoldLockA() const override { return false; }
    bool viewKeyChain() const override { return true; }

    // Keys are big-endian, as bsx keeps them; Monero's are little-endian.
    static bool verifyKey(std::span<const unsigned char> k);
    bool verifyPubkey(std::span<const unsigned char> K) const;

    int getPubkey(std::vector<unsigned char> &out, std::span<const unsigned char> k) const override;
    int getPubkeyHash(std::vector<unsigned char> &out,
                      const std::vector<unsigned char> &pk) const override;
    int sumKeys(secure_bytes &out, std::span<const unsigned char> a,
                std::span<const unsigned char> b) const override;
    int sumPubkeys(std::vector<unsigned char> &out, const std::vector<unsigned char> &A,
                   const std::vector<unsigned char> &B) const override;

    static size_t dleagSize();
    int proveDLEAG(std::vector<unsigned char> &proof, std::span<const unsigned char> key,
                   const unsigned char *msg32) const override;
    bool verifyDLEAG(const std::vector<unsigned char> &proof, const unsigned char *msg32) const;
    // From a proof that verifies, as bsx slices them.
    int dleagPubkeys(std::vector<unsigned char> &pk_secp256k1,
                     std::vector<unsigned char> &pk_ed25519,
                     const std::vector<unsigned char> &proof,
                     const unsigned char *msg32) const override;

    int encodeAddress(std::string &address, const std::vector<unsigned char> &dest) const;
    // address_data is the spend and view keys, then the payment id of an integrated address.
    int decodeAddress(int &address_type, std::vector<unsigned char> &address_data,
                      const std::string &address) const override;
    std::string addressRefusal(const std::string &address) const override;
    int getScriptForAddress(std::vector<unsigned char> &script_dest,
                            const std::string &address) const override;
    int getAddressForScript(std::string &address,
                            const std::vector<unsigned char> &script) const override;

    int subaddressDest(std::vector<unsigned char> &dest, std::span<const unsigned char> view_key,
                       const std::vector<unsigned char> &spend_pubkey, uint32_t major,
                       uint32_t minor) const;
    // The secret that spends what subaddressDest's address receives.
    int subaddressSpendKey(secure_bytes &spend_key, std::span<const unsigned char> view_key,
                           std::span<const unsigned char> base_spend_key, uint32_t major,
                           uint32_t minor) const;
    // Monero's own derivation, with secret as the wallet's 32 byte seed.
    int walletKeysFromSecret(secure_bytes &spend_key, secure_bytes &view_key,
                             std::span<const unsigned char> secret) const;
    int viewKeyWallet(secure_bytes &spend_key, secure_bytes &view_key,
                      std::vector<unsigned char> &script,
                      std::span<const unsigned char> secret) const override;
    int viewKeyScript(std::vector<unsigned char> &script, std::span<const unsigned char> view_key,
                      const std::vector<unsigned char> &spend_pubkey) const override;

    // Only what consensus has allowed since HF 15: a coinbase, or RingCT with Bulletproofs+.
    int parseTx(Tx &tx, std::span<const unsigned char> data,
                std::vector<unsigned char> *txid = nullptr) const;
    int serializeTx(std::vector<unsigned char> &out, const Tx &tx) const;
    int prefixHash(std::vector<unsigned char> &hash, const Tx &tx) const;
    void prunableHash(std::vector<unsigned char> &hash, const Tx &tx) const;
    // A daemon's pruned form: the prunable part is known only by its hash.
    int parsePrunedTx(Tx &tx, std::span<const unsigned char> data,
                      std::span<const unsigned char> prunable_hash,
                      std::vector<unsigned char> *txid = nullptr, bool miner_tx = false) const;
    // A pre-RingCT tx, which the parsers refuse; it can only spend pre-RingCT outputs.
    bool isVersion1Tx(std::span<const unsigned char> data) const;
    int parseBlock(Block &block, std::span<const unsigned char> data,
                   std::vector<unsigned char> *block_id = nullptr,
                   std::vector<unsigned char> *miner_txid = nullptr) const;
    int serializeBlock(std::vector<unsigned char> &out, const Block &block) const;
    // A tx's public keys as Monero's parse_tx_extra reads them: the main ones, and the additional
    // ones, one per output
    void txPubkeys(std::vector<std::array<unsigned char, 32>> &pubkeys,
                   std::vector<std::array<unsigned char, 32>> &additional, const Tx &tx) const;
    // A RingCT output's amount and mask from its derivation; 1 when they don't open its commitment
    int decodeAmount(uint64_t &amount, std::array<unsigned char, 32> &mask, const Tx &tx,
                     size_t index, const std::array<unsigned char, 32> &derivation) const;
    // An output whose amount doesn't open its commitment isn't owned.
    int findOwnedOutputs(std::vector<OwnedOutput> &owned, const Tx &tx,
                         std::span<const unsigned char> view_key,
                         const std::vector<std::vector<unsigned char>> &spend_pubkeys,
                         uint8_t block_version = 0) const;

    std::shared_ptr<bsx::Transaction> getTransaction() const override { return nullptr; }
    std::shared_ptr<bsx::BlockHeader> getBlockHeader() const override { return nullptr; }
    // The swap's fee rate is never paid: XMR fees come from the daemon's estimate.
    bool checkFeeRate(int64_t, int64_t, std::string &) const override { return true; }

    int getExpectedSequence(uint32_t &sequence, int lock_type, int lock_value,
                            std::string &str_error) const override;
    int decodeSequence(int &lock_value, uint32_t sequence) const override;
    int getScriptDest(std::vector<unsigned char> &script_dest,
                      const std::vector<unsigned char> &script) const override;
    int getScriptForPubkeyHash(std::vector<unsigned char> &script_dest,
                               const std::vector<unsigned char> &pkh) const override;
    int getPubkeyHashFromScript(std::vector<unsigned char> &pkh,
                                const std::vector<unsigned char> &script) const override;
    int getScriptLockTxScript(std::vector<unsigned char> &lock_script, const unsigned char *Kal,
                              const unsigned char *Kaf) const override;
    int getScriptLockRefundTxScript(std::vector<unsigned char> &refund_script,
                                    const unsigned char *Kal, const unsigned char *Kaf,
                                    int csv_val) const override;
    int
    getP2WPKHDummyWitness(std::vector<std::vector<unsigned char>> &witness_stack) const override;
    size_t getWitnessStackSerialisedLength(
        std::vector<std::vector<std::vector<unsigned char>>> &witness_stacks) const override;
    size_t getTxVSize(const bsx::Transaction *tx, size_t add_bytes,
                      size_t add_witness_bytes) const override;
    size_t estLockTxVSize() const override;
    size_t estLockASpendTxVSize() const override;
    size_t estLockBSpendTxVSize() const override;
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
    int verifyTxOtVES(const std::vector<unsigned char> &txb, const std::vector<unsigned char> &esig,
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
    bool checkProofOfWork(uint256 block_hash, int nbits) const override { return false; }

  private:
    const xmr::ChainParams &xmrParams() const
    {
        return static_cast<const xmr::ChainParams &>(*m_chain_params);
    }
    bool checkBlockHeader(int height, std::shared_ptr<bsx::BlockHeader> header) const override
    {
        return false;
    }
};

} // namespace xmr
} // namespace bsx
