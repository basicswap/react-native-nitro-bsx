/*Copyright (c) 2025-2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "bsx/swap.h"
#include "bsx/types.h"
#include "coins/block_index.h"
#include "coins/chainparams.h"
#include "coins/primitives.h"
#include "coins/registry.h"
#include "coins/script.h"
#include "coins/types.h"
#include "crypto/common.h"
#include "crypto/secure_bytes.h"
#include "uint256.h"
#include "util/mutex.h"

#include <contrib/nlohmann/json_fwd.hpp>
#include <cstdint>
#include <map>
#include <memory>
#include <set>
#include <unordered_map>
#include <vector>

#include "bsx_db.h"

namespace bsx {
class BSXContext;
class ChainClient;
class NodeClient;
class ElectrumClient;
class ElectrumResponse;

class BlockHeadersRequest {
  public:
    int64_t m_time;
    int m_start_height;
    int m_count;
    int m_block_source_id;
    std::map<int, std::shared_ptr<BlockHeader>> m_pending_headers; // ordered
};

struct BlockHasher {
    size_t operator()(const uint256 &hash) const { return ReadLE64(hash.begin()); }
};

enum class CommitmentReply { UNKNOWN, CONFIRMS, CONTRADICTS };

// sat/kvB
const int64_t FEE_RATE_TOLERANCE = 20;
// An older estimate no longer tightens checkFeeRate or counts against another server's
const int64_t FEE_ESTIMATE_MAX_AGE = 2 * 60 * 60;
// The most a server's estimate raises the rate over the lowest fresh one
const int64_t FEE_ESTIMATE_DISPUTE_RATIO = 2;
// basicswap's low_fee_conf_target and low_estimated_feerate_multiplier: a swap rate below this
// share of the slow estimate is refused
const int LOW_FEE_CONF_TARGET = 24;
const int64_t LOW_FEE_RATE_PERCENT = 80;
// basicswap's least rate for a swap: a market below it lowers no offer's rate, so not the ceiling
const int64_t FEE_CEILING_MIN_ESTIMATE = 1000;

class CoinInterface {
  public:
    virtual ~CoinInterface() {};
    CoinInterface(BSXContext *context, int chain_type,
                  std::unique_ptr<ChainParams> chain_params = nullptr);

    virtual int coinType() const = 0;
    int chainType() const { return m_chain_type; }
    const ChainParams *chainParams() const { return m_chain_params.get(); }
    virtual const char *coinTicker() const = 0;
    // Regtest keeps each coin's account apart: deposit ids are key hash160s, unique across coins
    uint32_t slip44() const
    {
        if (chainType() == ChainParams::MAINNET) {
            return mainnetSlip44();
        }
        return chainType() == ChainParams::REGTEST ? mainnetSlip44() + 10000 : 1;
    }
    virtual uint32_t mainnetSlip44() const = 0;
    virtual int curveType() const { return Curves::secp256k1; }
    virtual int txVersion() const = 0;
    virtual int witnessScaleFactor() const = 0;
    virtual int64_t Coin() const { return 100000000; }
    virtual int64_t MaxMoney() const { return 21000000 * Coin(); }
    // Value below which an output isn't worth creating
    virtual int64_t dustThreshold() const { return 1000; }
    // The chain's dust relay fee in sat/kvB, 0 for a chain without a dust rule
    virtual int64_t dustRelayFee() const { return 3000; }
    // Below this an output paying script is non-standard on the chain
    virtual int64_t outputDustThreshold(const std::vector<unsigned char> &script) const
    {
        return dustThreshold();
    }
    virtual int exp() const { return 8; }
    // A psbt for a host to sign, when the host owns the prevouts rather than the
    // module. Only a coin with a host wallet needs one, so the base fails closed
    // instead of emitting a packet its chain would reject.
    virtual int makePsbt(std::vector<unsigned char> &out, const Transaction &tx,
                         const std::map<int, SwapInput> &prevouts) const
    {
        return 1;
    }

    std::string formatAmount(int64_t amount, int display_scale = -1) const;
    int amountFromString(int64_t &out, const std::string &value, int rounding = 0) const;

    virtual bool compareFeeRate(int64_t a, int64_t b)
    {
        return std::abs(a - b) < FEE_RATE_TOLERANCE;
    };

    // Sat/kvB bounds on an offer's fee rates, checked once at offer receipt;
    // a stored rate is never adjusted after that. Each coin floors at its
    // core's default minrelaytxfee.
    virtual int64_t minFeeRate() const { return 1000; }
    // Rounds up, as Core's CFeeRate::GetFee does
    static int64_t feeForVSize(int64_t fee_rate, int64_t vsize);
    virtual int64_t maxFeeRate() const { return 1000 * 1000; }
    // Tightens the bound to this many times the server's live estimate.
    virtual int64_t maxFeeRateMultiple() const { return 10; }
    virtual int64_t targetSpacing() const { return m_chain_params->m_pow_target_spacing; }
    virtual bool checkFeeRate(int64_t fee_rate, int64_t now, std::string &str_error) const;
    // Only a fresh LOW_FEE_CONF_TARGET estimate gives one
    bool checkFeeRateFloor(int64_t fee_rate, int64_t now, std::string &str_error) const;

    virtual bool moneyRange(int64_t v, int64_t max_v = -1)
    {
        int64_t max_value = (max_v == -1 ? MaxMoney() : max_v);
        return (v >= 0 && v <= max_value);
    };

    std::shared_ptr<OutPoint> getOutpoint() const { return makeOutpoint(coinType()); };
    std::shared_ptr<Output> getOutput() const { return makeOutput(coinType()); };
    virtual std::shared_ptr<Transaction> getTransaction() const = 0;
    // The highest height a locktime can name, so the proof can never be mined
    static constexpr int OWNERSHIP_PROOF_LOCKTIME = 499999999;
    int createOwnershipProofTx(std::vector<unsigned char> &tx_out,
                               const std::vector<SwapInput> &inputs,
                               const unsigned char *commitment) const;
    virtual std::shared_ptr<BlockHeader> getBlockHeader() const = 0;
    int getTxid(std::vector<unsigned char> &txid, std::vector<unsigned char> &tx_data,
                bool allow_witness = true);
    int getTxOutput(std::vector<unsigned char> &script, int64_t &value,
                    const std::vector<unsigned char> &tx_data, int n);
    int getTxNumOutputs(const std::vector<unsigned char> &tx_data);
    bool isValidTx(const unsigned char *data, size_t data_len) const;
    // Index of the output paying script, or 1 when the tx does not pay it.
    int findTxOutputForScript(int &out_n, const std::vector<unsigned char> &tx_data,
                              const std::vector<unsigned char> &script);
    // Index of the output with txout_data's script and value, or 1 when the tx has none.
    int findTxOutputForTxOut(int &out_n, const std::vector<unsigned char> &tx_data,
                             const std::vector<unsigned char> &txout_data);
    // Index of the input spending prev_txid:prev_n, or 1 when no input does.
    int findTxInputSpending(int &input_n, const std::vector<unsigned char> &tx_data,
                            const std::vector<unsigned char> &prev_txid, int prev_n);
    // Index of the first output that can be spent, skipping data carriers such as
    // the swipe tx's mercy output.
    virtual int findTxSpendableOutput(int &out_n, const std::vector<unsigned char> &tx_data);
    // A coin that can hand the leader its keyshare in a tx of its own.
    virtual bool canSendMercyTx() const { return false; }
    // Lock tx a's refunds are signed before it confirms, which needs segwit.
    virtual bool canHoldLockA() const { return true; }
    // Lock B is found by view key, and the chain comes from daemons rather than headers.
    virtual bool viewKeyChain() const { return false; }
    // A view-key chain's wallet from a 32 byte secret: its keys, and its main address as a script.
    virtual int viewKeyWallet(secure_bytes &spend_key, secure_bytes &view_key,
                              std::vector<unsigned char> &script,
                              std::span<const unsigned char> secret) const
    {
        return 1;
    }
    // The main address of a view key and spend pubkey, as a script: a view-key lock's
    virtual int viewKeyScript(std::vector<unsigned char> &script,
                              std::span<const unsigned char> view_key,
                              const std::vector<unsigned char> &spend_pubkey) const
    {
        return 1;
    }
    // Priced at the relay fee on mainnet when the electrum server has no estimate.
    virtual bool relayFeeWithoutEstimate() const { return false; }
    // The swipe output a mercy tx spends, and the outputs a watcher follows to
    // find one.  They differ for a coin whose swipe output order isn't fixed.
    virtual int getMercyPrevout(int &n, const std::vector<unsigned char> &swipe_tx_data);
    virtual int getMercyWatchVouts(std::vector<int> &vouts,
                                   const std::vector<unsigned char> &swipe_tx_data);
    // Spends the swipe payout, which the module owns whenever it is altruistic,
    // paying script_to and carrying the keyshare, when given, in an OP_RETURN.
    virtual int createMercyTx(std::vector<unsigned char> &out,
                              const std::vector<unsigned char> &swipe_tx_data,
                              std::span<const unsigned char> keyshare,
                              const std::vector<unsigned char> &script_to,
                              const std::span<const unsigned char> key, int64_t fee_rate,
                              std::string &str_error);
    // The keyshare a swipe tx published, when it carried one.
    virtual int getMercyKeyshare(std::vector<unsigned char> &keyshare,
                                 const std::vector<unsigned char> &tx_data);

    virtual int getPubkey(std::vector<unsigned char> &out,
                          std::span<const unsigned char> k) const = 0;
    virtual int getPubkeyHash(std::vector<unsigned char> &out,
                              const std::vector<unsigned char> &pk) const = 0;
    virtual int sumKeys(secure_bytes &out, std::span<const unsigned char> a,
                        std::span<const unsigned char> b) const = 0;
    virtual int sumPubkeys(std::vector<unsigned char> &out, const std::vector<unsigned char> &A,
                           const std::vector<unsigned char> &B) const = 0;

    virtual int getExpectedSequence(uint32_t &sequence, int lock_type, int lock_value,
                                    std::string &str_error) const = 0;
    virtual int decodeSequence(int &lock_value, uint32_t sequence) const = 0;
    virtual int encodeSegwitAddress(std::string &address, int version,
                                    const std::vector<unsigned char> &program) const
    {
        return 1;
    }
    virtual int decodeAddress(int &address_type, std::vector<unsigned char> &address_data,
                              const std::string &address) const = 0;
    // Empty for an address the coin can pay, else "witness_version", "integrated" or "invalid"
    virtual std::string addressRefusal(const std::string &address) const;
    // A wallet send may pay addresses a swap can't
    virtual std::string sendAddressRefusal(const std::string &address) const
    {
        return addressRefusal(address);
    }
    // Appends the outputs paying address; they must stay together and in this order
    virtual int addPaymentOutputs(bsx::Transaction &tx, const std::string &address,
                                  int64_t value) const;
    virtual int getScriptForAddress(std::vector<unsigned char> &script_dest,
                                    const std::string &address) const = 0;
    virtual int getAddressForScript(std::string &address,
                                    const std::vector<unsigned char> &script) const = 0;
    virtual int getScriptDest(std::vector<unsigned char> &script_dest,
                              const std::vector<unsigned char> &script) const = 0;
    virtual int getScriptForPubkeyHash(std::vector<unsigned char> &script_dest,
                                       const std::vector<unsigned char> &pkh) const = 0;
    // The inverse, for the script shape getScriptForPubkeyHash builds.
    virtual int getPubkeyHashFromScript(std::vector<unsigned char> &pkh,
                                        const std::vector<unsigned char> &script) const = 0;
    // The BIP43 purpose standard wallets derive getScriptForPubkeyHash's script type at; 0: none
    virtual uint32_t accountPurpose() const { return 0; }
    // A destination the other chain encoded its own way, re-encoded as this chain pays it
    virtual int convertScriptForThisChain(std::vector<unsigned char> &script_dest,
                                          const std::vector<unsigned char> &script) const
    {
        script_dest = script;
        return 0;
    }
    virtual int getScriptLockTxScript(std::vector<unsigned char> &lock_script,
                                      const unsigned char *Kal, const unsigned char *Kaf) const = 0;
    virtual int getScriptLockRefundTxScript(std::vector<unsigned char> &refund_script,
                                            const unsigned char *Kal, const unsigned char *Kaf,
                                            int csv_val) const = 0;

    virtual int
    getP2WPKHDummyWitness(std::vector<std::vector<unsigned char>> &witness_stack) const = 0;
    virtual size_t getWitnessStackSerialisedLength(
        std::vector<std::vector<std::vector<unsigned char>>> &witness_stacks) const = 0;
    virtual size_t getTxVSize(const bsx::Transaction *tx, size_t add_bytes,
                              size_t add_witness_bytes) const = 0;

    // For estimating a fee before the transaction exists.
    virtual size_t estLockTxVSize() const = 0;
    virtual size_t estLockASpendTxVSize() const = 0;
    virtual size_t estLockBSpendTxVSize() const = 0;
    virtual int getSignatureHash(unsigned char *out,
                                 const std::vector<unsigned char> &prevout_script,
                                 const bsx::Transaction *ptx, unsigned int input_n, int hash_type,
                                 int64_t prevout_value, SignatureHashes &hashes) const = 0;
    virtual int getTxSignature(std::vector<unsigned char> &sig, SignatureHashes &hash_cache,
                               std::span<const unsigned char> vk,
                               const std::vector<unsigned char> &txb, int input_n,
                               const std::vector<unsigned char> &prevout_script,
                               int64_t prevout_value) const = 0;
    virtual int verifyTxSignature(const std::vector<unsigned char> &txb,
                                  const std::vector<unsigned char> &sig, const unsigned char *K,
                                  int input_n, const std::vector<unsigned char> &prevout_script,
                                  int64_t prevout_value) const = 0;

    virtual int signTxOtVES(std::vector<unsigned char> &ct, const std::vector<unsigned char> &txb,
                            const unsigned char *ks, const unsigned char *Ke, int input_n,
                            const std::vector<unsigned char> &prevout_script,
                            int64_t prevout_value) const = 0;
    virtual int verifyTxOtVES(const std::vector<unsigned char> &txb,
                              const std::vector<unsigned char> &esig, const unsigned char *Ks,
                              const unsigned char *Ke, int input_n,
                              const std::vector<unsigned char> &prevout_script,
                              int64_t prevout_value) const = 0;
    virtual int decryptOtVES(std::vector<unsigned char> &sig, const unsigned char *ke,
                             const std::vector<unsigned char> &ct) const = 0;
    virtual int recoverEncKey(secure_bytes &ke, const std::vector<unsigned char> &ct,
                              const std::vector<unsigned char> &sig,
                              const unsigned char *Ke) const = 0;

    // bsx's key proof: the pubkey, then a compact sig over hash(message || pubkey || context)
    virtual int signKeyProof(std::vector<unsigned char> &proof, std::span<const unsigned char> key,
                             std::string_view message, std::span<const unsigned char> context) = 0;
    virtual int verifyKeyProof(std::vector<unsigned char> &pubkey,
                               const std::vector<unsigned char> &proof, std::string_view message,
                               std::span<const unsigned char> context) = 0;
    // An ed25519 coin's kbs_dleag: the chain B key bound to its secp256k1 form, and to msg32
    // (32 bytes) unless that is null, as bsx's proofs are.
    virtual int proveDLEAG(std::vector<unsigned char> &proof, std::span<const unsigned char> key,
                           const unsigned char *msg32) const;
    virtual int dleagPubkeys(std::vector<unsigned char> &pk_secp256k1,
                             std::vector<unsigned char> &pk_ed25519,
                             const std::vector<unsigned char> &proof,
                             const unsigned char *msg32) const;

    virtual int signTx(std::vector<unsigned char> &txb, std::map<int, SwapInput> &mprevouts,
                       const std::vector<std::span<const unsigned char>> &vkeys) = 0;

    virtual int verifySCLockTx(SwapInfo &swap_info, std::string &str_error) = 0;
    virtual int verifySCLockTxInputs(SwapInfo &swap_info,
                                     const std::vector<unsigned char> &utxo_data,
                                     std::string &str_error) = 0;
    virtual int verifySCLockTxOutputs(SwapInfo &swap_info,
                                      const std::vector<SwapFeeOutput> &expected_fee_outputs,
                                      const std::vector<SwapInput> &request_outputs,
                                      int64_t lock_fee_rate, std::string &str_error) = 0;
    virtual int verifyTxFeeOutputs(const std::vector<unsigned char> &tx_data,
                                   const std::vector<SwapFeeOutput> &fee_outputs,
                                   std::string &str_error) = 0;
    // The spend pays fee_outputs after its payout
    virtual int verifySCLockSpendTx(SwapInfo &swap_info,
                                    const std::vector<SwapFeeOutput> &fee_outputs,
                                    std::string &str_error) = 0;
    virtual int verifySCLockRefundTx(const SwapInfo &swap_info, std::string &str_error) = 0;
    virtual int verifySCLockRefundSpendTx(const SwapInfo &swap_info, std::string &str_error) = 0;

    virtual int extractTxSig(std::vector<unsigned char> &out, size_t witness_element,
                             const std::vector<unsigned char> &tx_data, std::string &str_error) = 0;

    virtual int setSCLockSpendTxSig(SwapTx &stx, const SwapInfo &swap_info,
                                    std::span<const unsigned char> ka,
                                    std::span<const unsigned char> kb,
                                    std::string &str_error) const = 0;
    virtual int setSCLockRefundTxSig(std::vector<unsigned char> &out, const SwapInfo &swap_info,
                                     std::string &str_error) const = 0;
    virtual int setSCLockRefundSpendTxSig(std::vector<unsigned char> &out,
                                          const SwapInfo &swap_info,
                                          std::span<const unsigned char> ka,
                                          std::span<const unsigned char> kb,
                                          std::string &str_error) const = 0;

    // script_to is the host wallet's, or a key this module derived when it means
    // to follow the swipe with a mercy tx and so must be able to sign for it.
    virtual int createALockRefundSwipeTx(SwapTx &stx_lock_a_refund_swipe, const SwapInfo &swap_info,
                                         std::span<const unsigned char> ka,
                                         const std::vector<unsigned char> &script_to,
                                         std::string &str_error) = 0;
    virtual int createBLockSpendTx(SwapTx &stx_lock_b_spend, const SwapInfo &swap_info,
                                   const SwapTx &lock_b_tx,
                                   const std::vector<std::span<const unsigned char>> &vkeys,
                                   std::string &str_error, bool refund = false,
                                   const std::vector<SwapFeeOutput> &fee_outputs = {}) = 0;
    virtual bool checkProofOfWork(uint256 block_hash, int nbits) const = 0;

    int getChainHeight() const;
    int64_t getChainTime() const;
    // Blocks the median time past of one is taken over, itself included
    static constexpr int MEDIAN_TIME_SPAN{11};
    // height <= 0 means the chain tip; -1 is returned if the stored headers no
    // longer cover the height and the blocks below it that its median counts
    int64_t getMedianChainTimePast(int height = -1) const;
    void setServerTipHeight(int client_id, int height) LOCKS_EXCLUDED(m_mtx_chain);
    bool chainSynced(int64_t now) LOCKS_EXCLUDED(m_mtx_chain);

    BlockIndex *newChainAnchorDBLock(int height, const uint256 &chain_work,
                                     std::shared_ptr<BlockHeader> header,
                                     std::shared_ptr<BlockHeader> parent = nullptr);
    BlockIndex *newChainAnchor(int height, const uint256 &chain_work,
                               std::shared_ptr<BlockHeader> header,
                               std::shared_ptr<BlockHeader> parent = nullptr)
        REQUIRES(m_db->m_mtx_db);
    BlockIndex *newBlockHeader(int height, std::shared_ptr<BlockHeader> header)
        REQUIRES(m_db->m_mtx_db);
    BlockIndex *newBlockHeaderDBLock(int height, std::shared_ptr<BlockHeader> header);
    // The module's m_mtx_db and this class's m_db->m_mtx_db are the same mutex,
    // which the analysis cannot see across the pointer; a caller already holding
    // it declares that here instead of relocking.
    void assertDbLockHeld() ASSERT_CAPABILITY(m_db->m_mtx_db) {};
    BlockIndex *getBlockIndex(const uint256 &block_hash);
    BlockIndex *getBestChainBlockIndex(const uint256 &block_hash);
    // nullptr when the height hasn't synced into the index yet; callers should
    // fall back to requesting the header from the server.
    BlockIndex *getBlockIndexAtHeight(int height);
    BlockIndex *blockIndexAtHeight(int height) REQUIRES(m_mtx_chain);
    // A failed block, and every block built on it, never becomes best
    int markBlockFailed(const uint256 &block_hash) REQUIRES(m_mtx_chain, m_db->m_mtx_db);
    int clearFailedBlocks() REQUIRES(m_db->m_mtx_db) LOCKS_EXCLUDED(m_mtx_chain);
    size_t numFailedBlocks() LOCKS_EXCLUDED(m_mtx_chain);
    // Headers without work: the verified height trails the tip until each block's proof passes
    virtual bool verifiesStake() const { return false; };
    virtual void setVerifyStake(bool verify) {};
    virtual int verifiedHeight() REQUIRES(m_db->m_mtx_db) { return getChainHeight(); };
    virtual void getStakeStatus(nlohmann::json &j) REQUIRES(m_db->m_mtx_db) {};
    virtual bool needsChainCommitment(int anchor_height) REQUIRES(m_db->m_mtx_db) { return false; };
    virtual int setChainCommitment(int height, const std::vector<unsigned char> &modifier,
                                   const std::vector<unsigned char> &frontier, int64_t parent_time)
        REQUIRES(m_db->m_mtx_db)
    {
        return 1;
    };
    virtual int holdChainCommitment(int height, const std::vector<unsigned char> &modifier,
                                    const std::vector<unsigned char> &frontier, int64_t parent_time)
        REQUIRES(m_db->m_mtx_db)
    {
        return 1;
    };
    virtual int pendingChainCommitment() REQUIRES(m_db->m_mtx_db) { return -1; };
    virtual int askChainCommitment(ElectrumClient &client) REQUIRES(m_db->m_mtx_db) { return 1; };
    virtual CommitmentReply checkChainCommitmentReply(const ElectrumResponse &response,
                                                      std::string &detail) REQUIRES(m_db->m_mtx_db)
    {
        return CommitmentReply::UNKNOWN;
    };
    virtual int applyChainCommitment() REQUIRES(m_db->m_mtx_db) { return 1; };
    virtual void dropChainCommitment() REQUIRES(m_db->m_mtx_db) {};
    virtual void requestStakeProofs() REQUIRES(m_mtx_chain, m_db->m_mtx_db) {};
    virtual int processStakeProofs(std::shared_ptr<ElectrumResponse> response)
        REQUIRES(m_db->m_mtx_db)
    {
        return 1;
    };

    int processBlockHeaders(std::shared_ptr<ElectrumResponse> response) REQUIRES(m_db->m_mtx_db);
    int processChainTip(std::shared_ptr<ElectrumResponse> response) REQUIRES(m_db->m_mtx_db);
    int getMemStats(nlohmann::json &ji) LOCKS_EXCLUDED(m_mtx_chain);
    // -1 when no anchor is set
    int anchorHeight() LOCKS_EXCLUDED(m_mtx_chain);
    int anchorHeightForTip(int tip_height) const;
    bool anchorBlock(int &height, uint256 &hash) LOCKS_EXCLUDED(m_mtx_chain);
    void setAnchorDisputed(bool disputed) LOCKS_EXCLUDED(m_mtx_chain);
    // Whether a header contradicting another at the same height carries at least
    // its proof of work. A coin whose headers carry no checkable work can't tell.
    virtual bool dissentCarriesWork(int height, std::shared_ptr<BlockHeader> header,
                                    const BlockHeader &contradicted) const
    {
        return true;
    }
    int loadBlockIndex();
    // A retarget start at or below height and not below the checkpoint, as newChainAnchor takes
    int lowerAnchorHeight(int height) const;
    // headers: height - 1 up to the anchor's parent, each linked by its prev hash to the next
    int extendAnchorDown(int height, const std::vector<std::shared_ptr<BlockHeader>> &headers)
        LOCKS_EXCLUDED(m_mtx_chain) REQUIRES(m_db->m_mtx_db);
    // Drops the cached chain, including the anchor, so a new one can be set from
    // the next handshake. Leaves the chain params and electrum servers alone.
    int resetChainState() LOCKS_EXCLUDED(m_mtx_chain);

    void checkBlockRequests(int64_t now);
    std::vector<std::shared_ptr<ElectrumClient>> electrumServers() const
        LOCKS_EXCLUDED(m_mtx_servers);
    void addElectrumServer(std::shared_ptr<ElectrumClient> client) LOCKS_EXCLUDED(m_mtx_servers);
    // A coin with a node is served by it alone; its Electrum servers are never built
    void setNodeClient(std::shared_ptr<NodeClient> client) LOCKS_EXCLUDED(m_mtx_servers);
    std::shared_ptr<NodeClient> nodeClient() const LOCKS_EXCLUDED(m_mtx_servers);
    std::vector<std::shared_ptr<ChainClient>> chainClients() const LOCKS_EXCLUDED(m_mtx_servers);
    // Borrowed: the returned client is owned by m_electrum_servers or m_node_client.
    ChainClient *getElectrumClient() LOCKS_EXCLUDED(m_mtx_servers, m_mtx_chain);
    ChainClient *electrumClient() REQUIRES(m_mtx_chain) LOCKS_EXCLUDED(m_mtx_servers);
    void finalise();

    BSXContext *m_context{nullptr};
    BSXDB *m_db{nullptr};

    int m_blocks_confirmed{2};
    // Whether the bridge serves this coin, learned from each handshake.
    bool m_bridge_supported{true};
    std::vector<std::shared_ptr<ElectrumClient>> m_electrum_servers GUARDED_BY(m_mtx_servers);
    std::shared_ptr<NodeClient> m_node_client GUARDED_BY(m_mtx_servers);
    int m_primary_client_id GUARDED_BY(m_mtx_servers){-1};
    ElectrumClient *pickElectrumClient(int best_height, const std::map<int, int> &tips,
                                       const std::set<int> &unbacked) LOCKS_EXCLUDED(m_mtx_servers);
    int m_max_server_lag{2};
    // A tip claim the validated chain hasn't reached in this long stops counting
    int64_t m_unbacked_tip_timeout{600};
    int m_max_electrum_servers{2};
    bool serverUnbacked(int client_id, int64_t now) LOCKS_EXCLUDED(m_mtx_chain);
    // A server's unbacked state outlives its rotation, so it still counts if the server returns
    void forgetServerTip(int client_id) LOCKS_EXCLUDED(m_mtx_chain);
    int64_t m_backed_tip_hold{60};
    mutable BSX_MUTEX m_mtx_servers;
    int m_height_lowest_active{-1}; // chain height at start of last active swap
    void keepBlockIndexFrom(int height)
    {
        if (height > 0 && (m_height_lowest_active < 0 || height < m_height_lowest_active)) {
            m_height_lowest_active = height;
        }
    }
    // Sat/kvB from the servers' blockchain.estimatefee, -1 until one arrives.
    int64_t m_est_fee_rate{-1};
    int64_t m_est_fee_rate_at{0};
    // The rate is the server's relay fee, a floor rather than a market estimate.
    bool m_est_fee_rate_from_relay{false};
    // Each server's last estimate and when it came, by electrum client id
    std::map<int, std::pair<int64_t, int64_t>> m_server_fee_rates;
    bool m_fee_estimates_disputed{false};
    // m_est_fee_rate becomes the highest fresh estimate, capped at FEE_ESTIMATE_DISPUTE_RATIO
    // times the lowest
    void setServerFeeRate(int client_id, int64_t fee_rate, int64_t now);
    void dropStaleFeeRates(int64_t now);
    // As m_est_fee_rate, for confirming within LOW_FEE_CONF_TARGET blocks
    int64_t m_est_low_fee_rate{-1};
    int64_t m_est_low_fee_rate_at{0};
    std::map<int, std::pair<int64_t, int64_t>> m_server_low_fee_rates;
    void setServerLowFeeRate(int client_id, int64_t fee_rate, int64_t now);

  protected:
    virtual void failedBlocksCleared() REQUIRES(m_mtx_chain, m_db->m_mtx_db) {};
    bool onFailedBranch(const BlockIndex *block_index) REQUIRES(m_mtx_chain);
    void selectBestBlock() REQUIRES(m_mtx_chain, m_db->m_mtx_db);
    void loadFailedBlocks() REQUIRES(m_mtx_chain);
    int saveFailedBlocks() REQUIRES(m_mtx_chain);
    std::map<uint256, int> m_failed_blocks GUARDED_BY(m_mtx_chain);
    bool m_failed_blocks_loaded GUARDED_BY(m_mtx_chain){false};
    BlockIndex *insertBlockHeader(int height, std::shared_ptr<BlockHeader> header,
                                  const uint256 &block_hash, const uint256 &prev_hash,
                                  bool processing_batch) REQUIRES(m_mtx_chain, m_db->m_mtx_db);
    // pending_header, when set, is carried on the request as the header at
    // pending_height, which the response's own span will not include.
    int requestBlockHeaders(int start_height, int count, int pending_height = -1,
                            std::shared_ptr<BlockHeader> pending_header = nullptr)
        REQUIRES(m_mtx_chain);
    int writeBlockIndexToDB(const BlockIndex &block_index, bool is_anchor = false)
        REQUIRES(m_db->m_mtx_db);

    virtual bool checkBlockHeader(int height, std::shared_ptr<BlockHeader> header) const = 0;
    virtual bool checkBlockHeaderContext(const BlockIndex &prev,
                                         std::shared_ptr<BlockHeader> header) const
        REQUIRES(m_mtx_chain)
    {
        return true;
    }

    int m_chain_type{0};
    std::unique_ptr<ChainParams> m_chain_params;
    mutable BSX_MUTEX m_mtx_chain;
    BlockIndex *m_best_block GUARDED_BY(m_mtx_chain){nullptr};
    BlockIndex *m_anchor_block GUARDED_BY(m_mtx_chain){
        nullptr}; // TODO: allow chain reorgs below anchor

    std::unordered_map<uint256, BlockIndex, BlockHasher> m_block_index GUARDED_BY(m_mtx_chain);
    std::map<int, std::shared_ptr<BlockHeadersRequest>>
        m_block_header_requests GUARDED_BY(m_mtx_chain);
    size_t m_block_request_count{0};
    int m_num_request_prev{12};
    bool m_loading_block_index{false};
    // Highest header seen while no anchor was set. Headers arriving then are
    // dropped rather than requested from genesis, so this is what tells
    // newChainAnchor how far it has to catch up.
    int m_pending_tip_height GUARDED_BY(m_mtx_chain){0};
    std::map<int, int> m_server_tip_heights GUARDED_BY(m_mtx_chain);
    struct ServerAhead {
        int64_t m_since;
        int m_highest;
        int64_t m_backed_since{-1};
    };
    std::map<int, ServerAhead> m_server_ahead GUARDED_BY(m_mtx_chain);
    bool tipUnbacked(int client_id, int claimed, int64_t now) REQUIRES(m_mtx_chain);
    std::set<int> unbackedServers(int64_t now) REQUIRES(m_mtx_chain);
    bool m_anchor_disputed GUARDED_BY(m_mtx_chain){false};
};

} // namespace bsx
