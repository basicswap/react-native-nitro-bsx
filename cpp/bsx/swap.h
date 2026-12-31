/*Copyright (c) 2025-2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "bsx/types.h"

#include <cstdint>
#include <string>
#include <vector>

namespace bsx {
using SwapId = std::vector<unsigned char>;
using RequestId = std::vector<unsigned char>;

// The chain a lock spend tx must pay more than the lock refund tx, or the refund tx can
// replace it by RBF once the spend tx has been broadcast.  Reachable from Bitcoin Core v29.1,
// which lowered the incremental relay fee to 100 sat/kvB.
// Both peers derive the fee from this, so it must match basicswap exactly.
static const int64_t ADAPTOR_SIG_LOCK_SPEND_FEE_BUFFER = 12; // sats

// A resolved platform fee output: the destination scriptPubKey and the exact
// amount owed, for building (lock tx b) or verifying (lock tx a) the output.
class SwapFeeOutput {
  public:
    std::vector<unsigned char> m_script;
    std::string m_address;
    int64_t m_value{0};
    std::string m_desc;
    int64_t m_bps{0};
    // A view-key coin's, for verifyTxFeeOutputs
    std::vector<unsigned char> m_view_key;
};

// Summary of a swaprequests row, for the request list and detail pages.
// db::SwapRequestData mirrors the stored wire message instead and carries none
// of the coin/amount columns.
class SwapRequestInfo {
  public:
    RequestId m_request_id;
    int m_protocol_version{0};
    int64_t m_created_at{0};
    int64_t m_expire_at{0};
    int m_state{0};
    int m_coin_from{0};
    int m_coin_to{0};
    int64_t m_amount_from{0};
    int64_t m_min_amount_to{0};
    bool m_spend_all{false};
    int64_t m_fee_rate_from{0};
    std::string m_referrer;
    int m_min_reputation{DEFAULT_MIN_REPUTATION};
    int m_min_lock_time{0};
};

// A pay-in: an address on the module's deposit chain that funds a request.
// m_deposit_id is the deposit key's id.
class DepositInfo {
  public:
    std::vector<unsigned char> m_deposit_id;
    int m_coin_type{0};
    std::vector<unsigned char> m_script;
    int64_t m_created_at{0};
    int64_t m_expire_at{0};
    int m_state{0};
    int64_t m_amount_due{0};
    int64_t m_received{0};
    std::string m_refund_address;
    int m_coin_to{0};
    int64_t m_min_amount_to{0};
    std::string m_address_to;
    std::string m_referrer;
    int m_min_reputation{DEFAULT_MIN_REPUTATION};
    int m_min_lock_time{0};
    RequestId m_request_id;
    std::vector<unsigned char> m_sweep_txid;
    std::vector<unsigned char> m_sweep_tx;
    // 44 bytes an input: txid, vout and value, so the sweep can be signed again
    std::vector<unsigned char> m_sweep_inputs;
    int64_t m_sweep_signed_at{0};
    // Earlier versions of the sweep, each after its 4-byte length: any of them can still be mined
    std::vector<unsigned char> m_replaced_sweeps;
    std::vector<unsigned char> m_spent_outpoints;
    int m_created_height{0};
    int64_t m_scan_height{0};
    bool m_cancelled{false};
};

// An output on a wallet's receive (m_chain 0) or change (1) chain; a set m_spend_txid means spent
class WalletOutput {
  public:
    int m_coin_type{0};
    std::vector<unsigned char> m_txid;
    int m_txout_n{0};
    int64_t m_txout_value{0};
    std::vector<unsigned char> m_txout_script;
    std::vector<unsigned char> m_key_id;
    int m_chain{0};
    std::vector<unsigned char> m_block_hash;
    int m_block_height{-1};
    std::vector<unsigned char> m_spend_txid;
    int m_state{WalletOutputStates::PENDING};
};

// An output of a view-key coin's own wallet, with what restoring it into the chain's scan takes
class XmrWalletOutput {
  public:
    int m_coin_type{0};
    std::vector<unsigned char> m_txid;
    int m_txout_n{0};
    int64_t m_height{0};
    int64_t m_amount{0};
    // The subaddress (minor index) it pays; 0 is the primary address
    int m_subaddress_index{0};
    std::vector<unsigned char> m_output_key, m_commitment, m_mask, m_derivation, m_tx_pubkey;
    int64_t m_global_index{0};
    int64_t m_unlock_time{0};
    // Its block's timestamp; 0 if it was stored before block times were kept
    int64_t m_block_time{0};
    std::vector<unsigned char> m_key_image;
    // Empty while unspent
    std::vector<unsigned char> m_spend_txid;
    int64_t m_spend_height{0};
};

// A provider on the module's list, or seen in a signed offer: its first label is kept
class KnownProvider {
  public:
    std::vector<unsigned char> m_key;
    std::string m_label;
    bool m_listed{false};
    int64_t m_first_seen_at{0};
    int64_t m_last_seen_at{0};
};

class WalletHold {
  public:
    int m_coin_type{0};
    std::vector<unsigned char> m_txid;
    int m_txout_n{0};
    std::vector<unsigned char> m_held_for;
    int64_t m_held_at{0};
    int m_held_for_type{WalletHoldTypes::SEND};
};

class WalletSend {
  public:
    int m_coin_type{0};
    std::vector<unsigned char> m_txid;
    std::string m_address;
    int64_t m_amount{0};
    int64_t m_fee{0};
    int64_t m_sent_at{0};
};

class WalletBalance {
  public:
    int64_t m_confirmed{0};
    int64_t m_unconfirmed_incoming{0};
    int64_t m_unconfirmed_change{0};
};

// A host wallet's lock on one coin funding a request. m_handle is whatever the
// wallet needs back to undo it, stored and returned without interpretation.
class WalletLock {
  public:
    int m_coin{0};
    std::vector<unsigned char> m_txid;
    int m_vout{0};
    std::vector<unsigned char> m_handle;
    RequestId m_request_id;
    int64_t m_value{0};
    int64_t m_locked_at{0};
    bool m_released{false};
};

// An offer the server sent for a request, named by its message's smsg id;
// m_bsx_offer_id is the network offer a bridged one points at.
class OfferData {
  public:
    std::vector<unsigned char> m_offer_id;
    RequestId m_request_id;
    int m_kind{0};
    std::vector<unsigned char> m_bsx_offer_id;
    std::string m_offerer_address;
    int m_offerer_reliability{50};
    int m_message_net{0};
    int m_coin_from{0};
    int m_coin_to{0};
    int64_t m_amount_from{0};
    int64_t m_amount_to{0};
    int m_lock_type{0};
    int m_lock_time_1{0};
    int m_lock_time_2{0};
    int64_t m_fee_rate_from{0};
    int64_t m_fee_rate_to{0};
    int64_t m_expire_at{0};
    int64_t m_received_at{0};
    bool m_chosen{false};
    int m_state{OfferStates::RECEIVED};

    int64_t m_accepted_at{0};
    int m_day_key_count{0};
    std::vector<unsigned char> m_pubkey_a;
    std::vector<unsigned char> m_pubkey_b;
    std::vector<unsigned char> m_kbs_dleag;
    std::vector<unsigned char> m_kbv;
    std::vector<unsigned char> m_accept_utxos;
    std::vector<unsigned char> m_change_script;
    std::vector<unsigned char> m_coin_to_dest;
    std::vector<unsigned char> m_fee_outputs;     // npb packFeeOutputs, as offered
    std::vector<unsigned char> m_core_token_fees; // npb packCoreTokenFees, display only
    std::vector<unsigned char> m_provider_key;    // its signature checked; empty for the glue's own
    std::string m_provider_label;                 // as the offer came, not stored
    int m_protocol_version{0};                    // as the offer came, not stored
    bool m_provider_label_changed{false};         // from the key's known label when it came
};

class SwapInfo {
  public:
    SwapId m_swap_id;
    RequestId m_request_id;
    std::vector<unsigned char> m_offer_id;
    int m_protocol_version{0};
    int64_t m_created_at{0};
    int m_day_key_count{0};
    int64_t m_expire_at{0};
    int m_state{0};
    int m_coin_from{0};
    int m_coin_to{0};
    bool m_initiating{false};    // swap leader, sending the chain a lock tx
    bool m_participating{false}; // swap follower, sending the chain b lock tx

    int64_t m_amount_from{0};
    int64_t m_amount_to{0};

    int64_t m_fee_rate_from{0};
    int64_t m_fee_rate_to{0};

    int m_lock_type{0};
    int m_lock_time_1{0}; // lock time in seconds (or blocks)
    int m_lock_time_2{0};

    std::vector<unsigned char> m_Kal, m_Kaf, m_Kbl, m_Kbf;
    std::vector<unsigned char> m_Kbl_a, m_Kbf_a; // chain b pubkeys on chain a

    std::vector<unsigned char> m_lock_tx_a;
    std::vector<unsigned char> m_lock_tx_a_script;
    int m_lock_a_txo_n{-1};
    std::vector<unsigned char> m_lock_spend_tx_a;
    std::vector<unsigned char> m_lock_refund_tx_a;
    std::vector<unsigned char> m_lock_refund_spend_tx_a;
    std::vector<unsigned char> m_change_script; // chain from, unless m_change_as_given
    // m_change_script is the requester's own script for the chain it pays from, paid unconverted
    bool m_change_as_given{false};
    std::vector<unsigned char> m_script_to; // chain to when m_initiating else chain from

    std::vector<unsigned char> m_lock_tx_spend_a_vout;
    std::vector<unsigned char> m_lock_tx_spend_a_otves_l;
    std::vector<unsigned char> m_lock_tx_spend_a_sig_f;

    std::vector<unsigned char> m_lock_tx_refund_a_sig_l;
    std::vector<unsigned char> m_lock_tx_refund_a_sig_f;

    std::vector<unsigned char> m_lock_tx_refund_spend_a_otves_f;
    int64_t m_lock_sigs_at{0}; // Their message's time, where a bridged swap awaited them

    int m_chain_from_height{0};
    int m_chain_to_height{0};

    // Fixed at setup, see encodeFeeOutputs
    std::vector<unsigned char> m_fee_outputs;
    std::vector<unsigned char> m_kal_sig;
    std::vector<unsigned char> m_bsx_bid_id; // bridged
    std::vector<unsigned char> m_kbsl_dleag; // the app's, when leading a bridged swap
    // Fixed at setup: every fee on the lock A spend, after its payout in the offer's order
    std::vector<unsigned char> m_lock_spend_a_fee_outputs;
    // Fixed at setup: the fees the app pays on its own lock B spend, after its payout
    std::vector<unsigned char> m_lock_spend_b_fee_outputs;
    int64_t m_lock_b_scan_height{0};
};

class SwapTx {
  public:
    SwapId m_swap_id;
    int m_coin_type{0};
    int m_tx_type{0};
    int m_state{0};

    std::vector<unsigned char> m_txid;

    int m_txout_n{-1};
    int64_t m_txout_value{0};
    std::vector<unsigned char> m_txout_script;
    std::vector<unsigned char> m_tx_data;

    std::vector<unsigned char> m_block_hash;
    int m_block_height{-1};
    int64_t m_block_time{0};
    std::vector<unsigned char> m_merkle_hash;
    std::vector<unsigned char> m_spend_txid;
    int m_spend_n{0};
};

} // namespace bsx
