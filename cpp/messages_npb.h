/*Copyright (c) 2025-2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace bsx {
namespace npb {
enum Type { NPB_INT = 0, NPB_BYTES = 2 };
enum TypeVariant { NPB_STR = 1, NPB_BOOL = 2, NPB_INT64 = 3 };
constexpr bool NPB_OMIT_ZERO = true;

int push_varint(std::vector<unsigned char> &out, int64_t i);

class NonProtobuf;

class Field {
  public:
    Field(int num, void *NonProtobuf::*member_p, int type, int type_variant, bool omit_zero = false)
        : m_num(num), m_member_p(member_p), m_type(type), m_type_variant(type_variant),
          m_omit_zero(omit_zero) {};
    size_t m_num;
    void *NonProtobuf::*m_member_p;
    const char *m_name;
    size_t m_type;
    size_t m_type_variant;
    bool m_omit_zero;
};

class NonProtobuf {
  public:
    virtual ~NonProtobuf() = default;
    virtual int messageType() const { return 0; };
    int to_bytes(std::vector<unsigned char> &out, bool append = false) const;
    int from_bytes(const unsigned char *data, size_t data_len);
};

enum MessageTypes {
    GLUE_HANDSHAKE = 101,
    GLUE_DEBUG_DATA = 102,
    GLUE_SWAP_REQUEST = 103,            // node -> server
    GLUE_SWAP_SETUP = 104,              // server -> node
    GLUE_SWAP_SIGN = 105,               // node -> server
    GLUE_SWAP_RELEASE = 106,            // node -> server
    GLUE_BLOCK_HEADER = 107,            // node <> server
    GLUE_ACK = 108,                     // node <> server
    GLUE_COIN_PRICES = 109,             // server -> node
    GLUE_BRIDGED_OFFER = 110,           // server -> node
    GLUE_BRIDGE_ACCEPT = 111,           // node -> server
    GLUE_REQUEST_REVOKE = 112,          // node -> server
    GLUE_BRIDGED_OFFER_REVOKE = 113,    // server -> node
    GLUE_HEADER_ROOT_REQUEST = 114,     // node -> server
    GLUE_HEADER_ROOT = 115,             // server -> node
    GLUE_PRIVATE_OFFER = 116,           // server -> node
    GLUE_PRIVATE_ACCEPT = 117,          // node -> server
    GLUE_SWAP_LOCK_SIGS = 118,          // server -> node
    GLUE_OFFERS_ESTIMATE_REQUEST = 119, // node -> server
    GLUE_OFFERS_ESTIMATE = 120,         // server -> node
    GLUE_SWAP_RECOVERY_REQUEST = 121,   // node -> server
    GLUE_SWAP_RECOVERY = 122,           // server -> node
    GLUE_SWAP_ENDED = 123,              // node -> server
    GLUE_CORE_TOKENS = 124,             // server -> node
    GLUE_KEEPALIVE = 125,               // node <-> server
    GLUE_REFUND_HANDOVER = 126,         // node -> server
};
const char *to_str(int message_type);

constexpr int SETTINGS_VERSION_FEE_TX = 3;
// Each fee also says whether a request's referrer may take a share of it
constexpr int SETTINGS_VERSION_REFERRERS = 4;
constexpr int PROTOCOL_REFERRER = 15;
constexpr int PROTOCOL_REFUND_HANDOVER = 18;
// A request names the lowest reputation and the shortest lock time its offers may have
constexpr int PROTOCOL_OFFER_LIMITS = 18;
constexpr int PROTOCOL_PROOF_NAMES_APP = 18;
constexpr size_t MAX_REFERRER_BYTES = 64;
// Empty, or letters, digits and ._- as a client name
bool validReferrer(const std::string &referrer);

constexpr size_t MAX_CLIENT_NAME_BYTES = 64;

class Handshake : public NonProtobuf {
  public:
    int messageType() const override { return GLUE_HANDSHAKE; };
    int version{0};
    int chain{0};       // node <> server, a ChainParams::ChainTypes
    std::string client; // node -> server
    std::vector<unsigned char> coins;
    std::vector<unsigned char> coin_prices;          // A serialised CoinPrices
    std::vector<unsigned char> server_settings_hash; // node -> server
    std::vector<unsigned char> server_settings;      // server -> node, only when the hash differs
    int min_version{0};                              // the sender's lowest; version is its highest
    // server -> node, the client's balance; 0 when missing
    int64_t core_tokens{0};
    // node -> server over Nostr, the x-only key its events are signed with
    std::vector<unsigned char> nostr_pubkey;
};
const static std::vector<Field> Handshake_map = {
    {Field(1, (void *NonProtobuf::*)&Handshake::version, NPB_INT, 0)},
    {Field(2, (void *NonProtobuf::*)&Handshake::coins, NPB_BYTES, 0)},
    {Field(3, (void *NonProtobuf::*)&Handshake::coin_prices, NPB_BYTES, 0)},
    {Field(4, (void *NonProtobuf::*)&Handshake::server_settings_hash, NPB_BYTES, 0)},
    {Field(5, (void *NonProtobuf::*)&Handshake::server_settings, NPB_BYTES, 0)},
    {Field(6, (void *NonProtobuf::*)&Handshake::chain, NPB_INT, 0)},
    {Field(7, (void *NonProtobuf::*)&Handshake::client, NPB_BYTES, NPB_STR)},
    {Field(8, (void *NonProtobuf::*)&Handshake::min_version, NPB_INT, 0)},
    {Field(9, (void *NonProtobuf::*)&Handshake::core_tokens, NPB_INT, NPB_INT64, NPB_OMIT_ZERO)},
    {Field(10, (void *NonProtobuf::*)&Handshake::nostr_pubkey, NPB_BYTES, 0)},
};

// An offer to choose from; no keys or txs until the offer is bridged
class BridgedOffer : public NonProtobuf {
  public:
    int messageType() const override { return GLUE_BRIDGED_OFFER; };
    int protocol_version{0};
    std::vector<unsigned char> swap_request_id;
    std::vector<unsigned char> bsx_offer_id;
    std::vector<unsigned char> offerer_address; // utf-8; the wire has no string type
    int offerer_reliability{50};                // 0-100, 50 for an address the server has not seen
    int coin_type_from{0};
    int coin_type_to{0};
    int64_t amount_from{0};
    int64_t amount_to{0};
    int lock_type{0};
    int lock_time_1{0};
    int lock_time_2{0};
    int64_t fee_rate_from{0};
    int64_t fee_rate_to{0};
    int64_t expire_at{0};
    std::vector<unsigned char> nonce;
    std::vector<unsigned char> fee_outputs;     // packFeeOutputs
    std::vector<unsigned char> core_token_fees; // packCoreTokenFees, none of them in fee_outputs
    int message_net{0}; // basicswap's MessageNetworks id the glue's bid goes over, 0 unsaid
};
const static std::vector<Field> BridgedOffer_map = {
    {Field(1, (void *NonProtobuf::*)&BridgedOffer::protocol_version, NPB_INT, 0)},
    {Field(2, (void *NonProtobuf::*)&BridgedOffer::swap_request_id, NPB_BYTES, 0)},
    {Field(3, (void *NonProtobuf::*)&BridgedOffer::bsx_offer_id, NPB_BYTES, 0)},
    {Field(4, (void *NonProtobuf::*)&BridgedOffer::offerer_address, NPB_BYTES, 0)},
    {Field(5, (void *NonProtobuf::*)&BridgedOffer::offerer_reliability, NPB_INT, 0)},
    {Field(6, (void *NonProtobuf::*)&BridgedOffer::coin_type_from, NPB_INT, 0)},
    {Field(7, (void *NonProtobuf::*)&BridgedOffer::coin_type_to, NPB_INT, 0)},
    {Field(8, (void *NonProtobuf::*)&BridgedOffer::amount_from, NPB_INT, NPB_INT64)},
    {Field(9, (void *NonProtobuf::*)&BridgedOffer::amount_to, NPB_INT, NPB_INT64)},
    {Field(10, (void *NonProtobuf::*)&BridgedOffer::lock_type, NPB_INT, 0)},
    {Field(11, (void *NonProtobuf::*)&BridgedOffer::lock_time_1, NPB_INT, 0)},
    {Field(12, (void *NonProtobuf::*)&BridgedOffer::lock_time_2, NPB_INT, 0)},
    {Field(13, (void *NonProtobuf::*)&BridgedOffer::fee_rate_from, NPB_INT, NPB_INT64)},
    {Field(14, (void *NonProtobuf::*)&BridgedOffer::fee_rate_to, NPB_INT, NPB_INT64)},
    {Field(15, (void *NonProtobuf::*)&BridgedOffer::expire_at, NPB_INT, NPB_INT64)},
    {Field(16, (void *NonProtobuf::*)&BridgedOffer::nonce, NPB_BYTES, 0)},
    {Field(17, (void *NonProtobuf::*)&BridgedOffer::fee_outputs, NPB_BYTES, 0)},
    {Field(18, (void *NonProtobuf::*)&BridgedOffer::core_token_fees, NPB_BYTES, 0)},
    {Field(19, (void *NonProtobuf::*)&BridgedOffer::message_net, NPB_INT, 0, true)},
};

// The node's choice of one bridged offer
class BridgeAccept : public NonProtobuf {
  public:
    int messageType() const override { return GLUE_BRIDGE_ACCEPT; };
    int protocol_version{0};
    std::vector<unsigned char> bridged_offer_id;
    std::vector<unsigned char> pubkey_a;
    std::vector<unsigned char> pubkey_b;
    std::vector<unsigned char> kbs_dleag;
    std::vector<unsigned char> kbv;
    std::vector<unsigned char> utxos;
    std::vector<unsigned char> change_script;
    std::vector<unsigned char> coin_to_dest;
};
const static std::vector<Field> BridgeAccept_map = {
    {Field(1, (void *NonProtobuf::*)&BridgeAccept::protocol_version, NPB_INT, 0)},
    {Field(2, (void *NonProtobuf::*)&BridgeAccept::bridged_offer_id, NPB_BYTES, 0)},
    {Field(3, (void *NonProtobuf::*)&BridgeAccept::pubkey_a, NPB_BYTES, 0)},
    {Field(4, (void *NonProtobuf::*)&BridgeAccept::pubkey_b, NPB_BYTES, 0)},
    {Field(5, (void *NonProtobuf::*)&BridgeAccept::kbs_dleag, NPB_BYTES, 0)},
    {Field(6, (void *NonProtobuf::*)&BridgeAccept::kbv, NPB_BYTES, 0)},
    {Field(7, (void *NonProtobuf::*)&BridgeAccept::utxos, NPB_BYTES, 0)},
    {Field(8, (void *NonProtobuf::*)&BridgeAccept::change_script, NPB_BYTES, 0)},
    {Field(9, (void *NonProtobuf::*)&BridgeAccept::coin_to_dest, NPB_BYTES, 0)},
};

class PrivateOffer : public NonProtobuf {
  public:
    int messageType() const override { return GLUE_PRIVATE_OFFER; };
    int protocol_version{0};
    std::vector<unsigned char> swap_request_id;
    int coin_type_from{0};
    int coin_type_to{0};
    int64_t amount_from{0};
    int64_t amount_to{0};
    int lock_type{0};
    int lock_time_1{0};
    int lock_time_2{0};
    int64_t fee_rate_from{0};
    int64_t fee_rate_to{0};
    int64_t expire_at{0};
    int provider_reliability{0}; // BridgedOffer's offerer_reliability scale
    std::vector<unsigned char> nonce;
    std::vector<unsigned char> fee_outputs;     // packFeeOutputs
    std::vector<unsigned char> core_token_fees; // packCoreTokenFees, none of them in fee_outputs
    std::vector<unsigned char> provider_key;    // the provider's registry key
    std::string provider_label;
    std::vector<unsigned char> provider_sig; // by provider_key over providerOfferContext
};
const static std::vector<Field> PrivateOffer_map = {
    {Field(1, (void *NonProtobuf::*)&PrivateOffer::protocol_version, NPB_INT, 0)},
    {Field(2, (void *NonProtobuf::*)&PrivateOffer::swap_request_id, NPB_BYTES, 0)},
    {Field(3, (void *NonProtobuf::*)&PrivateOffer::coin_type_from, NPB_INT, 0)},
    {Field(4, (void *NonProtobuf::*)&PrivateOffer::coin_type_to, NPB_INT, 0)},
    {Field(5, (void *NonProtobuf::*)&PrivateOffer::amount_from, NPB_INT, NPB_INT64)},
    {Field(6, (void *NonProtobuf::*)&PrivateOffer::amount_to, NPB_INT, NPB_INT64)},
    {Field(7, (void *NonProtobuf::*)&PrivateOffer::lock_type, NPB_INT, 0)},
    {Field(8, (void *NonProtobuf::*)&PrivateOffer::lock_time_1, NPB_INT, 0)},
    {Field(9, (void *NonProtobuf::*)&PrivateOffer::lock_time_2, NPB_INT, 0)},
    {Field(10, (void *NonProtobuf::*)&PrivateOffer::fee_rate_from, NPB_INT, NPB_INT64)},
    {Field(11, (void *NonProtobuf::*)&PrivateOffer::fee_rate_to, NPB_INT, NPB_INT64)},
    {Field(12, (void *NonProtobuf::*)&PrivateOffer::expire_at, NPB_INT, NPB_INT64)},
    {Field(13, (void *NonProtobuf::*)&PrivateOffer::provider_reliability, NPB_INT, 0)},
    {Field(14, (void *NonProtobuf::*)&PrivateOffer::nonce, NPB_BYTES, 0)},
    {Field(15, (void *NonProtobuf::*)&PrivateOffer::fee_outputs, NPB_BYTES, 0)},
    {Field(16, (void *NonProtobuf::*)&PrivateOffer::core_token_fees, NPB_BYTES, 0)},
    {Field(17, (void *NonProtobuf::*)&PrivateOffer::provider_key, NPB_BYTES, 0)},
    {Field(18, (void *NonProtobuf::*)&PrivateOffer::provider_label, NPB_BYTES, NPB_STR)},
    {Field(19, (void *NonProtobuf::*)&PrivateOffer::provider_sig, NPB_BYTES, 0)},
};

class PrivateAccept : public NonProtobuf {
  public:
    int messageType() const override { return GLUE_PRIVATE_ACCEPT; };
    int protocol_version{0};
    std::vector<unsigned char> private_offer_id;
    std::vector<unsigned char> pubkey_a;
    std::vector<unsigned char> pubkey_b;
    std::vector<unsigned char> kbs_dleag;
    std::vector<unsigned char> kbv;
    std::vector<unsigned char> utxos;
    std::vector<unsigned char> change_script;
    std::vector<unsigned char> coin_to_dest;
};
const static std::vector<Field> PrivateAccept_map = {
    {Field(1, (void *NonProtobuf::*)&PrivateAccept::protocol_version, NPB_INT, 0)},
    {Field(2, (void *NonProtobuf::*)&PrivateAccept::private_offer_id, NPB_BYTES, 0)},
    {Field(3, (void *NonProtobuf::*)&PrivateAccept::pubkey_a, NPB_BYTES, 0)},
    {Field(4, (void *NonProtobuf::*)&PrivateAccept::pubkey_b, NPB_BYTES, 0)},
    {Field(5, (void *NonProtobuf::*)&PrivateAccept::kbs_dleag, NPB_BYTES, 0)},
    {Field(6, (void *NonProtobuf::*)&PrivateAccept::kbv, NPB_BYTES, 0)},
    {Field(7, (void *NonProtobuf::*)&PrivateAccept::utxos, NPB_BYTES, 0)},
    {Field(8, (void *NonProtobuf::*)&PrivateAccept::change_script, NPB_BYTES, 0)},
    {Field(9, (void *NonProtobuf::*)&PrivateAccept::coin_to_dest, NPB_BYTES, 0)},
};

class SwapLockSigs : public NonProtobuf {
  public:
    int messageType() const override { return GLUE_SWAP_LOCK_SIGS; };
    std::vector<unsigned char> swap_id;
    std::vector<unsigned char> lock_tx_a_refund_sig_f;
    std::vector<unsigned char> lock_tx_a_refund_spend_otves_f;
};
const static std::vector<Field> SwapLockSigs_map = {
    {Field(1, (void *NonProtobuf::*)&SwapLockSigs::swap_id, NPB_BYTES, 0)},
    {Field(2, (void *NonProtobuf::*)&SwapLockSigs::lock_tx_a_refund_sig_f, NPB_BYTES, 0)},
    {Field(3, (void *NonProtobuf::*)&SwapLockSigs::lock_tx_a_refund_spend_otves_f, NPB_BYTES, 0)},
};

enum FeeParty { FEE_PARTY_APP = 1, FEE_PARTY_PROVIDER = 2 };
enum FeeLock { FEE_LOCK_A = 1, FEE_LOCK_B = 2, FEE_LOCK_A_SPEND = 3, FEE_LOCK_B_SPEND = 4 };

class FeeSpec {
  public:
    int coin{0}; // paid in this coin, on the tx that tx names
    int64_t bps{0};
    std::string desc;
    std::vector<int> payer; // empty for the rule's
    std::string address;
    // A view-key coin's address: its view key as the coin's wallets show it, empty otherwise
    std::string view_key;
    int tx{0}; // a FeeLock, or 0 for the lock in coin
    bool referrers{false};
};

class FeeRule {
  public:
    int coin_a{0}; // 0 for any coin
    int coin_b{0};
    int64_t priority{0};
    std::vector<int> payer;
    bool collapse{false};
    int64_t raise_max_bps{0}; // 0 for no raise
    std::vector<FeeSpec> fees;
};

class FeeOutput {
  public:
    int payer{0};
    int lock{0};
    int coin{0};
    std::string address;
    int64_t amount{0};
    std::string desc;
};

int packFeeOutputs(std::vector<unsigned char> &out, const std::vector<FeeOutput> &outputs);
int unpackFeeOutputs(std::vector<FeeOutput> &out, const std::vector<unsigned char> &data);

// A fee the hub charged in CoreTokens in place of its output
class CoreTokenFee {
  public:
    FeeOutput fee;
    int64_t tokens{0};
};
int packCoreTokenFees(std::vector<unsigned char> &out, const std::vector<CoreTokenFee> &fees);
int unpackCoreTokenFees(std::vector<CoreTokenFee> &out, const std::vector<unsigned char> &data);

class ServerSettings : public NonProtobuf {
  public:
    // Keeps the message on the wire: a zero-length byte field is not sent
    int version{SETTINGS_VERSION_FEE_TX};
    int max_margin_bps{0};
    // Each rule is length-prefixed, the rules sorted by their bytes and a pair's
    // coins in order: equal rules pack to equal bytes
    std::vector<unsigned char> fee_rules;

    static int packFeeRules(std::vector<unsigned char> &out, const std::vector<FeeRule> &rules,
                            int version = SETTINGS_VERSION_FEE_TX);
    int unpackFeeRules(std::vector<FeeRule> &out) const;
    int hash(std::vector<unsigned char> &out) const;
};
const static std::vector<Field> ServerSettings_map = {
    {Field(1, (void *NonProtobuf::*)&ServerSettings::version, NPB_INT, 0)},
    {Field(3, (void *NonProtobuf::*)&ServerSettings::max_margin_bps, NPB_INT, 0)},
    {Field(4, (void *NonProtobuf::*)&ServerSettings::fee_rules, NPB_BYTES, 0)},
};

class DebugCoins : public NonProtobuf {
  public:
    int messageType() const override { return GLUE_DEBUG_DATA; };
    std::vector<unsigned char> utxos;
    std::vector<unsigned char> keys;
};
const static std::vector<Field> DebugCoins_map = {
    {Field(1, (void *NonProtobuf::*)&DebugCoins::utxos, NPB_BYTES, 0)},
    {Field(2, (void *NonProtobuf::*)&DebugCoins::keys, NPB_BYTES, 0)},
};

class SwapRequest : public NonProtobuf {
  public:
    int messageType() const override { return GLUE_SWAP_REQUEST; };
    int protocol_version{0};
    int coin_type_from{0};
    int coin_type_to{0};
    int64_t amount_from{0};
    int64_t min_amount_to{0};
    std::vector<unsigned char> utxos;
    int64_t expire_at{0};
    std::vector<unsigned char> ownership_proof;
    int spend_all{0};
    int64_t fee_rate_from{0};
    // A view-key chain's: the address ownership_proof's reserve proof is for
    std::vector<unsigned char> address_from;
    std::string referrer;
    int min_reputation{0}; // of the offerer or provider, 0-100
    int min_lock_time{0};  // seconds

    // What the proof signs: the request without it, the server it is for and, from
    // PROTOCOL_PROOF_NAMES_APP on, the app that sends it, by its identity key's hash160. Before
    // that a provider sent the request could pass it off as its own
    int ownershipCommitment(unsigned char *out, const std::vector<unsigned char> &server_pubkey,
                            const std::vector<unsigned char> &app_pkh) const;
};
const static std::vector<Field> SwapRequest_map = {
    {Field(1, (void *NonProtobuf::*)&SwapRequest::protocol_version, NPB_INT, 0)},
    {Field(2, (void *NonProtobuf::*)&SwapRequest::coin_type_from, NPB_INT, 0)},
    {Field(3, (void *NonProtobuf::*)&SwapRequest::coin_type_to, NPB_INT, 0)},
    {Field(4, (void *NonProtobuf::*)&SwapRequest::amount_from, NPB_INT, NPB_INT64)},
    {Field(5, (void *NonProtobuf::*)&SwapRequest::min_amount_to, NPB_INT, NPB_INT64)},
    {Field(6, (void *NonProtobuf::*)&SwapRequest::utxos, NPB_BYTES, 0)},
    {Field(7, (void *NonProtobuf::*)&SwapRequest::expire_at, NPB_INT, NPB_INT64)},
    {Field(8, (void *NonProtobuf::*)&SwapRequest::ownership_proof, NPB_BYTES, 0)},
    {Field(9, (void *NonProtobuf::*)&SwapRequest::spend_all, NPB_INT, 0)},
    {Field(10, (void *NonProtobuf::*)&SwapRequest::fee_rate_from, NPB_INT, NPB_INT64)},
    {Field(11, (void *NonProtobuf::*)&SwapRequest::address_from, NPB_BYTES, 0)},
    {Field(12, (void *NonProtobuf::*)&SwapRequest::referrer, NPB_BYTES, NPB_STR)},
    {Field(13, (void *NonProtobuf::*)&SwapRequest::min_reputation, NPB_INT, 0, true)},
    {Field(14, (void *NonProtobuf::*)&SwapRequest::min_lock_time, NPB_INT, 0, true)},
};

class SwapSetup : public NonProtobuf {
  public:
    int messageType() const override { return GLUE_SWAP_SETUP; };
    int protocol_version{0};
    std::vector<unsigned char> swap_request_id;
    int coin_type_from{0};
    int coin_type_to{0};
    int64_t amount_from{0};
    int64_t amount_to{0};
    std::vector<unsigned char> pubkey_a;
    std::vector<unsigned char> pubkey_b;
    std::vector<unsigned char> kbs_dleag;
    int lock_type{0};
    int lock_time_1{0};
    int lock_time_2{0};
    std::vector<unsigned char> lock_tx_a;
    std::vector<unsigned char> lock_tx_a_refund;
    std::vector<unsigned char> lock_tx_a_refund_spend;
    std::vector<unsigned char> lock_tx_a_spend_vout;
    //std::vector<unsigned char> lock_tx_a_spend_sig_f;
    std::vector<unsigned char> lock_tx_a_refund_sig_l;         // participating
    std::vector<unsigned char> lock_tx_a_refund_sig_f;         // initiating
    std::vector<unsigned char> lock_tx_a_refund_spend_otves_f; // initiating

    int64_t fee_rate_from{0};
    int64_t fee_rate_to{0};
    int64_t expire_at{0};
    std::vector<unsigned char> offer_id;
    std::vector<unsigned char> kbv;
    std::vector<unsigned char> bsx_bid_id; // bridged
    std::vector<unsigned char>
        provider_sig; // by the offer's provider_key over providerSetupContext
};

const static std::vector<Field> SwapSetup_map = {
    {Field(1, (void *NonProtobuf::*)&SwapSetup::protocol_version, NPB_INT, 0)},
    {Field(2, (void *NonProtobuf::*)&SwapSetup::swap_request_id, NPB_BYTES, 0)},
    {Field(3, (void *NonProtobuf::*)&SwapSetup::coin_type_from, NPB_INT, 0)},
    {Field(4, (void *NonProtobuf::*)&SwapSetup::coin_type_to, NPB_INT, 0)},
    {Field(5, (void *NonProtobuf::*)&SwapSetup::amount_from, NPB_INT, NPB_INT64)},
    {Field(6, (void *NonProtobuf::*)&SwapSetup::amount_to, NPB_INT, NPB_INT64)},
    {Field(7, (void *NonProtobuf::*)&SwapSetup::pubkey_a, NPB_BYTES, 0)},
    {Field(8, (void *NonProtobuf::*)&SwapSetup::pubkey_b, NPB_BYTES, 0)},
    {Field(9, (void *NonProtobuf::*)&SwapSetup::kbs_dleag, NPB_BYTES, 0)},
    {Field(10, (void *NonProtobuf::*)&SwapSetup::lock_type, NPB_INT, 0)},
    {Field(11, (void *NonProtobuf::*)&SwapSetup::lock_time_1, NPB_INT, 0)},
    {Field(12, (void *NonProtobuf::*)&SwapSetup::lock_time_2, NPB_INT, 0)},
    {Field(13, (void *NonProtobuf::*)&SwapSetup::lock_tx_a, NPB_BYTES, 0)},
    {Field(14, (void *NonProtobuf::*)&SwapSetup::lock_tx_a_refund, NPB_BYTES, 0)},
    {Field(15, (void *NonProtobuf::*)&SwapSetup::lock_tx_a_refund_spend, NPB_BYTES, 0)},
    {Field(16, (void *NonProtobuf::*)&SwapSetup::lock_tx_a_spend_vout, NPB_BYTES, 0)},
    {Field(17, (void *NonProtobuf::*)&SwapSetup::lock_tx_a_refund_sig_l, NPB_BYTES, 0)},
    {Field(18, (void *NonProtobuf::*)&SwapSetup::lock_tx_a_refund_sig_f, NPB_BYTES, 0)},
    {Field(19, (void *NonProtobuf::*)&SwapSetup::lock_tx_a_refund_spend_otves_f, NPB_BYTES, 0)},
    {Field(20, (void *NonProtobuf::*)&SwapSetup::fee_rate_from, NPB_INT, NPB_INT64)},
    {Field(21, (void *NonProtobuf::*)&SwapSetup::fee_rate_to, NPB_INT, NPB_INT64)},
    {Field(22, (void *NonProtobuf::*)&SwapSetup::expire_at, NPB_INT, NPB_INT64)},
    {Field(23, (void *NonProtobuf::*)&SwapSetup::offer_id, NPB_BYTES, 0)},
    {Field(24, (void *NonProtobuf::*)&SwapSetup::kbv, NPB_BYTES, 0)},
    {Field(25, (void *NonProtobuf::*)&SwapSetup::bsx_bid_id, NPB_BYTES, 0)},
    {Field(26, (void *NonProtobuf::*)&SwapSetup::provider_sig, NPB_BYTES, 0)},
};

class SwapSign : public NonProtobuf {
  public:
    int messageType() const override { return GLUE_SWAP_SIGN; };
    std::vector<unsigned char> swap_id;
    // When initiating/leading
    std::vector<unsigned char> lock_tx_a_refund_sig_l;
    //std::vector<unsigned char> lock_tx_a_spend_otves_l;
    // When participating/following
    std::vector<unsigned char> lock_tx_a_refund_sig_f;
    std::vector<unsigned char> lock_tx_a_refund_spend_otves_f;
    // When leading a bridged swap: bsx's XmrBidLockSpendTx proof of kal
    std::vector<unsigned char> kal_sig;
    // and on a secp256k1 chain b, its XmrBidAccept proof of kbsl
    std::vector<unsigned char> kbsl_dleag;
};
const static std::vector<Field> SwapSign_map = {
    {Field(1, (void *NonProtobuf::*)&SwapSign::swap_id, NPB_BYTES, 0)},
    {Field(3, (void *NonProtobuf::*)&SwapSign::lock_tx_a_refund_sig_l, NPB_BYTES, 0)},
    {Field(4, (void *NonProtobuf::*)&SwapSign::lock_tx_a_refund_sig_f, NPB_BYTES, 0)},
    {Field(5, (void *NonProtobuf::*)&SwapSign::lock_tx_a_refund_spend_otves_f, NPB_BYTES, 0)},
    {Field(6, (void *NonProtobuf::*)&SwapSign::kal_sig, NPB_BYTES, 0)},
    {Field(7, (void *NonProtobuf::*)&SwapSign::kbsl_dleag, NPB_BYTES, 0)},
    //{Field(4, (void *NonProtobuf:: *)&SwapSign::lock_tx_a_spend_otves_l, NPB_BYTES, 0)},
};

class RequestRevoke : public NonProtobuf {
  public:
    int messageType() const override { return GLUE_REQUEST_REVOKE; };
    std::vector<unsigned char> request_id;
};
const static std::vector<Field> RequestRevoke_map = {
    {Field(1, (void *NonProtobuf::*)&RequestRevoke::request_id, NPB_BYTES, 0)},
};

class BridgedOfferRevoke : public NonProtobuf {
  public:
    int messageType() const override { return GLUE_BRIDGED_OFFER_REVOKE; };
    std::vector<unsigned char> bridged_offer_id;
};
const static std::vector<Field> BridgedOfferRevoke_map = {
    {Field(1, (void *NonProtobuf::*)&BridgedOfferRevoke::bridged_offer_id, NPB_BYTES, 0)},
};

class HeaderRootRequest : public NonProtobuf {
  public:
    int messageType() const override { return GLUE_HEADER_ROOT_REQUEST; };
    int coin_id{0};
    int height{0};
};
const static std::vector<Field> HeaderRootRequest_map = {
    {Field(1, (void *NonProtobuf::*)&HeaderRootRequest::coin_id, NPB_INT, 0)},
    {Field(2, (void *NonProtobuf::*)&HeaderRootRequest::height, NPB_INT, 0)},
};

class HeaderRoot : public NonProtobuf {
  public:
    int messageType() const override { return GLUE_HEADER_ROOT; };
    int coin_id{0};
    int height{0};
    std::vector<unsigned char> stake_modifier;
    std::vector<unsigned char> frontier; // One node per set bit of height + 1, lowest first
    int64_t parent_time{0};
};
const static std::vector<Field> HeaderRoot_map = {
    {Field(1, (void *NonProtobuf::*)&HeaderRoot::coin_id, NPB_INT, 0)},
    {Field(2, (void *NonProtobuf::*)&HeaderRoot::height, NPB_INT, 0)},
    {Field(3, (void *NonProtobuf::*)&HeaderRoot::stake_modifier, NPB_BYTES, 0)},
    {Field(4, (void *NonProtobuf::*)&HeaderRoot::frontier, NPB_BYTES, 0)},
    {Field(5, (void *NonProtobuf::*)&HeaderRoot::parent_time, NPB_INT, NPB_INT64)},
};

// What a request like this would be offered, asked before a pay-in is paid
class OffersEstimateRequest : public NonProtobuf {
  public:
    int messageType() const override { return GLUE_OFFERS_ESTIMATE_REQUEST; };
    int coin_type_from{0};
    int coin_type_to{0};
    int64_t amount_from{0};
    int64_t min_amount_to{0};
    int spend_all{0};
    int64_t wait_seconds{0}; // until the request would go out
    int min_reputation{0};
    int min_lock_time{0};
};
const static std::vector<Field> OffersEstimateRequest_map = {
    {Field(1, (void *NonProtobuf::*)&OffersEstimateRequest::coin_type_from, NPB_INT, 0)},
    {Field(2, (void *NonProtobuf::*)&OffersEstimateRequest::coin_type_to, NPB_INT, 0)},
    {Field(3, (void *NonProtobuf::*)&OffersEstimateRequest::amount_from, NPB_INT, NPB_INT64)},
    {Field(4, (void *NonProtobuf::*)&OffersEstimateRequest::min_amount_to, NPB_INT, NPB_INT64)},
    {Field(5, (void *NonProtobuf::*)&OffersEstimateRequest::spend_all, NPB_INT, 0)},
    {Field(6, (void *NonProtobuf::*)&OffersEstimateRequest::wait_seconds, NPB_INT, NPB_INT64)},
    {Field(7, (void *NonProtobuf::*)&OffersEstimateRequest::min_reputation, NPB_INT, 0, true)},
    {Field(8, (void *NonProtobuf::*)&OffersEstimateRequest::min_lock_time, NPB_INT, 0, true)},
};

class OffersEstimate : public NonProtobuf {
  public:
    int messageType() const override { return GLUE_OFFERS_ESTIMATE; };
    std::vector<unsigned char> message_id; // the OffersEstimateRequest's smsg id
    int num_private{0};
    int num_providers{0}; // each may decline
    int num_bridged{0};
    int num_below_minimum{0}; // of num_bridged
};
const static std::vector<Field> OffersEstimate_map = {
    {Field(1, (void *NonProtobuf::*)&OffersEstimate::message_id, NPB_BYTES, 0)},
    {Field(2, (void *NonProtobuf::*)&OffersEstimate::num_private, NPB_INT, 0)},
    {Field(3, (void *NonProtobuf::*)&OffersEstimate::num_providers, NPB_INT, 0)},
    {Field(4, (void *NonProtobuf::*)&OffersEstimate::num_bridged, NPB_INT, 0)},
    {Field(5, (void *NonProtobuf::*)&OffersEstimate::num_below_minimum, NPB_INT, 0)},
};

class SwapRecoveryRequest : public NonProtobuf {
  public:
    int messageType() const override { return GLUE_SWAP_RECOVERY_REQUEST; };
    int protocol_version{0};
};
const static std::vector<Field> SwapRecoveryRequest_map = {
    {Field(1, (void *NonProtobuf::*)&SwapRecoveryRequest::protocol_version, NPB_INT, 0)},
};

// One per open swap, count 0 for none; app messages: 8-byte BE time, 65-byte sig, typed payload
class SwapRecovery : public NonProtobuf {
  public:
    int messageType() const override { return GLUE_SWAP_RECOVERY; };
    int protocol_version{0};
    int index{0};
    int count{0};
    std::vector<unsigned char> request; // the app's SwapRequest
    std::vector<unsigned char> offer;   // the offer's smsg as sent
    std::vector<unsigned char> accept;  // the app's; its time is the swap keys' time
    std::vector<unsigned char> sign;    // the app's SwapSign, once sent
    std::vector<unsigned char> release; // the app's SwapRelease, when it leads
    std::vector<unsigned char> smsgs;   // the glue's to the app, each varint length-prefixed
};
const static std::vector<Field> SwapRecovery_map = {
    {Field(1, (void *NonProtobuf::*)&SwapRecovery::protocol_version, NPB_INT, 0)},
    {Field(2, (void *NonProtobuf::*)&SwapRecovery::index, NPB_INT, 0)},
    {Field(3, (void *NonProtobuf::*)&SwapRecovery::count, NPB_INT, 0)},
    {Field(4, (void *NonProtobuf::*)&SwapRecovery::request, NPB_BYTES, 0)},
    {Field(5, (void *NonProtobuf::*)&SwapRecovery::offer, NPB_BYTES, 0)},
    {Field(6, (void *NonProtobuf::*)&SwapRecovery::accept, NPB_BYTES, 0)},
    {Field(8, (void *NonProtobuf::*)&SwapRecovery::sign, NPB_BYTES, 0)},
    {Field(9, (void *NonProtobuf::*)&SwapRecovery::release, NPB_BYTES, 0)},
    {Field(10, (void *NonProtobuf::*)&SwapRecovery::smsgs, NPB_BYTES, 0)},
};

// The client's balance whenever the hub changes it
class CoreTokens : public NonProtobuf {
  public:
    int messageType() const override { return GLUE_CORE_TOKENS; };
    int64_t balance{0};
};
const static std::vector<Field> CoreTokens_map = {
    {Field(1, (void *NonProtobuf::*)&CoreTokens::balance, NPB_INT, NPB_INT64)},
};

// From the node on a link with no connection to lose (Nostr); from the server to ask for a handshake
class KeepAlive : public NonProtobuf {
  public:
    int messageType() const override { return GLUE_KEEPALIVE; };
    int handshake_required{0};
};
const static std::vector<Field> KeepAlive_map = {
    {Field(1, (void *NonProtobuf::*)&KeepAlive::handshake_required, NPB_INT, 0)},
};

class SwapEnded : public NonProtobuf {
  public:
    int messageType() const override { return GLUE_SWAP_ENDED; };
    int protocol_version{0};
    std::vector<unsigned char> swap_id;
    int state{0}; // the app's final swap state, logged only
};
const static std::vector<Field> SwapEnded_map = {
    {Field(1, (void *NonProtobuf::*)&SwapEnded::protocol_version, NPB_INT, 0)},
    {Field(2, (void *NonProtobuf::*)&SwapEnded::swap_id, NPB_BYTES, 0)},
    {Field(3, (void *NonProtobuf::*)&SwapEnded::state, NPB_INT, 0)},
};

// The leader's signed refund txs, for the server to post while the app is away. The refund spend
// gives the follower the leader's half of lock tx b's key: only for a swap that is never released.
class RefundHandover : public NonProtobuf {
  public:
    int messageType() const override { return GLUE_REFUND_HANDOVER; };
    int protocol_version{0};
    std::vector<unsigned char> swap_id;
    std::vector<unsigned char> lock_refund_tx_a;
    std::vector<unsigned char> lock_refund_spend_tx_a;
};
const static std::vector<Field> RefundHandover_map = {
    {Field(1, (void *NonProtobuf::*)&RefundHandover::protocol_version, NPB_INT, 0)},
    {Field(2, (void *NonProtobuf::*)&RefundHandover::swap_id, NPB_BYTES, 0)},
    {Field(3, (void *NonProtobuf::*)&RefundHandover::lock_refund_tx_a, NPB_BYTES, 0)},
    {Field(4, (void *NonProtobuf::*)&RefundHandover::lock_refund_spend_tx_a, NPB_BYTES, 0)},
};

class SwapRelease : public NonProtobuf {
  public:
    int messageType() const override { return GLUE_SWAP_RELEASE; };
    std::vector<unsigned char> swap_id;
    std::vector<unsigned char> lock_tx_a_spend_otves_l;
};
const static std::vector<Field> SwapRelease_map = {
    {Field(1, (void *NonProtobuf::*)&SwapRelease::swap_id, NPB_BYTES, 0)},
    {Field(2, (void *NonProtobuf::*)&SwapRelease::lock_tx_a_spend_otves_l, NPB_BYTES, 0)},
};

class BlockHeader : public NonProtobuf {
  public:
    int messageType() const override { return GLUE_BLOCK_HEADER; };
    int coin_type{0};
    std::vector<unsigned char> block_hash;
    int block_height{0};
    std::vector<unsigned char> block_header;
};
const static std::vector<Field> BlockHeader_map = {
    {Field(1, (void *NonProtobuf::*)&BlockHeader::coin_type, NPB_INT, 0)},
    {Field(2, (void *NonProtobuf::*)&BlockHeader::block_hash, NPB_BYTES, 0)},
    {Field(3, (void *NonProtobuf::*)&BlockHeader::block_height, NPB_INT, 0)},
    {Field(4, (void *NonProtobuf::*)&BlockHeader::block_header, NPB_BYTES, 0)},
};

class Ack : public NonProtobuf {
  public:
    int messageType() const override { return GLUE_ACK; };
    std::vector<unsigned char> message_id;
    int code{0};
    int error_code{0};
};
const static std::vector<Field> Ack_map = {
    {Field(1, (void *NonProtobuf::*)&Ack::message_id, NPB_BYTES, 0)},
    {Field(2, (void *NonProtobuf::*)&Ack::code, NPB_INT, 0)},
    {Field(3, (void *NonProtobuf::*)&Ack::error_code, NPB_INT, 0)},
};

class CoinPrices : public NonProtobuf {
  public:
    int messageType() const override { return GLUE_COIN_PRICES; };
    std::string currency;
    int64_t updated_at{0};
    std::vector<unsigned char>
        prices; // varint(coin_id) then varint(price) per coin, price scaled by 1e8

    int unpack(std::map<int, int64_t> &out) const;
};
const static std::vector<Field> CoinPrices_map = {
    {Field(1, (void *NonProtobuf::*)&CoinPrices::currency, NPB_BYTES, NPB_STR)},
    {Field(2, (void *NonProtobuf::*)&CoinPrices::updated_at, NPB_INT, NPB_INT64)},
    {Field(3, (void *NonProtobuf::*)&CoinPrices::prices, NPB_BYTES, 0)},
};

// A request, offer or swap id: the smsg's time and a hash of the payload, which a relay keeps
int payloadId(std::vector<unsigned char> &out, int msg_type,
              const std::vector<unsigned char> &smsg_id, const unsigned char *msg_data,
              size_t msg_len);

// What a provider signs, as messages_npb.py builds it: the listed fields in order, each int as 8
// bytes little-endian and each byte field after its length as 4 bytes little-endian. The lists
// leave out what the glue sets: protocol_version, and the offer's provider_reliability.
constexpr const char *PROVIDER_OFFER_PROOF = "proof provider offer";
constexpr size_t MAX_PROVIDER_LABEL_BYTES = 100;
constexpr const char *PROVIDER_SETUP_PROOF = "proof provider setup";
int providerOfferContext(std::vector<unsigned char> &context, const PrivateOffer &offer);
int providerSetupContext(std::vector<unsigned char> &context, const SwapSetup &setup);
// What the provider's compact sig is over: sha256(message || key || context), as key proofs
int providerProofHash(unsigned char *hash, const char *message,
                      const std::vector<unsigned char> &key,
                      const std::vector<unsigned char> &context);
} // namespace npb
} // namespace bsx
