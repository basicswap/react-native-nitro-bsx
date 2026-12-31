/*Copyright (c) 2025-2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include <cstdint>
#include <vector>

namespace bsx {

// One never seen, or whose completed swaps make up for its failed ones
constexpr int DEFAULT_MIN_REPUTATION = 50;

namespace SwapRequestStates {
enum SwapRequestStates {
    SENT = 1,
    OFFER_RECEIVED = 2,
    ACCEPT_SENT = 3,

    ERROR = 23,
    EXPIRED = 31,
    REVOKED = 40,
};
const char *to_str(int swap_request_state);
} // namespace SwapRequestStates

namespace DepositStates {
enum DepositStates {
    WAITING = 1,
    SEEN = 2,
    SHORT = 3,
    RECEIVED = 4,
    REQUESTED = 5,
    NO_OFFER = 6,
    SWEEPING = 7,
    SWEPT = 8,
    SPENT = 9,
    // Found by a scan after a restore, with none of its request: paused until the user acts
    RECOVERED = 10,

    EXPIRED = 31,
    CANCELLED = 32,
};
const char *to_str(int deposit_state);
bool watched(int deposit_state);
const std::vector<int64_t> &watchedStates();
} // namespace DepositStates

namespace WalletOutputStates {
enum WalletOutputStates {
    PENDING = 1,
    // In a block whose merkle path checked out against the validated headers
    CONFIRMED = 2,
};
} // namespace WalletOutputStates

namespace WalletHoldTypes {
// What a hold's held_for names
enum WalletHoldTypes {
    SEND = 1,    // the send's txid
    REQUEST = 2, // the request's id, or a placeholder until the request is sent
};
} // namespace WalletHoldTypes

namespace OfferStates {
enum OfferStates {
    RECEIVED = 1,
    REVOKED = 2,
    REJECTED = 3,
};
const char *to_str(int offer_state);
} // namespace OfferStates

namespace OfferKinds {
enum OfferKinds {
    PRIVATE = 1,
    BRIDGED = 2,
};
const char *to_str(int offer_kind);
} // namespace OfferKinds

namespace SwapStates {
enum SwapStates {
    SENT = 1,
    RECEIVING = 2,
    RECEIVED = 3,
    RECEIVING_ACC = 4,      // Partially received accept message
    ACCEPTED = 5,           // BidAcceptMessage received/sent
    AWAITING_LOCK_SIGS = 6, // Bridged leader: lock tx a held until SwapLockSigs
    COMPLETED = 8,
    SCRIPT_COIN_LOCKED = 9,    // Initiated
    NOSCRIPT_COIN_LOCKED = 11, // Participating
    SCRIPT_COIN_LOCK_RELEASED = 12,
    SCRIPT_COIN_LOCK_REDEEMED = 13,
    SCRIPT_COIN_LOCK_PREREFUND = 14,
    NOSCRIPT_TX_REDEEMED = 15,
    NOSCRIPT_TX_RECOVERED = 16,
    FAILED_REFUNDED = 17,
    FAILED_SWIPED = 18,
    FAILED = 19,
    TIMEDOUT = 21,
    ABANDONED = 22,
    ERROR = 23,
    STALLED_FOR_TEST = 24,
    REJECTED = 25,
    EXPIRED = 31,
    NOSCRIPT_COIN_LOCK_RELEASED = 35,
    // Swiped, and the mercy output the swiper attached recovered chain b lock tx.
    FAILED_SWIPED_USED_MERCY = 36,
    // FAILED_SWIPED is the swiper's ending and the victim's when no mercy output
    // was given. This is the victim's while it spends one.
    FAILED_SWIPED_USING_MERCY = 37,
    // A mercy output was given and could not be used: no lock b tx to spend, a
    // keyshare that is not Kbf, or the spend could not be built.
    FAILED_SWIPED_MERCY_UNUSED = 38,
    // The swiper's, while the mercy tx it sends has yet to be published.
    FAILED_SWIPED_SENDING_MERCY = 39,
    // The follower's, when the leader refunded before lock tx b was built.
    FAILED_NOTHING_TO_RECOVER = 41,
};
const char *to_str(int swap_state);
bool ended(int swap_state);
const std::vector<int64_t> &endedStates();
// SwapEnded goes out for these: the ended states, and a claim of lock tx b that was accepted
bool reported(int swap_state);
const std::vector<int64_t> &reportedStates();
} // namespace SwapStates

namespace Concepts {
enum Concepts {
    SWAP_REQUEST = 1,
    SWAP = 2,
    SWAP_TX = 3,
    OFFER = 4,
    DEPOSIT = 5,
    MESSAGE = 6,
};
const char *to_str(int concept_type);
} // namespace Concepts

namespace AckCodes {
enum AckCodes {
    RECEIVED = 1,
    ERROR = 2,
    REJECTED = 3,
    DUPLICATE = 4,
};
} // namespace AckCodes

namespace RejectCodes {
enum RejectCodes {
    OFFER_EXPIRED = 1,
    REQUEST_ENDED = 2,
    REQUEST_ACCEPTED = 3,
    ACCEPT_INVALID = 4,
    INPUTS_SPENT = 5,
    SETUP_FAILED = 6,
    SERVER_STOPPED = 7,
    INPUTS_IN_USE = 8,
    PROVIDER_SETUP_REFUSED = 9,
    NO_PROVIDER_SETUP = 10,
    PROVIDER_FUNDS_IN_USE = 11,
    BRIDGED_BID_FAILED = 12,
    REGION_RESTRICTED = 13,
    ADDRESS_RESTRICTED = 14,
    PROTOCOL_VERSION = 15,
};
const char *to_str(int reject_code);
} // namespace RejectCodes

// Sent in an ERROR Ack's error_code, and named by the same list in the glue's util.py. From 101,
// clear of RejectCodes.
namespace RefusalCodes {
enum RefusalCodes {
    MALFORMED = 101,
    INTERNAL = 102,
    PROTOCOL_VERSION = 103,
    EXPIRED = 104,
    BAD_EXPIRY = 105,
    UNKNOWN_REQUEST = 106,
    REQUEST_ENDED = 107,
    REQUEST_HAS_SWAP = 108,
    NO_ACCEPTED_OFFER = 109,
    OFFER_MISMATCH = 110,
    REFUSED_BEFORE = 111,
    TOO_MANY_OFFERS = 112,
    COINS = 113,
    COIN_INACTIVE = 114,
    AMOUNTS = 115,
    RATE = 116,
    LOCK_TERMS = 117,
    FEE_RATE = 118,
    FEES = 119,
    NO_FEE_ESTIMATE = 120,
    CHANGE_ADDRESS = 121,
    PROVIDER_SIGNATURE = 122,
    NO_NETWORK_BID = 123,
    KEYS = 124,
    REFUND_SIGS = 125,
    LOCK_TX_A = 126,
    LOCK_TX_A_INPUTS = 127,
    LOCK_TX_A_OUTPUTS = 128,
    LOCK_SPEND_TX = 129,
    REFUND_TX = 130,
    REFUND_SPEND_TX = 131,
    UNKNOWN_SWAP = 132,
    SWAP_STATE = 133,
    REPUTATION = 134,
};
} // namespace RefusalCodes

namespace ReturnTypes {
enum ReturnTypes {
    SUCCESS = 0,
    ERROR = 1,
    REMOVE = 2000,
    RETRY = 2001,
    DUPLICATE = 2002,

};
} // namespace ReturnTypes

namespace EventLogTypes {
enum EventLogTypes {
    ERROR = 1,
    WARNING,
    DEBUG_TWEAK_APPLIED,
    STATE_CHANGED,
    TX_STATE_CHANGED,
    RETRY_ACTION,
    SENT_MESSAGE,
    MERCY_TX_PUBLISHED,
    MERCY_TX_FOUND,
    MERCY_TX_NOT_FOUND,
    MERCY_TX_NOT_SENT,
    MERCY_TX_UNUSABLE,
    ACK_RECEIVED,
    BRIDGED_OFFER_RECEIVED,
    REQUEST_STATE_CHANGED,
    LOCK_RELEASE_ABANDONED_LOCK_CLOSE,
    LOCK_SPEND_ABANDONED_LOCK_CLOSE,
    PRIVATE_OFFER_RECEIVED,
    LOCK_RELEASE_ABANDONED_MISSING_FEES,
    DEPOSIT_CANCELLED,
    LOCK_TX_B_ABANDONED_LOCK_CLOSE,
    SWIPE_PAYOUT_SWEPT,
    SWAP_RECOVERED,
    WAITING_FOR_HOST_SIGNATURE,
    REFUND_HANDED_OVER, // The swap is never released from here on
};
const char *to_str(int event_log_type);
bool visible(int event_log_type);
} // namespace EventLogTypes

namespace TxLockTypes {
enum TxLockTypes {
    SEQUENCE_LOCK_BLOCKS = 1,
    SEQUENCE_LOCK_TIME = 2,
    ABS_LOCK_BLOCKS = 3,
    ABS_LOCK_TIME = 4,
};
const char *to_str(int lock_type);
} // namespace TxLockTypes

namespace TxTypes {
enum TxTypes {
    A_LOCK = 7,
    A_LOCK_SPEND,
    A_LOCK_REFUND,
    A_LOCK_REFUND_SPEND,
    A_LOCK_REFUND_SWIPE,
    B_LOCK,
    B_LOCK_SPEND,
    B_LOCK_REFUND,
    ITX_PRE_FUNDED,
    MERCY,
    SWIPE_SWEEP,
};
const char *to_str(int tx_type);
} // namespace TxTypes

namespace TxStates {
enum TxStates {
    CREATED = 1,
    // Written before it is handed to a server, which can publish it at any time: never moved back
    PUBLISHING,
    PUBLISHED,
    IN_MEMPOOL,
    IN_CHAIN,
    CONFIRMED,
};
const char *to_str(int tx_state_type);
} // namespace TxStates

namespace ActionTypes {
enum ActionTypes {
    DEACTIVATE_SWAP = 1,
    SEND_LOCK_TXA,
    SEND_LOCK_TXA_RELEASE,
    SEND_LOCK_TXA_SPEND_TX,
    SEND_LOCK_TXA_REFUND_TX,
    SEND_LOCK_TXA_REFUND_SPEND_TX,
    SEND_LOCK_TXA_REFUND_SWIPE_TX,
    SEND_LOCK_TXB,
    SEND_LOCK_TXB_SPEND_TX,
    SEND_LOCK_TXB_REFUND_TX,
    SEND_MERCY_TX,
    RESEND_SWAP_SIGN,
    RESEND_ACCEPT,
    SEND_SWAP_SIGN,
    APPLY_LOCK_SIGS,
    SEND_REQUEST_REVOKE,
    SEND_SWIPE_SWEEP_TX,
    RECOVER_SWAP,
    SEND_SWAP_ENDED,
    SIGN_LOCK_TXB,
    SEND_REFUND_HANDOVER,
};
const char *to_str(int action_type);
} // namespace ActionTypes

namespace LinkTypes {
enum LinkTypes {
    DEBUG_FLAG = 1,
};
const char *to_str(int link_type);
} // namespace LinkTypes

namespace DebugTypes {
// Values and names match basicswap's DebugTypes: the same flag is set from the
// same test against either side, so a mismatch would be silent.
enum DebugTypes {
    BID_DONT_SPEND_COIN_A_LOCK_REFUND2 = 3,
    WAIT_FOR_COIN_B_LOCK_BEFORE_PREREFUND = 18,
    DONT_SEND_COIN_B_LOCK = 21,
    MAKE_INVALID_MERCY_TX = 23,
    DROP_SWAP_RELEASE_MSG = 25,
    DELAY_SWAP_RELEASE_MSG = 26,
    DONT_SEND_SWAP_SETUP = 30,
    DONT_SEND_SWAP_LOCK_SIGS = 31,
    DONT_SEND_COIN_A_LOCK = 32,
};
const char *to_str(int debug_type);
} // namespace DebugTypes

namespace KeyTypes {
enum KeyTypes {
    KBVL = 1,
    KBSL = 2,
    KAL = 3,
    KBVF = 4,
    KBSF = 5,
    KAF = 6,
    KA_SWIPE = 7,
};
} // namespace KeyTypes

} // namespace bsx
