/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include <bsx/types.h>

namespace bsx {
namespace SwapRequestStates {
const char *to_str(int swap_request_state)
{
    switch (swap_request_state) {
        case SENT:
            return "SENT";
        case OFFER_RECEIVED:
            return "OFFER_RECEIVED";
        case ACCEPT_SENT:
            return "ACCEPT_SENT";
        case ERROR:
            return "ERROR";
        case EXPIRED:
            return "EXPIRED";
        case REVOKED:
            return "REVOKED";
        default:
            break;
    }
    return "Unknown";
}
} // namespace SwapRequestStates

namespace DepositStates {
const char *to_str(int deposit_state)
{
    switch (deposit_state) {
        case WAITING:
            return "WAITING";
        case SEEN:
            return "SEEN";
        case SHORT:
            return "SHORT";
        case RECEIVED:
            return "RECEIVED";
        case REQUESTED:
            return "REQUESTED";
        case NO_OFFER:
            return "NO_OFFER";
        case SWEEPING:
            return "SWEEPING";
        case SWEPT:
            return "SWEPT";
        case SPENT:
            return "SPENT";
        case RECOVERED:
            return "RECOVERED";
        case EXPIRED:
            return "EXPIRED";
        case CANCELLED:
            return "CANCELLED";
        default:
            break;
    }
    return "Unknown";
}

const std::vector<int64_t> &watchedStates()
{
    static const std::vector<int64_t> states = {WAITING,   SEEN,     SHORT,    RECEIVED,
                                                REQUESTED, NO_OFFER, SWEEPING, RECOVERED};
    return states;
}

bool watched(int deposit_state)
{
    for (const int64_t state : watchedStates()) {
        if (state == deposit_state) {
            return true;
        }
    }
    return false;
}
} // namespace DepositStates

namespace OfferStates {
const char *to_str(int offer_state)
{
    switch (offer_state) {
        case RECEIVED:
            return "RECEIVED";
        case REVOKED:
            return "REVOKED";
        case REJECTED:
            return "REJECTED";
        default:
            break;
    }
    return "Unknown";
}
} // namespace OfferStates

namespace OfferKinds {
const char *to_str(int offer_kind)
{
    switch (offer_kind) {
        case PRIVATE:
            return "PRIVATE";
        case BRIDGED:
            return "BRIDGED";
        default:
            break;
    }
    return "Unknown";
}
} // namespace OfferKinds

namespace SwapStates {
const char *to_str(int swap_state)
{
    switch (swap_state) {
        case SENT:
            return "SENT";
        case RECEIVING:
            return "RECEIVING";
        case RECEIVED:
            return "RECEIVED";
        case RECEIVING_ACC:
            return "RECEIVING_ACC";
        case ACCEPTED:
            return "ACCEPTED";
        case AWAITING_LOCK_SIGS:
            return "AWAITING_LOCK_SIGS";
        case COMPLETED:
            return "COMPLETED";
        case SCRIPT_COIN_LOCKED:
            return "SCRIPT_COIN_LOCKED";
        case NOSCRIPT_COIN_LOCKED:
            return "NOSCRIPT_COIN_LOCKED";
        case SCRIPT_COIN_LOCK_RELEASED:
            return "SCRIPT_COIN_LOCK_RELEASED";
        case SCRIPT_COIN_LOCK_REDEEMED:
            return "SCRIPT_COIN_LOCK_REDEEMED";
        case SCRIPT_COIN_LOCK_PREREFUND:
            return "SCRIPT_COIN_LOCK_PREREFUND";
        case NOSCRIPT_TX_REDEEMED:
            return "NOSCRIPT_TX_REDEEMED";
        case NOSCRIPT_TX_RECOVERED:
            return "NOSCRIPT_TX_RECOVERED";
        case FAILED_REFUNDED:
            return "FAILED_REFUNDED";
        case FAILED_SWIPED:
            return "FAILED_SWIPED";
        case FAILED_SWIPED_USED_MERCY:
            return "FAILED_SWIPED_USED_MERCY";
        case FAILED_SWIPED_USING_MERCY:
            return "FAILED_SWIPED_USING_MERCY";
        case FAILED_SWIPED_MERCY_UNUSED:
            return "FAILED_SWIPED_MERCY_UNUSED";
        case FAILED_SWIPED_SENDING_MERCY:
            return "FAILED_SWIPED_SENDING_MERCY";
        case FAILED_NOTHING_TO_RECOVER:
            return "FAILED_NOTHING_TO_RECOVER";
        case FAILED:
            return "FAILED";
        case TIMEDOUT:
            return "TIMEDOUT";
        case ABANDONED:
            return "ABANDONED";
        case STALLED_FOR_TEST:
            return "STALLED_FOR_TEST";
        case REJECTED:
            return "REJECTED";
        case EXPIRED:
            return "EXPIRED";
        case NOSCRIPT_COIN_LOCK_RELEASED:
            return "NOSCRIPT_COIN_LOCK_RELEASED";
        case ERROR:
            return "ERROR";
        default:
            break;
    }
    return "Unknown";
}

bool ended(int swap_state)
{
    for (const int64_t state : endedStates()) {
        if (state == swap_state) {
            return true;
        }
    }
    return false;
}

bool reported(int swap_state)
{
    for (const int64_t state : reportedStates()) {
        if (state == swap_state) {
            return true;
        }
    }
    return false;
}
} // namespace SwapStates

namespace Concepts {
const char *to_str(int concept_type)
{
    switch (concept_type) {
        case SWAP_REQUEST:
            return "SWAP_REQUEST";
        case SWAP:
            return "SWAP";
        case SWAP_TX:
            return "SWAP_TX";
        case OFFER:
            return "OFFER";
        case DEPOSIT:
            return "DEPOSIT";
        case MESSAGE:
            return "MESSAGE";
        default:
            break;
    }
    return "Unknown";
}
} // namespace Concepts

namespace RejectCodes {
const char *to_str(int reject_code)
{
    switch (reject_code) {
        case OFFER_EXPIRED:
            return "OFFER_EXPIRED";
        case REQUEST_ENDED:
            return "REQUEST_ENDED";
        case REQUEST_ACCEPTED:
            return "REQUEST_ACCEPTED";
        case ACCEPT_INVALID:
            return "ACCEPT_INVALID";
        case INPUTS_SPENT:
            return "INPUTS_SPENT";
        case SETUP_FAILED:
            return "SETUP_FAILED";
        case SERVER_STOPPED:
            return "SERVER_STOPPED";
        case INPUTS_IN_USE:
            return "INPUTS_IN_USE";
        case PROVIDER_SETUP_REFUSED:
            return "PROVIDER_SETUP_REFUSED";
        case NO_PROVIDER_SETUP:
            return "NO_PROVIDER_SETUP";
        case PROVIDER_FUNDS_IN_USE:
            return "PROVIDER_FUNDS_IN_USE";
        case BRIDGED_BID_FAILED:
            return "BRIDGED_BID_FAILED";
        case REGION_RESTRICTED:
            return "REGION_RESTRICTED";
        case ADDRESS_RESTRICTED:
            return "ADDRESS_RESTRICTED";
        case PROTOCOL_VERSION:
            return "PROTOCOL_VERSION";
        default:
            break;
    }
    return "Unknown";
}
} // namespace RejectCodes

namespace EventLogTypes {
const char *to_str(int event_log_type)
{
    switch (event_log_type) {
        case ERROR:
            return "ERROR";
        case WARNING:
            return "WARNING";
        case DEBUG_TWEAK_APPLIED:
            return "DEBUG_TWEAK_APPLIED";
        case STATE_CHANGED:
            return "STATE_CHANGED";
        case TX_STATE_CHANGED:
            return "TX_STATE_CHANGED";
        case RETRY_ACTION:
            return "RETRY_ACTION";
        case SENT_MESSAGE:
            return "SENT_MESSAGE";
        case MERCY_TX_PUBLISHED:
            return "MERCY_TX_PUBLISHED";
        case MERCY_TX_FOUND:
            return "MERCY_TX_FOUND";
        case MERCY_TX_NOT_FOUND:
            return "MERCY_TX_NOT_FOUND";
        case MERCY_TX_NOT_SENT:
            return "MERCY_TX_NOT_SENT";
        case MERCY_TX_UNUSABLE:
            return "MERCY_TX_UNUSABLE";
        case ACK_RECEIVED:
            return "ACK_RECEIVED";
        case BRIDGED_OFFER_RECEIVED:
            return "BRIDGED_OFFER_RECEIVED";
        case REQUEST_STATE_CHANGED:
            return "REQUEST_STATE_CHANGED";
        case LOCK_RELEASE_ABANDONED_LOCK_CLOSE:
            return "LOCK_RELEASE_ABANDONED_LOCK_CLOSE";
        case LOCK_SPEND_ABANDONED_LOCK_CLOSE:
            return "LOCK_SPEND_ABANDONED_LOCK_CLOSE";
        case PRIVATE_OFFER_RECEIVED:
            return "PRIVATE_OFFER_RECEIVED";
        case LOCK_RELEASE_ABANDONED_MISSING_FEES:
            return "LOCK_RELEASE_ABANDONED_MISSING_FEES";
        case DEPOSIT_CANCELLED:
            return "DEPOSIT_CANCELLED";
        case LOCK_TX_B_ABANDONED_LOCK_CLOSE:
            return "LOCK_TX_B_ABANDONED_LOCK_CLOSE";
        case SWIPE_PAYOUT_SWEPT:
            return "SWIPE_PAYOUT_SWEPT";
        case SWAP_RECOVERED:
            return "SWAP_RECOVERED";
        case WAITING_FOR_HOST_SIGNATURE:
            return "WAITING_FOR_HOST_SIGNATURE";
        case REFUND_HANDED_OVER:
            return "REFUND_HANDED_OVER";
        default:
            break;
    }
    return "Unknown";
}

bool visible(int event_log_type)
{
    switch (event_log_type) {
        case DEBUG_TWEAK_APPLIED:
        case RETRY_ACTION:
        case SENT_MESSAGE:
        case ACK_RECEIVED:
            return false;
        default:
            break;
    }
    return true;
}
} // namespace EventLogTypes

namespace TxTypes {
const char *to_str(int tx_type)
{
    switch (tx_type) {
        case A_LOCK:
            return "Lock A";
        case A_LOCK_SPEND:
            return "Lock A Spend";
        case A_LOCK_REFUND:
            return "Lock A pre-Refund";
        case A_LOCK_REFUND_SPEND:
            return "Lock A Refund Spend";
        case A_LOCK_REFUND_SWIPE:
            return "Lock A Refund Swipe";
        case B_LOCK:
            return "Lock B";
        case B_LOCK_SPEND:
            return "Lock B Spend";
        case B_LOCK_REFUND:
            return "Lock B Refund";
        case MERCY:
            return "Mercy";
        case SWIPE_SWEEP:
            return "Swipe Payout Sweep";
        default:
            break;
    }
    return "Unknown";
}
} // namespace TxTypes

namespace TxLockTypes {
const char *to_str(int lock_type)
{
    switch (lock_type) {
        case SEQUENCE_LOCK_BLOCKS:
            return "SEQUENCE_LOCK_BLOCKS";
        case SEQUENCE_LOCK_TIME:
            return "SEQUENCE_LOCK_TIME";
        case ABS_LOCK_BLOCKS:
            return "ABS_LOCK_BLOCKS";
        case ABS_LOCK_TIME:
            return "ABS_LOCK_TIME";
        default:
            break;
    }
    return "Unknown";
}
} // namespace TxLockTypes

namespace TxStates {
const char *to_str(int tx_state_type)
{
    switch (tx_state_type) {
        case CREATED:
            return "CREATED";
        case PUBLISHING:
            return "PUBLISHING";
        case PUBLISHED:
            return "PUBLISHED";
        case IN_MEMPOOL:
            return "IN_MEMPOOL";
        case IN_CHAIN:
            return "IN_CHAIN";
        case CONFIRMED:
            return "CONFIRMED";
        default:
            break;
    }
    return "Unknown";
}
} // namespace TxStates

namespace ActionTypes {
const char *to_str(int action_type)
{
    switch (action_type) {
        case SEND_LOCK_TXA:
            return "SEND_LOCK_TXA";
        case SEND_LOCK_TXA_RELEASE:
            return "SEND_LOCK_TXA_RELEASE";
        case SEND_LOCK_TXA_SPEND_TX:
            return "SEND_LOCK_TXA_SPEND_TX";
        case SEND_LOCK_TXA_REFUND_TX:
            return "SEND_LOCK_TXA_REFUND_TX";
        case SEND_LOCK_TXA_REFUND_SPEND_TX:
            return "SEND_LOCK_TXA_REFUND_SPEND_TX";
        case SEND_LOCK_TXA_REFUND_SWIPE_TX:
            return "SEND_LOCK_TXA_REFUND_SWIPE_TX";
        case SEND_LOCK_TXB:
            return "SEND_LOCK_TXB";
        case SEND_LOCK_TXB_SPEND_TX:
            return "SEND_LOCK_TXB_SPEND_TX";
        case SEND_LOCK_TXB_REFUND_TX:
            return "SEND_LOCK_TXB_REFUND_TX";
        case SEND_MERCY_TX:
            return "SEND_MERCY_TX";
        case RESEND_SWAP_SIGN:
            return "RESEND_SWAP_SIGN";
        case RESEND_ACCEPT:
            return "RESEND_ACCEPT";
        case SEND_SWAP_SIGN:
            return "SEND_SWAP_SIGN";
        case APPLY_LOCK_SIGS:
            return "APPLY_LOCK_SIGS";
        case SEND_REQUEST_REVOKE:
            return "SEND_REQUEST_REVOKE";
        case SEND_SWIPE_SWEEP_TX:
            return "SEND_SWIPE_SWEEP_TX";
        case RECOVER_SWAP:
            return "RECOVER_SWAP";
        case SEND_SWAP_ENDED:
            return "SEND_SWAP_ENDED";
        case SIGN_LOCK_TXB:
            return "SIGN_LOCK_TXB";
        case SEND_REFUND_HANDOVER:
            return "SEND_REFUND_HANDOVER";
        case DEACTIVATE_SWAP:
            return "DEACTIVATE_SWAP";
        default:
            break;
    }
    return "Unknown";
}
} // namespace ActionTypes

namespace LinkTypes {
const char *to_str(int link_type)
{
    switch (link_type) {
        case DEBUG_FLAG:
            return "DEBUG_FLAG";
        default:
            break;
    }
    return "Unknown";
}
} // namespace LinkTypes

namespace DebugTypes {
const char *to_str(int debug_type)
{
    switch (debug_type) {
        case WAIT_FOR_COIN_B_LOCK_BEFORE_PREREFUND:
            return "WAIT_FOR_COIN_B_LOCK_BEFORE_PREREFUND";
        case DONT_SEND_COIN_B_LOCK:
            return "DONT_SEND_COIN_B_LOCK";
        case MAKE_INVALID_MERCY_TX:
            return "MAKE_INVALID_MERCY_TX";
        case DROP_SWAP_RELEASE_MSG:
            return "DROP_SWAP_RELEASE_MSG";
        case DELAY_SWAP_RELEASE_MSG:
            return "DELAY_SWAP_RELEASE_MSG";
        case BID_DONT_SPEND_COIN_A_LOCK_REFUND2:
            return "BID_DONT_SPEND_COIN_A_LOCK_REFUND2";
        default:
            break;
    }
    return "Unknown";
}
} // namespace DebugTypes
} // namespace bsx
