/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include <bsx/event.h>

#include <bsx/types.h>
#include <util/str.h>

namespace bsx {

nlohmann::ordered_json describe_event(const Event &event)
{
    nlohmann::ordered_json rv = {{"id", event.m_event_id},
                                 {"time", unix_to_iso(event.m_created_at)},
                                 {"event_type", EventLogTypes::to_str(event.m_event_type)}};
    if (event.m_linked_id.size()) {
        rv["linked_id"] = hex_str(event.m_linked_id);
        rv["linked_type"] = Concepts::to_str(event.m_linked_type);
    }
    if (event.m_event_type == EventLogTypes::TX_STATE_CHANGED) {
        rv["event_sub_type"] = TxStates::to_str(event.m_event_sub_type);
        rv["event_data"] = TxTypes::to_str(event.m_event_data_int);
    } else if (event.m_event_type == EventLogTypes::STATE_CHANGED) {
        rv["event_sub_type"] = SwapStates::to_str(event.m_event_sub_type);
    } else if (event.m_event_type == EventLogTypes::REQUEST_STATE_CHANGED) {
        rv["event_sub_type"] = SwapRequestStates::to_str(event.m_event_sub_type);
    } else if (event.m_event_type == EventLogTypes::RETRY_ACTION) {
        rv["event_sub_type"] = ActionTypes::to_str(event.m_event_sub_type);
    } else if (event.m_event_type == EventLogTypes::DEBUG_TWEAK_APPLIED) {
        rv["event_sub_type"] = DebugTypes::to_str(event.m_event_sub_type);
    } else {
        if (event.m_event_sub_type != 0) {
            rv["event_sub_type"] = event.m_event_sub_type;
        }
        if (event.m_event_data_int != 0) {
            rv["event_data"] = event.m_event_data_int;
        }
    }
    if (event.m_event_msg.size()) {
        rv["event_msg"] = event.m_event_msg;
    }
    rv["visible"] = event.m_visible;

    return rv; // RVO
}

} // namespace bsx
