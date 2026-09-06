/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include <cstdint>
#include <vector>

#include <contrib/nlohmann/json.hpp>

namespace bsx {

class Event {
  public:
    int64_t m_event_id;
    int m_linked_type{0};
    std::vector<unsigned char> m_linked_id;
    int64_t m_created_at{0};
    int m_event_type{0};
    int m_event_sub_type{0};
    std::string m_event_msg;
    int m_event_data_int;
    bool m_visible{true};
};

nlohmann::ordered_json describe_event(const Event &event);

} // namespace bsx
