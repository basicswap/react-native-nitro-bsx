/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include <contrib/nlohmann/json.hpp>
#include <string>
#include <string_view>

namespace bsx {

// Copying or dumping a parsed value recurses once per level of nesting
constexpr int MAX_JSON_DEPTH = 100;

// 0 parsed, 1 not JSON, 2 nested deeper than MAX_JSON_DEPTH; on failure out is discarded
inline int parse_json(nlohmann::json &out, std::string_view text, std::string &str_error)
{
    struct TooDeep {};
    try {
        out = nlohmann::json::parse(text, [](int depth, nlohmann::json::parse_event_t event,
                                             nlohmann::json &) {
            if (depth >= MAX_JSON_DEPTH && (event == nlohmann::json::parse_event_t::object_start ||
                                            event == nlohmann::json::parse_event_t::array_start)) {
                throw TooDeep{};
            }
            return true;
        });
    } catch (const TooDeep &) {
        out = nlohmann::json(nlohmann::json::value_t::discarded);
        str_error = "nested deeper than " + std::to_string(MAX_JSON_DEPTH) + " levels";
        return 2;
    } catch (const nlohmann::json::parse_error &e) {
        out = nlohmann::json(nlohmann::json::value_t::discarded);
        str_error = e.what();
        return 1;
    }
    return 0;
}

// nlohmann's value() throws type_error.306 unless the json is an object, and a
// method that fails before filling one in leaves it null - so reading the error
// out with value() reports the throw in place of the failure it was asked about.
inline std::string json_error(const nlohmann::json &j, const char *fallback)
{
    if (j.is_object()) {
        const auto it = j.find("error");
        if (it != j.end() && it->is_string()) {
            return it->get<std::string>();
        }
    }
    return fallback;
}

} // namespace bsx
