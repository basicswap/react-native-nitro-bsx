/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include <contrib/nlohmann/json.hpp>
#include <string>

namespace bsx {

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
