/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include <contrib/nlohmann/json.hpp>

#include <span>
#include <string>
#include <vector>

namespace bsx {
namespace xmr {
namespace epee {

// epee's portable storage, binary form (portable_storage_from_bin.h): strings come back as binary
int fromBinary(nlohmann::json &out, std::span<const unsigned char> data, std::string &str_error);

// Unsigned numbers go as uint64, binary and strings as strings; an array's elements share a type
int toBinary(std::vector<unsigned char> &out, const nlohmann::json &object, std::string &str_error);

} // namespace epee
} // namespace xmr
} // namespace bsx
