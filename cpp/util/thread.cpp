/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "thread.h"
#include <sstream>
#include <thread>

namespace bsx {
std::string thread_id_str()
{
    std::ostringstream oss;
    oss << std::this_thread::get_id();
    std::string id_str = oss.str();
    return id_str;
}
} // namespace bsx
