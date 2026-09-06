/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "util/time.h"
#include "util/log.h"
#include <cstdint>
#include <ctime>

namespace bsx {

int64_t TimeKeeper::now() const
{
    if (m_mocktime_set) {
        return m_mocktime;
    }
    return time(NULL) + m_offset;
}

int64_t TimeBase::getTime() const
{
    if (!m_time) {
        LOGE("Timekeeper not set");
        throw std::runtime_error("Timekeeper not set");
        return 0;
    }
    return m_time->now();
}

} // namespace bsx
