/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include <cstdint>
#include <memory>

namespace bsx {

class TimeKeeper {
  public:
    int64_t now() const;

    int64_t m_offset{0};
    bool m_mocktime_set{false};
    int64_t m_mocktime{0};
};

class TimeBase {
  public:
    TimeBase() {};
    TimeBase(std::shared_ptr<TimeKeeper> time_keeper) : m_time(time_keeper) {};
    int64_t getTime() const;

    std::shared_ptr<TimeKeeper> m_time;
};

} // namespace bsx
