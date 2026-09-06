/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include <exception>
#include <functional>

#include "misc_log_ex.h"

namespace tools {
class threadpool {
  public:
    static threadpool &getInstanceForCompute()
    {
        static threadpool instance;
        return instance;
    }

    class waiter {
      public:
        waiter(threadpool &) {}
        bool wait() { return !error_flag; }
        void set_error() noexcept { error_flag = true; }
        bool error() const noexcept { return error_flag; }

      private:
        bool error_flag = false;
    };

    void submit(waiter *w, std::function<void()> f, bool leaf = false)
    {
        try {
            f();
        } catch (const std::exception &ex) {
            if (w)
                w->set_error();
            MERROR("Exception in threadpool job: " << ex.what());
        }
    }
};
} // namespace tools
