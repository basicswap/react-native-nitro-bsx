/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "munit.h"

#include "wallet/xmr/daemon.h"
#include "wallet/xmr/scanner.h"

#include "xmr_test_helpers.h"

#include <chrono>
#include <functional>
#include <memory>
#include <thread>
#include <vector>

namespace {

class Pump {
  public:
    Pump(bsx::xmr::Scanner &scanner, std::vector<std::shared_ptr<bsx::xmr::DaemonClient>> clients)
        : m_scanner(scanner), m_clients(std::move(clients))
    {
        m_scanner.m_tip_refresh_seconds = 1;
        m_scanner.m_agreement_refresh_seconds = 1;
        m_scanner.m_anchor_recheck_seconds = 1;
    }

    bool until(const std::function<bool()> &done, int millis = 15000)
    {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(millis);
        while (std::chrono::steady_clock::now() < deadline) {
            step();
            if (done()) {
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        return false;
    }

    void steps(int count)
    {
        for (int i = 0; i < count; ++i) {
            step();
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
    }

  private:
    void step()
    {
        m_scanner.update(m_now);
        for (const auto &client : m_clients) {
            for (const auto &response : client->takeResponses()) {
                m_scanner.handleResponse(response, m_now);
            }
        }
        m_now++;
    }

    bsx::xmr::Scanner &m_scanner;
    std::vector<std::shared_ptr<bsx::xmr::DaemonClient>> m_clients;
    int64_t m_now{1000};
};

bsx::xmr::ScanWatch lockWatch(const TestWallet &w, int64_t id, uint64_t start, uint64_t amount)
{
    bsx::xmr::ScanWatch watch;
    watch.m_id = id;
    watch.m_view_key = w.a;
    watch.m_spend_pubkeys = {w.spend_pubkeys[0]};
    watch.m_start_height = start;
    watch.m_lock_amount = amount;
    watch.m_lock_depth = 3;
    return watch;
}

} // namespace
