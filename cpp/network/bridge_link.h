/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "util/time.h"

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace bsx {

// The module's link to the glue: a websocket (Bridge) or Nostr relays (nostr::NostrTransport).
class BridgeLink : public TimeBase {
  public:
    BridgeLink() = default;
    explicit BridgeLink(std::shared_ptr<TimeKeeper> time_keeper) : TimeBase(std::move(time_keeper))
    {
    }
    virtual ~BridgeLink() = default;

    virtual int connect() = 0;
    virtual int finalise() = 0;
    virtual int send(const std::vector<unsigned char> &msg) = 0;
    // A Nostr glue can ask a new app's handshake to carry proof of work
    virtual int sendHandshake(const std::vector<unsigned char> &msg) { return send(msg); }
    virtual bool isConnected() const = 0;
    virtual bool hasReceived() = 0;
    virtual bool popReceived(std::vector<unsigned char> &msg) = 0;
    // Each main loop pass while disconnected: true when it started a connection attempt
    virtual bool maintain(int64_t now) = 0;
    // A link with no connection to lose leaves the glue nothing to notice an app gone by
    virtual bool wantsKeepalive() const { return false; }

    // Called on a change only, from whichever thread made it
    void setStateCallback(std::function<void(bool)> cb) { m_on_state = std::move(cb); }

    // Called with the reason a glue gives as it closes the connection, before the state changes
    void setCloseCallback(std::function<void(const std::string &)> cb)
    {
        m_on_close = std::move(cb);
    }

    // The glue protocol's handshake state for this connection; finalise clears both
    std::atomic<int> m_state{0};
    int64_t m_last_handshake{0};

  protected:
    std::function<void(bool)> m_on_state;
    std::function<void(const std::string &)> m_on_close;
};

} // namespace bsx
