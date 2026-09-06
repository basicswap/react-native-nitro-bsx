/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#ifdef __EMSCRIPTEN__

#include "network/transport.h"
#include "util/mutex.h"

#include <condition_variable>
#include <deque>
#include <mutex>
#include <string>

namespace bsx {

/**
 * A tcp byte stream for the browser, carried in binary frames over a browser
 * WebSocket to a proxy that opens the real tcp connection.  Each frame is a
 * chunk of the stream, so what runs on top (the core's own tls, the bridge's
 * own websocket framing, electrum's json lines) sees exactly what it would see
 * on a socket.  The proxy sees ciphertext only when tls runs above this.
 *
 * The WebSocket object lives in javascript on the module's thread; this object
 * is used from the core's threads.  Sends are posted to the module thread,
 * received frames are pushed here from javascript and handed out by tryRecv.
 * connect() blocks on the open event, so it must not run on the module thread,
 * which would never get to deliver that event.
 *
 * The proxy url comes from Module.mbsxWsUrl(host, port) when the host defines
 * it, otherwise ws://127.0.0.1:9100/<host>/<port>.
 */
class WsTransport final : public Transport {
  public:
    WsTransport();
    ~WsTransport() override;

    bool setAddress(const char *host, uint16_t port) override;
    bool connect() override;
    bool close() override;
    bool isActive() override;

    SendResult send(const unsigned char *data, size_t len) override;
    RecvResult tryRecv(uint8_t *buffer, size_t *len, int timeout_millis) override;

    // Waits for data without consuming it: true when tryRecv would return at
    // once, false on timeout or a closed stream.
    bool waitReadable(int timeout_millis);

    // Called from javascript on the module thread.
    void onOpen();
    void onData(const unsigned char *data, size_t len);
    void onClose();

  private:
    enum class State { IDLE, CONNECTING, OPEN, CLOSED };

    int m_id{-1};
    std::string m_host;
    uint16_t m_port{0};

    std::mutex m_mtx;
    std::condition_variable m_cv;
    State m_state{State::IDLE};
    std::deque<unsigned char> m_received;
};

} // namespace bsx

#endif // __EMSCRIPTEN__
