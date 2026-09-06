/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include <atomic>
#include <string>
#include <thread>
#include <vector>

namespace bsx {

class BSXModule;

/**
 * Handle one json-rpc message against a module.
 *
 * Shared with BSXStandalone so the two hosts cannot drift: a method that works
 * under the python suite works in the app, or neither does.
 *
 * @return 0 on success, 2 for an unknown method
 */
int process_rpc_message(BSXModule &module, std::vector<unsigned char> &msg_buffer,
                        std::string &str_response);

/**
 * process_rpc_message with the error body a failed call gets: what every host
 * sends back for a request.
 */
void answer_rpc_message(BSXModule &module, std::vector<unsigned char> &msg_buffer,
                        std::string &str_response);

#ifndef __EMSCRIPTEN__
/**
 * A loopback rpc listener, for tests only.
 *
 * Never bound to anything but 127.0.0.1: reachable through `adb forward` and not
 * from the network, because a wallet answering rpc on its wifi interface is a
 * remote control surface.
 */
class DebugRpcServer {
  public:
    explicit DebugRpcServer(BSXModule &module) : m_module(&module) {}
    ~DebugRpcServer() { stop(); }

    DebugRpcServer(const DebugRpcServer &) = delete;
    DebugRpcServer &operator=(const DebugRpcServer &) = delete;

    int start(size_t port);
    void stop();
    bool isRunning() const { return m_running; }

  private:
    void loop(size_t port);

    BSXModule *m_module;
    std::atomic<bool> m_running{false};
    std::thread m_thread;
};
#endif

} // namespace bsx
