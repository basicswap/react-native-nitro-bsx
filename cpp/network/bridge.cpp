/*Copyright (c) 2025-2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "network/bridge.h"

#include "util/log.h"

#include <cinttypes>
#include <cstring>

namespace bsx {

const size_t MAX_MESSAGE_SIZE = 200000;

void Bridge::resetAssembler()
{
    m_assembler = ws::MessageAssembler();
    m_assembler.m_max_message_size = MAX_MESSAGE_SIZE;
}

// Edge only: finalise and a lost listener both land on false.
void Bridge::setConnected(bool connected)
{
    if (m_connected.exchange(connected) == connected) {
        return;
    }
    if (m_on_state) {
        m_on_state(connected);
    }
}

int Bridge::finalise()
{
    LOGD("Bridge: finalise");
    m_running = false;
    if (m_listener_thread.joinable()) {
        m_listener_thread.join();
    }
    {
        // A send in flight on another thread still holds the transport.
        BSX_SCOPED_LOCK lock(m_mtx_send);
        if (m_transport && m_transport->isActive()) {
            m_transport->close();
        }
        m_transport.reset();
    }
    setConnected(false);
    m_state = 0;
    m_last_connection_attempt = 0;
    m_last_handshake = 0;
    {
        BSX_SCOPED_LOCK lock(m_mtx_received);
        m_received.reset();
    }
    resetAssembler();
    return 0;
}

int Bridge::connect()
{
    m_last_connection_attempt = getTime();

    auto transport =
        makeTransport(m_use_ssl ? "ssl" : "tcp", m_cert_verifier, m_tls_options, m_proxy);
    if (!transport) {
        return 1;
    }
    transport->setAddress(m_host.c_str(), m_port);
    LOGD("Bridge: connecting to %s://%s:%d", m_use_ssl ? "wss" : "ws", m_host.c_str(), m_port);
    if (!transport->connect()) {
        LOGW("Bridge: %s:%d connect failed", m_host.c_str(), m_port);
        return 1;
    }

    unsigned char key[16];
    if (0 != get_strong_random_bytes(key, sizeof(key))) {
        return 1;
    }
    const std::string request = ws::buildUpgradeRequest(m_host, m_port, "/", key);
    if (SendResult::OK != transport->send((const unsigned char *)request.data(), request.size())) {
        return 1;
    }
    const std::string expected = ws::acceptForKey(key);

    // The server answers the upgrade immediately, so the deadline only guards
    // a hung socket.
    resetAssembler();
    std::vector<unsigned char> head;
    uint8_t buffer[4096];
    int rv = 1;
    for (int i = 0; i < 10; ++i) {
        size_t len = sizeof(buffer);
        RecvResult res = transport->tryRecv(buffer, &len, 1000);
        if (res == RecvResult::FAILED) {
            break;
        }
        if (res != RecvResult::OK) {
            continue;
        }
        head.insert(head.end(), buffer, buffer + len);
        size_t consumed{0};
        int cr = ws::checkUpgradeResponse(head.data(), head.size(), consumed, expected);
        if (cr == 1) {
            continue;
        }
        if (cr != 0) {
            break;
        }
        // Anything past the response head is already frames.
        if (head.size() > consumed &&
            0 != m_assembler.feed(head.data() + consumed, head.size() - consumed)) {
            break;
        }
        rv = 0;
        break;
    }
    if (rv != 0) {
        LOGW("Bridge: %s:%d upgrade failed", m_host.c_str(), m_port);
        transport->close();
        return 1;
    }
    {
        BSX_SCOPED_LOCK lock(m_mtx_send);
        m_transport = std::move(transport);
    }
    // A glue that refuses the client can send its close along with the upgrade response
    if (0 != drainAssembler()) {
        setConnected(true);
        setConnected(false);
        return 1;
    }

    m_running = true;
    m_last_received = getTime();
    setConnected(true);
    m_listener_thread = CoopThread(&Bridge::listener, this);
    LOGI("Bridge: connected to %s:%d", m_host.c_str(), m_port);
    return 0;
}

void Bridge::listener()
{
    uint8_t buffer[4096];
    while (m_running) {
        size_t len = sizeof(buffer);
        RecvResult res = m_transport->tryRecv(buffer, &len, 1000);
        if (res == RecvResult::FAILED) {
            LOGW("Bridge: %s connection lost", m_host.c_str());
            break;
        }
        const int64_t now = getTime();
        if (res != RecvResult::OK) {
            if (now - m_last_received > MAX_SILENT_SECONDS) {
                LOGW("Bridge: %s nothing received in %" PRId64 " seconds, reconnecting",
                     m_host.c_str(), now - m_last_received);
                break;
            }
            continue;
        }
        m_last_received = now;
        try {
            if (0 != m_assembler.feed(buffer, len)) {
                LOGW("Bridge: %s bad frame", m_host.c_str());
                break;
            }
            if (0 != drainAssembler()) {
                break;
            }
        } catch (const std::bad_alloc &) {
            LOGE("Bridge: %s out of memory reading a message", m_host.c_str());
            break;
        }
    }
    setConnected(false);
}

int Bridge::drainAssembler()
{
    int opcode;
    std::vector<unsigned char> payload;
    while (m_assembler.next(opcode, payload)) {
        switch (opcode) {
            case ws::Opcodes::BINARY: {
                if (payload.size() < 2) {
                    continue;
                }
                BSX_SCOPED_LOCK lock(m_mtx_received);
                if (m_received.full()) {
                    LOGE("Bridge: receive buffer is full, dropping message");
                    continue;
                }
                m_received.insert().swap(payload);
                break;
            }
            case ws::Opcodes::PING:
                sendFrame(ws::Opcodes::PONG, payload.data(), payload.size());
                break;
            case ws::Opcodes::CLOSE:
                LOGD("Bridge: %s closed the connection", m_host.c_str());
                // Two bytes of status come before the reason
                if (m_on_close && payload.size() > 2) {
                    m_on_close(std::string(payload.begin() + 2, payload.end()));
                }
                return 1;
            default: // TEXT and PONG carry nothing for this protocol
                break;
        }
    }
    return 0;
}

int Bridge::send(const std::vector<unsigned char> &msg)
{
    if (!m_connected) {
        LOGE("Bridge::send: Connection not established.");
        return 1;
    }
    return sendFrame(ws::Opcodes::BINARY, msg.data(), msg.size());
}

int Bridge::sendFrame(int opcode, const unsigned char *payload, size_t len)
{
    BSX_SCOPED_LOCK lock(m_mtx_send);
    if (!m_transport) {
        return 1;
    }
    unsigned char mask[4];
    if (0 != get_strong_random_bytes(mask, sizeof(mask))) {
        return 1;
    }
    std::vector<unsigned char> frame;
    if (0 != ws::buildFrame(frame, opcode, payload, len, mask)) {
        return 1;
    }
    return m_transport->send(frame.data(), frame.size()) == SendResult::OK ? 0 : 1;
}

bool Bridge::maintain(int64_t now)
{
    if (now - m_last_connection_attempt <= 5) {
        return false;
    }
    finalise();
    if (0 != connect()) {
        LOGW("network.connect failed.");
    }
    return true;
}

bool Bridge::hasReceived()
{
    BSX_SCOPED_LOCK lock(m_mtx_received);
    return !m_received.empty();
}

bool Bridge::popReceived(std::vector<unsigned char> &msg)
{
    BSX_SCOPED_LOCK lock(m_mtx_received);
    if (m_received.empty()) {
        return false;
    }
    msg.swap(m_received.pop_front());
    return true;
}

} // namespace bsx
