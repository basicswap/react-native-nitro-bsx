/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "network/nostr_relay.h"

#include "network/url.h"
#include "util/log.h"
#include "util/random.h"

#include <cinttypes>

namespace bsx {
namespace nostr {

int parseRelayUrl(const std::string &url, std::string &host, uint16_t &port, std::string &path,
                  bool &use_ssl, std::string &str_error)
{
    std::string with_port = url;
    const size_t scheme_end = url.find("://");
    if (scheme_end == std::string::npos) {
        str_error = "no scheme";
        return 1;
    }
    const std::string scheme = url.substr(0, scheme_end);
    if (scheme != "wss" && scheme != "ws") {
        str_error = "not a ws:// or wss:// url";
        return 1;
    }
    const size_t authority_start = scheme_end + 3;
    size_t authority_end = url.find('/', authority_start);
    if (authority_end == std::string::npos) {
        authority_end = url.size();
    }
    const std::string authority = url.substr(authority_start, authority_end - authority_start);
    const size_t bracket = authority.rfind(']');
    const size_t colon = authority.rfind(':');
    if (colon == std::string::npos || (bracket != std::string::npos && colon < bracket)) {
        with_port.insert(authority_end, scheme == "wss" ? ":443" : ":80");
    }
    Url parsed;
    if (0 != parseUrl(with_port, parsed, str_error)) {
        return 1;
    }
    host = parsed.host;
    port = parsed.port;
    path = parsed.path.empty() ? "/" : parsed.path;
    use_ssl = scheme == "wss";
    return 0;
}

int Relay::finalise()
{
    m_running = false;
    if (m_listener_thread.joinable()) {
        if (m_transport) {
            m_transport->interrupt();
        }
        m_listener_thread.join();
    }
    {
        BSX_SCOPED_LOCK lock(m_mtx_send);
        if (m_transport && m_transport->isActive()) {
            m_transport->close();
        }
        m_transport.reset();
    }
    m_connected = false;
    return 0;
}

int Relay::connect()
{
    finalise();
    std::string host, path, str_error;
    uint16_t port{0};
    bool use_ssl{false};
    if (0 != parseRelayUrl(m_url, host, port, path, use_ssl, str_error)) {
        LOGW("Nostr relay %s: %s", m_url.c_str(), str_error.c_str());
        return 1;
    }
    auto transport =
        makeTransport(use_ssl ? "ssl" : "tcp", m_cert_verifier, m_tls_options, m_proxy);
    if (!transport) {
        return 1;
    }
    transport->setAddress(host.c_str(), port);
    if (!transport->connect()) {
        LOGW("Nostr relay %s: connect failed", m_url.c_str());
        return 1;
    }
    unsigned char key[16];
    if (0 != get_strong_random_bytes(key, sizeof(key))) {
        return 1;
    }
    const std::string request = ws::buildUpgradeRequest(host, port, path, key);
    if (SendResult::OK != transport->send((const unsigned char *)request.data(), request.size())) {
        transport->close();
        return 1;
    }
    const std::string expected = ws::acceptForKey(key);
    m_assembler = ws::MessageAssembler();
    m_assembler.m_max_message_size = MAX_MESSAGE_SIZE;
    std::vector<unsigned char> head;
    uint8_t buffer[4096];
    int rv = 1;
    for (int i = 0; i < 10; ++i) {
        size_t len = sizeof(buffer);
        const RecvResult res = transport->tryRecv(buffer, &len, 1000);
        if (res == RecvResult::FAILED) {
            break;
        }
        if (res != RecvResult::OK) {
            continue;
        }
        head.insert(head.end(), buffer, buffer + len);
        if (head.size() > 16384) {
            break;
        }
        size_t consumed{0};
        const int cr = ws::checkUpgradeResponse(head.data(), head.size(), consumed, expected);
        if (cr == 1) {
            continue;
        }
        if (cr == 0 && (head.size() == consumed ||
                        0 == m_assembler.feed(head.data() + consumed, head.size() - consumed))) {
            rv = 0;
        }
        break;
    }
    if (rv != 0) {
        LOGW("Nostr relay %s: upgrade failed", m_url.c_str());
        transport->close();
        return 1;
    }
    {
        BSX_SCOPED_LOCK lock(m_mtx_send);
        m_transport = std::move(transport);
    }
    m_running = true;
    m_connected = true;
    if (0 != drainAssembler()) {
        finalise();
        return 1;
    }
    std::map<std::string, nlohmann::json> subscriptions;
    {
        BSX_SCOPED_LOCK lock(m_mtx_subscriptions);
        subscriptions = m_subscriptions;
    }
    for (const auto &[sub_id, filters] : subscriptions) {
        nlohmann::json req = nlohmann::json::array({"REQ", sub_id});
        for (const auto &filter : filters) {
            req.push_back(filter);
        }
        if (0 != sendText(req.dump())) {
            finalise();
            return 1;
        }
    }
    m_last_received = getTime();
    m_ping_sent = 0;
    m_listener_thread = CoopThread(&Relay::listener, this);
    LOGI("Nostr relay %s: connected", m_url.c_str());
    return 0;
}

void Relay::listener()
{
    uint8_t buffer[4096];
    while (m_running) {
        size_t len = sizeof(buffer);
        const RecvResult res = m_transport->tryRecv(buffer, &len, 1000);
        if (res == RecvResult::FAILED) {
            if (m_running) {
                LOGW("Nostr relay %s: connection lost", m_url.c_str());
            }
            break;
        }
        const int64_t now = getTime();
        if (res != RecvResult::OK) {
            if (m_ping_sent == 0 && now - m_last_received > PING_SILENT_SECONDS) {
                sendFrame(ws::Opcodes::PING, nullptr, 0);
                m_ping_sent = now;
            } else if (m_ping_sent != 0 && now - m_ping_sent > PING_TIMEOUT_SECONDS) {
                LOGW("Nostr relay %s: ping unanswered in %" PRId64 " seconds, reconnecting",
                     m_url.c_str(), now - m_ping_sent);
                break;
            }
            continue;
        }
        m_last_received = now;
        m_ping_sent = 0;
        try {
            if (0 != m_assembler.feed(buffer, len)) {
                LOGW("Nostr relay %s: bad frame", m_url.c_str());
                break;
            }
            if (0 != drainAssembler()) {
                break;
            }
        } catch (const std::bad_alloc &) {
            LOGE("Nostr relay %s: out of memory reading a message", m_url.c_str());
            break;
        }
    }
    m_connected = false;
}

int Relay::drainAssembler()
{
    int opcode;
    std::vector<unsigned char> payload;
    while (m_assembler.next(opcode, payload)) {
        switch (opcode) {
            case ws::Opcodes::TEXT:
                handleText(payload);
                break;
            case ws::Opcodes::PING:
                sendFrame(ws::Opcodes::PONG, payload.data(), payload.size());
                break;
            case ws::Opcodes::CLOSE:
                LOGD("Nostr relay %s closed the connection", m_url.c_str());
                return 1;
            default:
                break;
        }
    }
    return 0;
}

int Relay::handleText(const std::vector<unsigned char> &payload)
{
    const nlohmann::json j = nlohmann::json::parse(payload.begin(), payload.end(), nullptr, false);
    if (j.is_discarded() || !j.is_array() || j.empty() || !j[0].is_string()) {
        LOGD("Nostr relay %s: unreadable message", m_url.c_str());
        return 1;
    }
    const std::string type = j[0].get<std::string>();
    if (type == "EVENT") {
        if (j.size() != 3 || !j[1].is_string()) {
            return 1;
        }
        Event event;
        std::string str_error;
        if (0 != fromJson(event, j[2], str_error)) {
            LOGD("Nostr relay %s: %s", m_url.c_str(), str_error.c_str());
            return 1;
        }
        BSX_SCOPED_LOCK lock(m_mtx_received);
        if (m_events.size() >= MAX_QUEUED_EVENTS) {
            LOGW("Nostr relay %s: event queue full, dropping an event", m_url.c_str());
            return 1;
        }
        m_events.emplace_back(j[1].get<std::string>(), std::move(event));
        return 0;
    }
    if (type == "OK") {
        if (j.size() < 3 || !j[1].is_string() || !j[2].is_boolean()) {
            return 1;
        }
        OkResult ok{j[1].get<std::string>(), j[2].get<bool>(),
                    j.size() > 3 && j[3].is_string() ? j[3].get<std::string>() : ""};
        BSX_SCOPED_LOCK lock(m_mtx_received);
        if (m_oks.size() >= MAX_QUEUED_OKS) {
            m_oks.pop_front();
        }
        m_oks.push_back(std::move(ok));
        return 0;
    }
    if (type == "CLOSED" || type == "NOTICE") {
        const nlohmann::json &text = j.back();
        LOGW("Nostr relay %s: %s %s", m_url.c_str(), type.c_str(),
             text.is_string() ? text.get<std::string>().substr(0, 200).c_str() : "");
        return 0;
    }
    return 0; // EOSE, AUTH and anything newer carry nothing this client acts on
}

int Relay::subscribe(const std::string &sub_id, const nlohmann::json &filters)
{
    if (!filters.is_array()) {
        return 1;
    }
    {
        BSX_SCOPED_LOCK lock(m_mtx_subscriptions);
        m_subscriptions[sub_id] = filters;
    }
    if (!m_connected) {
        return 0;
    }
    nlohmann::json req = nlohmann::json::array({"REQ", sub_id});
    for (const auto &filter : filters) {
        req.push_back(filter);
    }
    return sendText(req.dump());
}

int Relay::unsubscribe(const std::string &sub_id)
{
    {
        BSX_SCOPED_LOCK lock(m_mtx_subscriptions);
        m_subscriptions.erase(sub_id);
    }
    if (!m_connected) {
        return 0;
    }
    return sendText(nlohmann::json::array({"CLOSE", sub_id}).dump());
}

int Relay::publish(const Event &event)
{
    if (!m_connected) {
        return 1;
    }
    return sendText(nlohmann::json::array({"EVENT", toJson(event)}).dump());
}

bool Relay::popEvent(std::string &sub_id, Event &event)
{
    BSX_SCOPED_LOCK lock(m_mtx_received);
    if (m_events.empty()) {
        return false;
    }
    sub_id = std::move(m_events.front().first);
    event = std::move(m_events.front().second);
    m_events.pop_front();
    return true;
}

bool Relay::popOk(OkResult &ok)
{
    BSX_SCOPED_LOCK lock(m_mtx_received);
    if (m_oks.empty()) {
        return false;
    }
    ok = std::move(m_oks.front());
    m_oks.pop_front();
    return true;
}

int Relay::sendText(const std::string &text)
{
    return sendFrame(ws::Opcodes::TEXT, (const unsigned char *)text.data(), text.size());
}

int Relay::sendFrame(int opcode, const unsigned char *payload, size_t len)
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

} // namespace nostr
} // namespace bsx
