/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "network/nostr_transport.h"

#include "crypto/util.h"
#include "util/log.h"
#include "util/random.h"
#include "util/str.h"
#include "util/strencodings.h"

#include <mbedtls/base64.h>

namespace bsx {
namespace nostr {

namespace {

constexpr int64_t BACKOFF_MIN_SECONDS{5};
constexpr int64_t BACKOFF_MAX_SECONDS{300};

std::string messageId(const unsigned char *data, size_t len)
{
    unsigned char hash[32];
    if (0 != sha256(hash, data, len)) {
        return "";
    }
    return hex_str(hash, 16);
}

std::string toBase64(const std::vector<unsigned char> &data)
{
    size_t out_len = 0;
    mbedtls_base64_encode(nullptr, 0, &out_len, data.data(), data.size());
    std::string out(out_len, '\0');
    if (0 != mbedtls_base64_encode((unsigned char *)out.data(), out.size(), &out_len, data.data(),
                                   data.size())) {
        return "";
    }
    out.resize(out_len);
    return out;
}

int fromBase64(std::vector<unsigned char> &out, const std::string &text)
{
    size_t out_len = 0;
    mbedtls_base64_decode(nullptr, 0, &out_len, (const unsigned char *)text.data(), text.size());
    out.resize(out_len);
    if (0 != mbedtls_base64_decode(out.data(), out.size(), &out_len,
                                   (const unsigned char *)text.data(), text.size())) {
        return 1;
    }
    out.resize(out_len);
    return 0;
}

bool hasTag(const Event &event, const std::string &name, const std::string &value)
{
    for (const auto &tag : event.tags) {
        if (tag.size() >= 2 && tag[0] == name && tag[1] == value) {
            return true;
        }
    }
    return false;
}

} // namespace

int splitMessage(std::vector<std::vector<unsigned char>> &parts, const unsigned char *data,
                 size_t len, size_t part_size, size_t max_message_size)
{
    if (len == 0 || len > max_message_size || part_size == 0) {
        return 1;
    }
    const size_t count = (len + part_size - 1) / part_size;
    if (count > 255) {
        return 1;
    }
    std::vector<unsigned char> id;
    if (0 != decode_hex(id, messageId(data, len)) || id.size() != 16) {
        return 1;
    }
    parts.clear();
    for (size_t index = 0; index < count; ++index) {
        const size_t start = index * part_size;
        const size_t size = std::min(part_size, len - start);
        std::vector<unsigned char> part{PART_VERSION, (unsigned char)index, (unsigned char)count};
        part.insert(part.end(), id.begin(), id.end());
        part.insert(part.end(), data + start, data + start + size);
        parts.push_back(std::move(part));
    }
    return 0;
}

int PartAssembler::add(const std::vector<unsigned char> &part, int64_t now,
                       std::vector<std::vector<unsigned char>> &complete)
{
    if (part.size() <= PART_HEADER_SIZE || part[0] != PART_VERSION) {
        return 1;
    }
    const size_t index = part[1], count = part[2];
    if (count == 0 || index >= count || part.size() - PART_HEADER_SIZE > m_max_message_size) {
        return 1;
    }
    const std::string id = hex_str(part.data() + 3, 16);
    auto it = m_pending.find(id);
    if (it == m_pending.end()) {
        expire(now);
        while (m_pending.size() >= MAX_PENDING) {
            auto oldest = m_pending.begin();
            for (auto p = m_pending.begin(); p != m_pending.end(); ++p) {
                if (p->second.first_seen < oldest->second.first_seen) {
                    oldest = p;
                }
            }
            m_pending.erase(oldest);
        }
        it = m_pending.emplace(id, Pending{now, std::vector<std::vector<unsigned char>>(count)})
                 .first;
    }
    Pending &pending = it->second;
    if (pending.chunks.size() != count) {
        m_pending.erase(it);
        return 1;
    }
    if (!pending.chunks[index].empty()) {
        return 0;
    }
    const size_t size = part.size() - PART_HEADER_SIZE;
    if (pending.bytes + size > m_max_message_size) {
        m_pending.erase(it);
        return 1;
    }
    pending.chunks[index].assign(part.begin() + PART_HEADER_SIZE, part.end());
    pending.bytes += size;
    if (++pending.received < count) {
        return 0;
    }
    std::vector<unsigned char> message;
    message.reserve(pending.bytes);
    for (const auto &chunk : pending.chunks) {
        message.insert(message.end(), chunk.begin(), chunk.end());
    }
    m_pending.erase(it);
    if (messageId(message.data(), message.size()) != id) {
        return 1;
    }
    complete.push_back(std::move(message));
    return 0;
}

void PartAssembler::expire(int64_t now)
{
    for (auto it = m_pending.begin(); it != m_pending.end();) {
        it = now - it->second.first_seen > m_timeout_seconds ? m_pending.erase(it) : std::next(it);
    }
}

int NostrTransport::configure(const TransportOptions &options)
{
    if (m_running || options.relays.empty() || options.seckey.size() != 32 ||
        options.peer_pubkey.size() != 64 || options.part_size == 0 ||
        options.part_size > options.max_message_size) {
        return 1;
    }
    std::string pubkey;
    if (0 != xonlyPubkey(pubkey, m_ctx, options.seckey.data())) {
        return 1;
    }
    m_options = options;
    m_pubkey = pubkey;
    BSX_SCOPED_LOCK lock(m_mtx_received);
    m_assembler = PartAssembler();
    m_assembler.m_max_message_size = options.max_message_size;
    m_assembler.m_timeout_seconds = options.part_timeout_seconds;
    return 0;
}

nlohmann::json NostrTransport::filters(int64_t now) const
{
    return nlohmann::json::array({{{"kinds", nlohmann::json::array({EVENT_KIND})},
                                   {"authors", nlohmann::json::array({m_options.peer_pubkey})},
                                   {"#p", nlohmann::json::array({m_pubkey})},
                                   {"since", now - m_options.ttl_seconds}},
                                  {{"kinds", nlohmann::json::array({POW_INFO_KIND})},
                                   {"authors", nlohmann::json::array({m_options.peer_pubkey})},
                                   {"#d", nlohmann::json::array({POW_INFO_TAG})}}});
}

int NostrTransport::connect()
{
    if (m_running || m_pubkey.empty()) {
        return 1;
    }
    m_relays.clear();
    for (const std::string &url : m_options.relays) {
        auto relay = std::make_unique<Relay>(url, m_time);
        relay->m_tls_options = m_options.tls_options;
        std::string host, path, str_error;
        uint16_t port{0};
        bool use_ssl{false};
        if (0 != parseRelayUrl(url, host, port, path, use_ssl, str_error) ||
            (use_ssl && m_options.prepare_tls &&
             0 != m_options.prepare_tls(host, port, relay->m_tls_options))) {
            LOGW("Nostr relay %s left out: %s", url.c_str(),
                 str_error.empty() ? "no trust anchors" : str_error.c_str());
            continue;
        }
        relay->setProxy(m_options.proxy);
        relay->setCertVerifier(m_options.cert_verifier);
        m_relays.push_back(std::move(relay));
    }
    if (m_relays.empty()) {
        return 1;
    }
    m_running = true;
    for (size_t i = 0; i < m_relays.size(); ++i) {
        m_threads.emplace_back(&NostrTransport::supervise, this, i);
    }
    return 0;
}

bool NostrTransport::maintain(int64_t now)
{
    if (m_running) {
        // Every relay lost: the glue gets a fresh handshake, as after a websocket reconnect
        m_state = 0;
        m_last_handshake = 0;
        return false;
    }
    if (now - m_last_connect_attempt <= 5) {
        return false;
    }
    m_last_connect_attempt = now;
    if (0 != connect()) {
        LOGW("NostrTransport: no relay could be used.");
    }
    return true;
}

void NostrTransport::joinMiner()
{
    if (m_miner.joinable()) {
        m_miner.join();
    }
}

int NostrTransport::finalise()
{
    m_running = false;
    joinMiner();
    for (auto &thread : m_threads) {
        if (thread.joinable()) {
            thread.join();
        }
    }
    m_threads.clear();
    for (auto &relay : m_relays) {
        relay->finalise();
    }
    m_relays.clear();
    updateConnected();
    m_state = 0;
    m_last_handshake = 0;
    BSX_SCOPED_LOCK lock(m_mtx_received);
    m_received.clear();
    return 0;
}

void NostrTransport::supervise(size_t index)
{
    Relay &relay = *m_relays[index];
    int64_t backoff = BACKOFF_MIN_SECONDS;
    int64_t next_attempt = 0;
    while (m_running) {
        const int64_t now = getTime();
        if (!relay.isConnected() && now >= next_attempt) {
            // since moves with each attempt, so a reconnect doesn't fetch the whole ttl again
            relay.subscribe("mbsx", filters(now));
            if (0 == relay.connect()) {
                backoff = BACKOFF_MIN_SECONDS;
            } else {
                next_attempt = now + backoff;
                backoff = std::min(backoff * 2, BACKOFF_MAX_SECONDS);
            }
        }
        updateConnected();
        coopPause(200);
    }
}

void NostrTransport::updateConnected()
{
    BSX_SCOPED_LOCK lock(m_mtx_state);
    bool connected = false;
    if (m_running) {
        for (const auto &relay : m_relays) {
            connected = connected || relay->isConnected();
        }
    }
    if (m_connected.exchange(connected) != connected && m_on_state) {
        m_on_state(connected);
    }
}

int NostrTransport::partEvents(std::vector<Event> &events, const std::vector<unsigned char> &msg,
                               int64_t now) const
{
    std::vector<std::vector<unsigned char>> parts;
    if (0 != splitMessage(parts, msg.data(), msg.size(), m_options.part_size,
                          m_options.max_message_size)) {
        return 1;
    }
    for (const auto &part : parts) {
        Event event;
        event.pubkey = m_pubkey;
        event.created_at = now;
        event.kind = EVENT_KIND;
        event.tags = {{"p", m_options.peer_pubkey},
                      {"t", GLUE_TAG},
                      {"expiration", std::to_string(now + m_options.ttl_seconds)}};
        event.content = toBase64(part);
        if (event.content.empty()) {
            return 1;
        }
        events.push_back(std::move(event));
    }
    return 0;
}

int NostrTransport::publishSigned(std::vector<Event> &events)
{
    size_t published = 0;
    for (auto &event : events) {
        unsigned char aux[32];
        if (0 != get_strong_random_bytes(aux, sizeof(aux)) ||
            0 != sign(event, m_ctx, m_options.seckey.data(), aux)) {
            return 1;
        }
        bool any = false;
        for (auto &relay : m_relays) {
            any = (relay->isConnected() && 0 == relay->publish(event)) || any;
        }
        published += any;
    }
    return published == events.size() ? 0 : 1;
}

int NostrTransport::send(const std::vector<unsigned char> &msg)
{
    if (!m_connected) {
        LOGE("NostrTransport::send: no relay connected.");
        return 1;
    }
    std::vector<Event> events;
    if (0 != partEvents(events, msg, getTime())) {
        return 1;
    }
    return publishSigned(events);
}

int NostrTransport::sendHandshake(const std::vector<unsigned char> &msg)
{
    const int bits = m_required_pow;
    if (bits == 0) {
        return send(msg);
    }
    if (bits > MAX_REQUIRED_POW_BITS) {
        LOGD("NostrTransport: no handshake, the glue asks for %d bits of work", bits);
        return 1;
    }
    if (!m_connected) {
        LOGE("NostrTransport::sendHandshake: no relay connected.");
        return 1;
    }
    // The handshake being mined goes out when found; a newer one would restart the search
    if (m_mining.exchange(true)) {
        return 0;
    }
    std::vector<Event> events;
    if (0 != partEvents(events, msg, getTime())) {
        m_mining = false;
        return 1;
    }
    joinMiner();
    m_miner = CoopThread([this, events = std::move(events), bits]() mutable {
        bool mined = true;
        for (auto &event : events) {
            if (0 != minePow(event, bits, m_running)) {
                mined = false;
                break;
            }
        }
        if (mined && 0 != publishSigned(events)) {
            LOGE("NostrTransport: the mined handshake reached no relay");
        }
        m_mining = false;
    });
    return 0;
}

void NostrTransport::notePowInfo(const Event &event)
{
    if (event.pubkey != m_options.peer_pubkey || !hasTag(event, "d", POW_INFO_TAG) ||
        event.created_at <= m_pow_info_created_at || !verify(event, m_ctx)) {
        return;
    }
    int bits = -1;
    for (const auto &tag : event.tags) {
        if (tag.size() < 2 || tag[0] != "pow") {
            continue;
        }
        if (const auto value = ToIntegral<uint16_t>(tag[1])) {
            bits = *value;
            break;
        }
    }
    if (bits < 0 || bits > 256) {
        return;
    }
    m_pow_info_created_at = event.created_at;
    if (bits != m_required_pow) {
        if (bits > MAX_REQUIRED_POW_BITS) {
            LOGE("NostrTransport: the glue asks new apps for %d bits of work, more than %d: no "
                 "handshake",
                 bits, MAX_REQUIRED_POW_BITS);
        } else {
            LOGI("NostrTransport: the glue asks new apps for %d bits of work", bits);
        }
    }
    m_required_pow = bits;
}

bool NostrTransport::accept(const Event &event) const
{
    return event.kind == EVENT_KIND && event.pubkey == m_options.peer_pubkey &&
           hasTag(event, "p", m_pubkey) && hasTag(event, "t", GLUE_TAG) && verify(event, m_ctx);
}

void NostrTransport::drain()
{
    const int64_t now = getTime();
    for (auto &relay : m_relays) {
        std::string sub_id;
        Event event;
        while (relay->popEvent(sub_id, event)) {
            if (m_seen.count(event.id)) {
                continue;
            }
            if (event.kind == POW_INFO_KIND) {
                notePowInfo(event);
                continue;
            }
            if (!accept(event)) {
                continue;
            }
            m_seen.insert(event.id);
            m_seen_order.push_back(event.id);
            while (m_seen_order.size() > MAX_SEEN_IDS) {
                m_seen.erase(m_seen_order.front());
                m_seen_order.pop_front();
            }
            std::vector<unsigned char> part;
            std::vector<std::vector<unsigned char>> complete;
            if (0 != fromBase64(part, event.content) || 0 != m_assembler.add(part, now, complete)) {
                LOGD("NostrTransport: refused a part from %s", relay->url().c_str());
                continue;
            }
            for (auto &message : complete) {
                if (m_received.size() >= MAX_RECEIVED) {
                    LOGE("NostrTransport: receive buffer is full, dropping a message");
                    continue;
                }
                m_received.push_back(std::move(message));
            }
        }
        OkResult ok;
        while (relay->popOk(ok)) {
            if (!ok.accepted) {
                LOGW("Nostr relay %s refused %s: %s", relay->url().c_str(), ok.event_id.c_str(),
                     ok.message.substr(0, 200).c_str());
            }
        }
    }
    m_assembler.expire(now);
}

bool NostrTransport::hasReceived()
{
    BSX_SCOPED_LOCK lock(m_mtx_received);
    drain();
    return !m_received.empty();
}

bool NostrTransport::popReceived(std::vector<unsigned char> &msg)
{
    BSX_SCOPED_LOCK lock(m_mtx_received);
    drain();
    if (m_received.empty()) {
        return false;
    }
    msg = std::move(m_received.front());
    m_received.pop_front();
    return true;
}

} // namespace nostr
} // namespace bsx
