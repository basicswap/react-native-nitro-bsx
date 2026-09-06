/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "websocket.h"

#include "util/str.h"
#include "util/tinyformat.h"

#include <mbedtls/base64.h>
#include <psa/crypto.h>

#include <algorithm>
#include <cstring>

namespace bsx {
namespace ws {

static const char *WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
// Refused before the length can overflow the int consumed-bytes return.
static const size_t MAX_FRAME_PAYLOAD = 256 * 1048576;
static const size_t MAX_HEAD_SIZE = 8192;

static std::string base64(const unsigned char *data, size_t len)
{
    unsigned char out[128];
    size_t out_len{0};
    if (0 != mbedtls_base64_encode(out, sizeof(out), &out_len, data, len)) {
        return "";
    }
    return std::string((const char *)out, out_len);
}

std::string buildUpgradeRequest(const std::string &host, int port, const std::string &path,
                                const unsigned char *key)
{
    return strprintf("GET %s HTTP/1.1\r\n"
                     "Host: %s:%d\r\n"
                     "Upgrade: websocket\r\n"
                     "Connection: Upgrade\r\n"
                     "Sec-WebSocket-Key: %s\r\n"
                     "Sec-WebSocket-Version: 13\r\n"
                     "\r\n",
                     path.empty() ? "/" : path.c_str(), host.c_str(), port,
                     base64(key, 16).c_str());
}

std::string acceptForKey(const unsigned char *key)
{
    const std::string seed = base64(key, 16) + WS_GUID;
    unsigned char digest[20];
    size_t hashed = 0;
    // The bridge reaches here over plain tcp too, which sets up no tls and so
    // has initialised nothing.
    if (PSA_SUCCESS != psa_crypto_init() ||
        PSA_SUCCESS != psa_hash_compute(PSA_ALG_SHA_1, (const unsigned char *)seed.data(),
                                        seed.size(), digest, sizeof(digest), &hashed)) {
        return "";
    }
    return base64(digest, sizeof(digest));
}

int checkUpgradeResponse(const unsigned char *data, size_t len, size_t &consumed,
                         const std::string &expected_accept)
{
    const std::string head((const char *)data, std::min(len, MAX_HEAD_SIZE));
    const size_t end = head.find("\r\n\r\n");
    if (end == std::string::npos) {
        return len >= MAX_HEAD_SIZE ? -1 : 1;
    }
    consumed = end + 4;

    if (head.compare(0, 5, "HTTP/") != 0) {
        return -1;
    }
    const size_t space = head.find(' ');
    if (space == std::string::npos || head.compare(space, 4, " 101") != 0 ||
        (head[space + 4] != ' ' && head[space + 4] != '\r')) {
        return -1;
    }

    // Header names are case-insensitive; the accept value is not.
    const std::string lower = to_lower(head.substr(0, end));
    const std::string name = "\r\nsec-websocket-accept:";
    const size_t at = lower.find(name);
    if (at == std::string::npos) {
        return -1;
    }
    size_t vs = at + name.size();
    while (vs < end && head[vs] == ' ') {
        vs++;
    }
    size_t ve = std::min(head.find("\r\n", vs), end);
    if (head.substr(vs, ve - vs) != expected_accept) {
        return -1;
    }
    return 0;
}

int buildFrame(std::vector<unsigned char> &out, int opcode, const unsigned char *payload,
               size_t payload_len, const unsigned char *mask)
{
    if (opcode >= Opcodes::CLOSE && payload_len > 125) {
        return 1;
    }
    out.clear();
    out.reserve(14 + payload_len);
    out.push_back(0x80 | (unsigned char)opcode);
    if (payload_len <= 125) {
        out.push_back(0x80 | (unsigned char)payload_len);
    } else if (payload_len <= 0xFFFF) {
        out.push_back(0x80 | 126);
        out.push_back((payload_len >> 8) & 0xFF);
        out.push_back(payload_len & 0xFF);
    } else {
        out.push_back(0x80 | 127);
        for (int i = 7; i >= 0; --i) {
            out.push_back(((uint64_t)payload_len >> (i * 8)) & 0xFF);
        }
    }
    out.insert(out.end(), mask, mask + 4);
    for (size_t i = 0; i < payload_len; ++i) {
        out.push_back(payload[i] ^ mask[i % 4]);
    }
    return 0;
}

int parseFrame(const unsigned char *data, size_t len, int &opcode, bool &fin,
               std::vector<unsigned char> &payload, uint64_t max_payload)
{
    if (len < 2) {
        return 0;
    }
    // No extensions are negotiated, so RSV bits must be clear.
    if (data[0] & 0x70) {
        return -1;
    }
    opcode = data[0] & 0x0F;
    fin = (data[0] & 0x80) != 0;
    const bool masked = (data[1] & 0x80) != 0;
    uint64_t payload_len = data[1] & 0x7F;
    size_t o = 2;
    if (payload_len == 126) {
        if (len < o + 2) {
            return 0;
        }
        payload_len = ((uint64_t)data[o] << 8) | data[o + 1];
        o += 2;
    } else if (payload_len == 127) {
        if (len < o + 8) {
            return 0;
        }
        payload_len = 0;
        for (int i = 0; i < 8; ++i) {
            payload_len = (payload_len << 8) | data[o + i];
        }
        o += 8;
    }
    if (payload_len > MAX_FRAME_PAYLOAD || payload_len > max_payload) {
        return -1;
    }
    if (opcode >= Opcodes::CLOSE && (!fin || payload_len > 125)) {
        return -1;
    }
    const unsigned char *mask = nullptr;
    if (masked) {
        if (len < o + 4) {
            return 0;
        }
        mask = data + o;
        o += 4;
    }
    if (len - o < payload_len) {
        return 0;
    }
    payload.reserve(payload.size() + payload_len);
    for (size_t i = 0; i < payload_len; ++i) {
        payload.push_back(masked ? data[o + i] ^ mask[i % 4] : data[o + i]);
    }
    return (int)(o + payload_len);
}

int MessageAssembler::feed(const unsigned char *data, size_t len)
{
    m_buffer.insert(m_buffer.end(), data, data + len);

    size_t o = 0;
    int rv = 0;
    while (o < m_buffer.size()) {
        int opcode;
        bool fin;
        std::vector<unsigned char> payload;
        const uint64_t max_payload = (m_buffer[o] & 0x0F) == Opcodes::CONTINUATION
                                         ? m_max_message_size - m_fragments.size()
                                         : m_max_message_size;
        int consumed =
            parseFrame(m_buffer.data() + o, m_buffer.size() - o, opcode, fin, payload, max_payload);
        if (consumed == 0) {
            break;
        }
        if (consumed < 0) {
            rv = 1;
            break;
        }
        o += consumed;

        if (opcode >= Opcodes::CLOSE) {
            m_ready.emplace_back(opcode, std::move(payload));
            continue;
        }
        if (opcode == Opcodes::CONTINUATION) {
            if (m_fragment_opcode < 0) {
                rv = 1;
                break;
            }
            m_fragments.insert(m_fragments.end(), payload.begin(), payload.end());
            if (fin) {
                m_ready.emplace_back(m_fragment_opcode, std::move(m_fragments));
                m_fragments.clear();
                m_fragment_opcode = -1;
            }
            continue;
        }
        // A new data frame while a message is open would interleave two
        // messages, which the protocol forbids.
        if (m_fragment_opcode >= 0) {
            rv = 1;
            break;
        }
        if (fin) {
            m_ready.emplace_back(opcode, std::move(payload));
        } else {
            m_fragment_opcode = opcode;
            m_fragments = std::move(payload);
        }
    }
    m_buffer.erase(m_buffer.begin(), m_buffer.begin() + o);
    return rv;
}

bool MessageAssembler::next(int &opcode, std::vector<unsigned char> &payload)
{
    if (m_ready.empty()) {
        return false;
    }
    opcode = m_ready.front().first;
    payload = std::move(m_ready.front().second);
    m_ready.erase(m_ready.begin());
    return true;
}

} // namespace ws
} // namespace bsx
