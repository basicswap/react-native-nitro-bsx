/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

// RFC 6455, the client half only: this side never accepts connections.
namespace bsx {
namespace ws {

namespace Opcodes {
enum Opcodes : uint8_t {
    CONTINUATION = 0x0,
    TEXT = 0x1,
    BINARY = 0x2,
    CLOSE = 0x8,
    PING = 0x9,
    PONG = 0xA,
};
}

// key is the 16 byte nonce; the caller supplies it so a test can pin it.
std::string buildUpgradeRequest(const std::string &host, int port, const std::string &path,
                                const unsigned char *key);
// The Sec-WebSocket-Accept value the server must echo for key.
std::string acceptForKey(const unsigned char *key);
// 0 = upgraded and consumed set to the head's length, 1 = need more data,
// -1 = refused or malformed.  Bytes past consumed are the first frames.
int checkUpgradeResponse(const unsigned char *data, size_t len, size_t &consumed,
                         const std::string &expected_accept);

// A single unfragmented frame.  Client frames are always masked; mask is 4
// bytes from the caller.  Returns 0, or 1 for an unsendable frame.
int buildFrame(std::vector<unsigned char> &out, int opcode, const unsigned char *payload,
               size_t payload_len, const unsigned char *mask);

// One frame from the front of data: returns bytes consumed, 0 when more data
// is needed, -1 on a protocol error.  payload is appended, unmasked.  A frame
// declaring more than max_payload is refused from its header alone.
int parseFrame(const unsigned char *data, size_t len, int &opcode, bool &fin,
               std::vector<unsigned char> &payload, uint64_t max_payload = UINT64_MAX);

// Reassembles fragmented messages; control frames pass through in arrival
// order, which can be between a message's fragments.
class MessageAssembler {
  public:
    // Consumes bytes as they arrive.  Returns 0, or 1 on a protocol error or
    // an oversized message, after which the connection is unusable.
    int feed(const unsigned char *data, size_t len);
    // Pops the next complete message; false when none is ready.
    bool next(int &opcode, std::vector<unsigned char> &payload);

    size_t m_max_message_size{16 * 1048576};

  private:
    std::vector<unsigned char> m_buffer;
    std::vector<unsigned char> m_fragments;
    int m_fragment_opcode{-1};
    std::vector<std::pair<int, std::vector<unsigned char>>> m_ready;
};

} // namespace ws
} // namespace bsx
