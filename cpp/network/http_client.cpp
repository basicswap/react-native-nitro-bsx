/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "network/http_client.h"

#include "util/str.h"

#include <algorithm>
#include <chrono>

namespace bsx {

namespace {

constexpr size_t MAX_HEADER_BYTES = 64 * 1024;

std::string trim(const std::string &str)
{
    const size_t begin = str.find_first_not_of(" \t");
    if (begin == std::string::npos) {
        return "";
    }
    return str.substr(begin, str.find_last_not_of(" \t") - begin + 1);
}

bool parseSize(const std::string &str, int base, size_t &out)
{
    if (str.empty()) {
        return false;
    }
    size_t value = 0;
    for (const char c : str) {
        int digit;
        if (c >= '0' && c <= '9') {
            digit = c - '0';
        } else if (base == 16 && c >= 'a' && c <= 'f') {
            digit = c - 'a' + 10;
        } else if (base == 16 && c >= 'A' && c <= 'F') {
            digit = c - 'A' + 10;
        } else {
            return false;
        }
        if (value > (SIZE_MAX - digit) / base) {
            return false;
        }
        value = value * base + digit;
    }
    out = value;
    return true;
}

class Reader {
  public:
    Reader(Transport &transport, int timeout_millis, std::string &str_error,
           const std::function<bool()> &cancelled)
        : m_transport(transport), m_str_error(str_error), m_cancelled(cancelled),
          m_deadline(std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_millis))
    {
    }

    bool fill(size_t size)
    {
        unsigned char buffer[16384];
        while (m_in.size() < size) {
            const auto now = std::chrono::steady_clock::now();
            if (now >= m_deadline) {
                m_str_error = "timed out";
                return false;
            }
            if (m_cancelled && m_cancelled()) {
                m_str_error = "cancelled";
                return false;
            }
            int wait = (int)std::chrono::duration_cast<std::chrono::milliseconds>(m_deadline - now)
                           .count();
            if (m_cancelled) {
                wait = std::min(wait, CANCEL_POLL_MILLIS);
            }
            size_t len = sizeof(buffer);
            const RecvResult rv = m_transport.tryRecv(buffer, &len, wait > 0 ? wait : 1);
            if (rv == RecvResult::FAILED) {
                m_str_error = "connection closed";
                return false;
            }
            if (rv == RecvResult::OK) {
                m_in.append((const char *)buffer, len);
            }
        }
        return true;
    }

    // Up to and past the next delimiter, which must start before limit.
    bool readUntil(std::string &out, const std::string &delimiter, size_t limit)
    {
        size_t found;
        while ((found = m_in.find(delimiter, m_pos)) == std::string::npos) {
            if (m_in.size() - m_pos > limit) {
                m_str_error = "line too long";
                return false;
            }
            if (!fill(m_in.size() + 1)) {
                return false;
            }
        }
        if (found - m_pos > limit) {
            m_str_error = "line too long";
            return false;
        }
        out = m_in.substr(m_pos, found - m_pos);
        m_pos = found + delimiter.size();
        return true;
    }

    bool read(std::string &out, size_t size)
    {
        if (!fill(m_pos + size)) {
            return false;
        }
        out.append(m_in, m_pos, size);
        m_pos += size;
        return true;
    }

    // As read, but hands over the buffer itself: a body may be tens of MB, too large to copy
    bool take(std::string &out, size_t size)
    {
        m_in.reserve(m_pos + size);
        if (!fill(m_pos + size)) {
            return false;
        }
        std::string rest = m_in.substr(m_pos + size);
        m_in.resize(m_pos + size);
        m_in.erase(0, m_pos);
        out = std::move(m_in);
        m_in = std::move(rest);
        m_pos = 0;
        return true;
    }

    bool drained() const { return m_pos == m_in.size(); }

  private:
    static constexpr int CANCEL_POLL_MILLIS = 200;
    Transport &m_transport;
    std::string &m_str_error;
    const std::function<bool()> &m_cancelled;
    std::chrono::steady_clock::time_point m_deadline;
    std::string m_in;
    size_t m_pos{0};
};

} // namespace

int httpRequest(HttpResponse &response, Transport &transport, const std::string &method,
                const std::string &host, const std::string &path, const std::string &body,
                int timeout_millis, size_t max_body, std::string &str_error,
                const std::function<bool()> &cancelled, const std::string &extra_headers)
{
    response = HttpResponse();
    std::string request = method + " " + path + " HTTP/1.1\r\n";
    request += "Host: " + host + "\r\n";
    request += "Content-Type: application/json\r\n";
    request += "Accept: application/json\r\n";
    request += "Content-Length: " + std::to_string(body.size()) + "\r\n";
    request += extra_headers;
    request += "Connection: keep-alive\r\n\r\n";
    request += body;
    if (transport.send((const unsigned char *)request.data(), request.size()) != SendResult::OK) {
        str_error = "send failed";
        return 1;
    }

    Reader reader(transport, timeout_millis, str_error, cancelled);
    std::string header_block;
    if (!reader.readUntil(header_block, "\r\n\r\n", MAX_HEADER_BYTES)) {
        return 1;
    }
    const size_t status_end = header_block.find("\r\n");
    const std::string status_line = header_block.substr(0, status_end);
    if (status_line.compare(0, 7, "HTTP/1.") != 0 || status_line.size() < 12 ||
        status_line[8] != ' ') {
        str_error = "malformed status line";
        return 1;
    }
    size_t status = 0;
    if (!parseSize(status_line.substr(9, 3), 10, status) || status < 100 || status > 599) {
        str_error = "malformed status code";
        return 1;
    }
    response.status = (int)status;
    response.keep_alive = status_line[7] == '1';

    size_t line_start = status_end == std::string::npos ? header_block.size() : status_end + 2;
    while (line_start < header_block.size()) {
        size_t line_end = header_block.find("\r\n", line_start);
        if (line_end == std::string::npos) {
            line_end = header_block.size();
        }
        const std::string line = header_block.substr(line_start, line_end - line_start);
        const size_t colon = line.find(':');
        if (colon == std::string::npos || colon == 0) {
            str_error = "malformed header";
            return 1;
        }
        response.headers[to_lower(trim(line.substr(0, colon)))] = trim(line.substr(colon + 1));
        line_start = line_end + 2;
    }
    const auto connection = response.headers.find("connection");
    if (connection != response.headers.end()) {
        const std::string value = to_lower(connection->second);
        if (value == "close") {
            response.keep_alive = false;
        } else if (value == "keep-alive") {
            response.keep_alive = true;
        }
    }

    const auto encoding = response.headers.find("transfer-encoding");
    const auto length = response.headers.find("content-length");
    if (encoding != response.headers.end() && to_lower(encoding->second) == "chunked") {
        for (;;) {
            std::string size_line;
            if (!reader.readUntil(size_line, "\r\n", 64)) {
                return 1;
            }
            size_t chunk_size = 0;
            if (!parseSize(trim(size_line.substr(0, size_line.find(';'))), 16, chunk_size)) {
                str_error = "malformed chunk size";
                return 1;
            }
            if (chunk_size == 0) {
                std::string trailer;
                do {
                    if (!reader.readUntil(trailer, "\r\n", MAX_HEADER_BYTES)) {
                        return 1;
                    }
                } while (!trailer.empty());
                break;
            }
            if (chunk_size > max_body - response.body.size()) {
                str_error = "response too large";
                return 1;
            }
            std::string crlf;
            if (!reader.read(response.body, chunk_size) || !reader.read(crlf, 2) ||
                crlf != "\r\n") {
                if (str_error.empty()) {
                    str_error = "malformed chunk";
                }
                return 1;
            }
        }
    } else if (encoding == response.headers.end() && length != response.headers.end()) {
        size_t content_length = 0;
        if (!parseSize(length->second, 10, content_length)) {
            str_error = "malformed content length";
            return 1;
        }
        if (content_length > max_body) {
            str_error = "response too large";
            return 1;
        }
        if (!reader.take(response.body, content_length)) {
            return 1;
        }
    } else {
        str_error = "no content length";
        return 1;
    }
    if (!reader.drained()) {
        response.keep_alive = false;
    }
    return 0;
}

} // namespace bsx
