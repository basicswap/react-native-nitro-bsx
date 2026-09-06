/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "munit.h"

#include "util/str.h"

#include <contrib/nlohmann/json.hpp>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace {

struct Received {
    std::string method;
    std::string path;
    std::map<std::string, std::string> headers;
    std::string body;
};

// Answers each request with the raw reply the handler returns; an empty reply drops the connection.
// parserse_base_utils.cpp's transform_to_escape_sequence, which monerod applies to a blob field
[[maybe_unused]] static std::string epeeEscape(const std::string &raw)
{
    std::string out;
    for (const char c : raw) {
        switch (c) {
            case '\b':
                out += "\\b";
                break;
            case '\f':
                out += "\\f";
                break;
            case '\n':
                out += "\\n";
                break;
            case '\r':
                out += "\\r";
                break;
            case '\t':
                out += "\\t";
                break;
            case '\v':
                out += "\\v";
                break;
            case '"':
                out += "\\\"";
                break;
            case '\\':
                out += "\\\\";
                break;
            case '/':
                out += "\\/";
                break;
            default:
                out.push_back(c);
        }
    }
    return out;
}

class FakeHttpServer {
  public:
    using Handler = std::function<std::string(const Received &)>;

    explicit FakeHttpServer(Handler handler) : m_handler(std::move(handler))
    {
        m_listener = socket(AF_INET, SOCK_STREAM, 0);
        munit_assert(m_listener >= 0);
        const int one = 1;
        setsockopt(m_listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        struct sockaddr_in addr = {};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        socklen_t addr_len = sizeof(addr);
        munit_assert(0 == bind(m_listener, (struct sockaddr *)&addr, sizeof(addr)));
        munit_assert(0 == listen(m_listener, 4));
        munit_assert(0 == getsockname(m_listener, (struct sockaddr *)&addr, &addr_len));
        m_port = ntohs(addr.sin_port);
        m_thread = std::thread([this] { serve(); });
    }

    ~FakeHttpServer()
    {
        m_stop = true;
        ::shutdown(m_listener, SHUT_RDWR);
        ::close(m_listener);
        m_thread.join();
    }

    std::string url() const { return "http://127.0.0.1:" + std::to_string(m_port); }
    std::string hostHeader() const { return "127.0.0.1:" + std::to_string(m_port); }
    int connections() const { return m_connections; }
    std::vector<Received> received()
    {
        std::lock_guard<std::mutex> lock(m_mtx);
        return m_received;
    }

  private:
    void serve()
    {
        while (!m_stop) {
            const int fd = accept(m_listener, nullptr, nullptr);
            if (fd < 0) {
                return;
            }
            ++m_connections;
            std::string in;
            for (;;) {
                Received request;
                if (!readRequest(fd, in, request)) {
                    break;
                }
                {
                    std::lock_guard<std::mutex> lock(m_mtx);
                    m_received.push_back(request);
                }
                const std::string reply = m_handler(request);
                if (reply.empty() || ::send(fd, reply.data(), reply.size(), MSG_NOSIGNAL) < 0 ||
                    reply.find("Connection: close") != std::string::npos) {
                    break;
                }
            }
            ::close(fd);
        }
    }

    static bool readRequest(int fd, std::string &in, Received &request)
    {
        size_t header_end;
        while ((header_end = in.find("\r\n\r\n")) == std::string::npos) {
            char buffer[4096];
            const ssize_t n = ::recv(fd, buffer, sizeof(buffer), 0);
            if (n <= 0) {
                return false;
            }
            in.append(buffer, n);
        }
        const std::string head = in.substr(0, header_end);
        const size_t line_end = head.find("\r\n");
        const std::string request_line = head.substr(0, line_end);
        const size_t sp1 = request_line.find(' '), sp2 = request_line.rfind(' ');
        request.method = request_line.substr(0, sp1);
        request.path = request_line.substr(sp1 + 1, sp2 - sp1 - 1);
        size_t pos = line_end + 2;
        while (pos < head.size()) {
            size_t end = head.find("\r\n", pos);
            if (end == std::string::npos) {
                end = head.size();
            }
            const std::string line = head.substr(pos, end - pos);
            const size_t colon = line.find(':');
            request.headers[bsx::to_lower(line.substr(0, colon))] = line.substr(colon + 2);
            pos = end + 2;
        }
        const size_t length = std::stoul(request.headers["content-length"]);
        while (in.size() < header_end + 4 + length) {
            char buffer[4096];
            const ssize_t n = ::recv(fd, buffer, sizeof(buffer), 0);
            if (n <= 0) {
                return false;
            }
            in.append(buffer, n);
        }
        request.body = in.substr(header_end + 4, length);
        in.erase(0, header_end + 4 + length);
        return true;
    }

    Handler m_handler;
    int m_listener{-1};
    uint16_t m_port{0};
    std::thread m_thread;
    std::atomic<bool> m_stop{false};
    std::atomic<int> m_connections{0};
    std::mutex m_mtx;
    std::vector<Received> m_received;
};

std::string reply(const std::string &body, int status = 200, const std::string &extra = "")
{
    return "HTTP/1.1 " + std::to_string(status) + " Ok\r\nContent-Type: application/json\r\n" +
           extra + "Content-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
}

[[maybe_unused]] std::string rpcResult(const nlohmann::json &result)
{
    return nlohmann::json({{"jsonrpc", "2.0"}, {"id", "0"}, {"result", result}}).dump();
}

} // namespace
