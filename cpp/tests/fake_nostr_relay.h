/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "munit.h"
#include "network/websocket.h"
#include "util/str.h"
#include <contrib/nlohmann/json.hpp>

#include <arpa/inet.h>
#include <mbedtls/base64.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

// Each EVENT is acked and delivered to every matching subscription (kinds, authors, #p, since)
class FakeNostrRelay {
  public:
    FakeNostrRelay()
    {
        m_listener = socket(AF_INET, SOCK_STREAM, 0);
        munit_assert(m_listener >= 0);
        int one = 1;
        setsockopt(m_listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        struct sockaddr_in addr = {};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        socklen_t addr_len = sizeof(addr);
        munit_assert(0 == bind(m_listener, (struct sockaddr *)&addr, sizeof(addr)));
        munit_assert(0 == listen(m_listener, 8));
        munit_assert(0 == getsockname(m_listener, (struct sockaddr *)&addr, &addr_len));
        m_port = ntohs(addr.sin_port);
        m_thread = std::thread([this] { serve(); });
    }

    ~FakeNostrRelay()
    {
        m_stop = true;
        dropClients();
        ::shutdown(m_listener, SHUT_RDWR);
        ::close(m_listener);
        m_thread.join();
        for (auto &client : m_client_threads) {
            client.join();
        }
    }

    std::string url() const { return "ws://127.0.0.1:" + std::to_string(m_port) + "/"; }
    int connections() const { return m_connections; }

    std::vector<std::string> received()
    {
        std::lock_guard<std::mutex> lock(m_mtx);
        return m_received;
    }

    void dropClients()
    {
        std::lock_guard<std::mutex> lock(m_mtx);
        for (const auto &[fd, subscriptions] : m_clients) {
            ::shutdown(fd, SHUT_RDWR);
        }
    }

    // Each client from now on is sent a close frame with this reason once it has connected
    void closeWith(const std::string &reason)
    {
        std::lock_guard<std::mutex> lock(m_mtx);
        m_close_reason = reason;
    }

    int port() const { return m_port; }
    int pings() const { return m_pings; }
    // The connections stay open, but pings are no longer answered
    void ignorePings() { m_answer_pings = false; }

    void sendRaw(const std::string &text)
    {
        std::lock_guard<std::mutex> lock(m_mtx);
        for (const auto &[fd, subscriptions] : m_clients) {
            writeText(fd, text);
        }
    }

  private:
    using Subscriptions = std::map<std::string, nlohmann::json>;

    void serve()
    {
        while (!m_stop) {
            const int fd = accept(m_listener, nullptr, nullptr);
            if (fd < 0) {
                return;
            }
            m_client_threads.emplace_back([this, fd] { client(fd); });
        }
    }

    void client(int fd)
    {
        if (upgrade(fd)) {
            {
                std::lock_guard<std::mutex> lock(m_mtx);
                m_clients[fd] = {};
            }
            ++m_connections;
            std::string reason;
            {
                std::lock_guard<std::mutex> lock(m_mtx);
                reason = m_close_reason;
            }
            if (!reason.empty()) {
                const std::string frame =
                    std::string("\x88") + (char)(reason.size() + 2) + "\x03\xe8" + reason;
                ::send(fd, frame.data(), frame.size(), MSG_NOSIGNAL);
            }
            frames(fd);
        }
        std::lock_guard<std::mutex> lock(m_mtx);
        m_clients.erase(fd);
        ::close(fd);
    }

    static bool upgrade(int fd)
    {
        std::string in;
        while (in.find("\r\n\r\n") == std::string::npos) {
            char buffer[4096];
            const ssize_t n = ::recv(fd, buffer, sizeof(buffer), 0);
            if (n <= 0) {
                return false;
            }
            in.append(buffer, n);
        }
        const std::string lower = bsx::to_lower(in);
        const size_t at = lower.find("sec-websocket-key:");
        if (at == std::string::npos) {
            return false;
        }
        size_t start = at + 18;
        while (in[start] == ' ') {
            ++start;
        }
        const std::string key_b64 = in.substr(start, in.find("\r\n", start) - start);
        unsigned char key[32];
        size_t key_len = 0;
        if (0 != mbedtls_base64_decode(key, sizeof(key), &key_len,
                                       (const unsigned char *)key_b64.data(), key_b64.size()) ||
            key_len != 16) {
            return false;
        }
        const std::string reply = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                                  "Connection: Upgrade\r\nSec-WebSocket-Accept: " +
                                  bsx::ws::acceptForKey(key) + "\r\n\r\n";
        return ::send(fd, reply.data(), reply.size(), MSG_NOSIGNAL) == (ssize_t)reply.size();
    }

    void frames(int fd)
    {
        std::vector<unsigned char> in;
        for (;;) {
            unsigned char buffer[4096];
            const ssize_t n = ::recv(fd, buffer, sizeof(buffer), 0);
            if (n <= 0) {
                return;
            }
            in.insert(in.end(), buffer, buffer + n);
            for (;;) {
                int opcode;
                bool fin;
                std::vector<unsigned char> payload;
                const int used = bsx::ws::parseFrame(in.data(), in.size(), opcode, fin, payload);
                if (used < 0) {
                    return;
                }
                if (used == 0) {
                    break;
                }
                in.erase(in.begin(), in.begin() + used);
                if (opcode == bsx::ws::Opcodes::CLOSE) {
                    return;
                }
                if (opcode == bsx::ws::Opcodes::PING) {
                    ++m_pings;
                    if (m_answer_pings) {
                        ::send(fd, "\x8a\x00", 2, MSG_NOSIGNAL);
                    }
                }
                if (opcode == bsx::ws::Opcodes::TEXT) {
                    handle(fd, std::string(payload.begin(), payload.end()));
                }
            }
        }
    }

    static bool contains(const nlohmann::json &values, const nlohmann::json &value)
    {
        for (const auto &v : values) {
            if (v == value) {
                return true;
            }
        }
        return false;
    }

    static bool matches(const nlohmann::json &filter, const nlohmann::json &event)
    {
        if (filter.contains("kinds") && !contains(filter["kinds"], event["kind"])) {
            return false;
        }
        if (filter.contains("authors") && !contains(filter["authors"], event["pubkey"])) {
            return false;
        }
        if (filter.contains("since") && event["created_at"] < filter["since"]) {
            return false;
        }
        if (filter.contains("#p")) {
            bool found = false;
            for (const auto &tag : event["tags"]) {
                found =
                    found || (tag.size() >= 2 && tag[0] == "p" && contains(filter["#p"], tag[1]));
            }
            if (!found) {
                return false;
            }
        }
        return true;
    }

    void handle(int fd, const std::string &text)
    {
        std::lock_guard<std::mutex> lock(m_mtx);
        m_received.push_back(text);
        const nlohmann::json j = nlohmann::json::parse(text, nullptr, false);
        if (j.is_discarded() || !j.is_array() || j.size() < 2) {
            return;
        }
        const std::string type = j[0].get<std::string>();
        if (type == "REQ") {
            nlohmann::json filters = nlohmann::json::array();
            for (size_t i = 2; i < j.size(); ++i) {
                filters.push_back(j[i]);
            }
            m_clients[fd][j[1].get<std::string>()] = filters;
        } else if (type == "CLOSE") {
            m_clients[fd].erase(j[1].get<std::string>());
        } else if (type == "EVENT") {
            writeText(fd, nlohmann::json::array({"OK", j[1]["id"], true, ""}).dump());
            for (const auto &[client_fd, subscriptions] : m_clients) {
                for (const auto &[sub_id, filters] : subscriptions) {
                    bool any = false;
                    for (const auto &filter : filters) {
                        any = any || matches(filter, j[1]);
                    }
                    if (any) {
                        writeText(client_fd, nlohmann::json::array({"EVENT", sub_id, j[1]}).dump());
                    }
                }
            }
        }
    }

    // A server frame: never masked.
    static void writeText(int fd, const std::string &text)
    {
        std::vector<unsigned char> frame{0x81};
        const size_t len = text.size();
        if (len < 126) {
            frame.push_back((unsigned char)len);
        } else if (len < 65536) {
            frame.insert(frame.end(), {126, (unsigned char)(len >> 8), (unsigned char)len});
        } else {
            frame.push_back(127);
            for (int shift = 56; shift >= 0; shift -= 8) {
                frame.push_back((unsigned char)(len >> shift));
            }
        }
        frame.insert(frame.end(), text.begin(), text.end());
        ::send(fd, frame.data(), frame.size(), MSG_NOSIGNAL);
    }

    int m_listener{-1};
    uint16_t m_port{0};
    std::thread m_thread;
    std::vector<std::thread> m_client_threads;
    std::atomic<bool> m_stop{false};
    std::atomic<int> m_connections{0};
    std::atomic<int> m_pings{0};
    std::atomic<bool> m_answer_pings{true};
    std::mutex m_mtx;
    std::map<int, Subscriptions> m_clients;
    std::string m_close_reason;
    std::vector<std::string> m_received;
};
