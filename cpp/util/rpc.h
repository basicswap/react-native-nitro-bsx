/*
  MIT License

  Copyright (c) 2023 Joed Lopes da Silva

  Permission is hereby granted, free of charge, to any person obtaining a copy
  of this software and associated documentation files (the "Software"), to deal
  in the Software without restriction, including without limitation the rights
  to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
  copies of the Software, and to permit persons to whom the Software is
  furnished to do so, subject to the following conditions:

  The above copyright notice and this permission notice shall be included in
  all copies or substantial portions of the Software.

  THE SOFTWARE IS PROVIDED "AS IS," WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
  IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
  FITNESS FOR A PARTICULAR PURPOSE, AND NONINFRINGEMENT. IN NO EVENT SHALL THE
  AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES, OR OTHER
  LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT, OR OTHERWISE, ARISING
  FROM, OUT OF, OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
  DEALINGS IN THE SOFTWARE.
*/

/*
  Modified from darc-rpc.hpp
  Author: Joed Lopes da Silva
  Description: Single-header file for D'Arc RPC
  Repository: http://www.github.com/joedlopes/darc-rpc
  Version: 0.01
*/

#pragma once

#include <cinttypes>
#include <cstring>
#include <memory>
#include <vector>

#include "compat/sockets.h"
#include "util/log.h"

namespace dc {

using bsx_compat::close_socket;
using bsx_compat::socket_valid;

namespace cfg {

// Debug rx packets
const bool print_msg_frag = false;

const bool print_rx_packets = false;

const int timeout_recv = 1000;

const int timeout_accept = 1000;

const size_t recv_buffer_size = 1024;

constexpr size_t packet_buffer_size = recv_buffer_size - 22;

constexpr size_t msg_buffer_size = 2536 * 2080 * 4;

constexpr int socket_buffer_sizes = msg_buffer_size;

}; // namespace cfg

enum ret_recv {
    RET_RECV_SUCCESS = 0, // Received a packet with success
    RET_RECV_FAIL = 1,    // Fail to receive packet -> socket will be terminated
    RET_RECV_TIMEOUT = 2, // Fail to receive packet: timeout
    RET_RECV_CLOSED = 3   // The peer closed the connection -> socket will be terminated
};

enum ret_accept {
    RET_ACCEPT_SUCCESS = 0, // New client connected
    RET_ACCEPT_FAIL = 1,    // Fail to accept client -> socket will be terminated
    RET_ACCEPT_TIMEOUT = 2  // Fail to accept client: timeout
};

enum ret_send {
    RET_SEND_SUCCESS = 0, // packet sent with success
    RET_SEND_FAIL = -1    // packet fail to send - disconnect client
};

struct conn_info {
    SOCKET socket_id;
    char address[INET_ADDRSTRLEN];
    uint16_t port;

    conn_info() : socket_id(INVALID_SOCKET), port(0) { std::memset(address, 0, INET_ADDRSTRLEN); }

    conn_info(SOCKET socket_id_, const char *address_, uint16_t port_)
        : socket_id(socket_id_), port(port_)
    {
        std::memset(address, 0, INET_ADDRSTRLEN);
        if (address_) {
            std::strncpy(address, address_, INET_ADDRSTRLEN - 1);
        }
    }

    conn_info(const conn_info &other) : socket_id(other.socket_id), port(other.port)
    {
        std::memcpy(address, other.address, INET_ADDRSTRLEN);
    }
};

// 0 once connected; -1 on failure or after timeout_millis, which -1 makes unbounded
int connect_with_timeout(SOCKET fd, const struct sockaddr *addr, socklen_t addr_len,
                         int timeout_millis);

class tcp_client {
  public:
    tcp_client() : conn_() {}
    tcp_client(const char *server_address, uint16_t port)
        : conn_(INVALID_SOCKET, server_address, port)
    {
    }
    ~tcp_client() { close(); }

    bool set_address(const char *server_address, uint16_t port)
    {
        conn_ = conn_info(INVALID_SOCKET, server_address, port);
        return true;
    }

    bool connect(int timeout_millis = -1);

    bool close()
    {
        if (socket_valid(conn_.socket_id)) {
            shutdown(conn_.socket_id, SHUT_RDWR);
            close_socket(conn_.socket_id);
            conn_.socket_id = INVALID_SOCKET;
            return true;
        }
        return false;
    }

    ret_send send(const uint8_t *buffer, size_t buf_size)
    {
        if (cfg::print_msg_frag) {
            LOGD("[tcp_client] send: %zu", buf_size);
        }

        ssize_t res;
        res = bsx_compat::send_no_sigpipe(conn_.socket_id, buffer, buf_size);

        if (res == SOCKET_ERROR) {
            close();
            return RET_SEND_FAIL;
        } else if (res >= 0 && (static_cast<size_t>(res) != buf_size)) {
            LOGE("[tcp_client] error: Fail to send data: size invalid");
            close();
            return RET_SEND_FAIL;
        }

        return RET_SEND_SUCCESS;
    }

    ret_recv recv(uint8_t *buffer, size_t *buf_size)
    {
        if (cfg::print_msg_frag) {
            LOGD("[tcp_client] recv: %zu", *buf_size);
        }

        ssize_t res;
        res = ::recv(conn_.socket_id, (char *)buffer, (int)*buf_size, 0);

        if (res <= 0) {
            if (res < 0) {
                LOGE("[tcp_client] error: fail to receive data from socket (%d)",
                     (int)conn_.socket_id);
            }
            close();
            return res == 0 ? RET_RECV_CLOSED : RET_RECV_FAIL;
        }
        *buf_size = static_cast<size_t>(res);
        return RET_RECV_SUCCESS;
    }

    ret_recv try_recv(uint8_t *buffer, size_t *buf_size, const int timeout_millis)
    {
        struct pollfd fds;
        fds.fd = conn_.socket_id;
        fds.events = POLLRDNORM;
        fds.revents = 0;
        int ready = poll(&fds, 1, timeout_millis);
        if (false || (ready > 0 && (fds.revents & POLLRDNORM))) {
            return recv(buffer, buf_size);
        }

        return RET_RECV_TIMEOUT;
    }

    inline bool is_active() { return socket_valid(conn_.socket_id); }

    inline conn_info &connection_info() { return conn_; }

    // socket_transceiver -> client ignores socket_id and default socket

    ret_recv recv(SOCKET socket_id, uint8_t *buffer, size_t *buf_size)
    {
        (void)(socket_id);
        return recv(buffer, buf_size);
    }

    ret_recv try_recv(SOCKET socket_id, uint8_t *buffer, size_t *buf_size, const int timeout_millis)
    {
        (void)(socket_id);
        return try_recv(buffer, buf_size, timeout_millis);
    }

    ret_send send(SOCKET socket_id, const uint8_t *buffer, size_t buf_size)
    {
        (void)(socket_id);
        return send(buffer, buf_size);
    }

    bool is_socket_active(SOCKET socket_id)
    {
        (void)(socket_id);
        return is_active();
    }

  private:
    conn_info conn_;
};

class tcp_server {
  public:
    tcp_server(const char *address, uint16_t port) : conn_(INVALID_SOCKET, address, port) {}

    ~tcp_server() { close(); }

    bool close()
    {
        if (is_active()) {
            { // disconnect clients
                for (auto &client : clients_) {
                    shutdown(client.socket_id, SHUT_RDWR);

                    close_socket(client.socket_id);
                }
                clients_.clear();
            }

            shutdown(conn_.socket_id, SHUT_RDWR);

            close_socket(conn_.socket_id);

            conn_.socket_id = INVALID_SOCKET;
            return true;
        }
        return false;
    }

    bool listen();
    inline bool is_active() { return socket_valid(conn_.socket_id); }

    ret_accept accept(conn_info &client)
    {
        if (!is_active()) {
            return RET_ACCEPT_FAIL;
        }

        struct sockaddr_in client_addr;
        socklen_t addr_len = sizeof(client_addr);
        SOCKET client_socket =
            ::accept(conn_.socket_id, (struct sockaddr *)&client_addr, &addr_len);

        if (!socket_valid(client_socket)) {
            LOGE("[tpc_server] error: fail to accept client");

            close_socket(conn_.socket_id);

            return RET_ACCEPT_FAIL;
        }

        char buf[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &(client_addr.sin_addr), buf, sizeof(buf));
        const uint16_t client_port = ntohs(client_addr.sin_port);
        client = conn_info(client_socket, buf, client_port);
        on_client_connected(client_socket, buf, client_port);
        return RET_ACCEPT_SUCCESS;
    }

    ret_accept try_accept(conn_info &client, const int timeout_millis)
    {
        if (!is_active()) {
            return RET_ACCEPT_FAIL;
        }

        struct pollfd fds;
        fds.fd = conn_.socket_id;
        fds.events = POLLIN;
        fds.revents = 0;
        int ready = poll(&fds, 1, timeout_millis);
        if (false || (ready > 0 && (fds.revents & POLLIN))) {
            return accept(client);
        } else if (ready > 0 && (fds.revents & POLLERR)) {
            return RET_ACCEPT_FAIL;
        }

        return RET_ACCEPT_TIMEOUT;
    }

    std::vector<conn_info> clients() { return clients_; }

    ret_send send(SOCKET socket_id, const uint8_t *buffer, size_t buf_size)
    {
        if (cfg::print_msg_frag) {
            LOGD("[tpc_server] send: %zu", buf_size);
        }

        ssize_t res;
        res = bsx_compat::send_no_sigpipe(socket_id, buffer, buf_size);

        if (res == SOCKET_ERROR) {
            LOGE("[tpc_server] error: fail to send data");
            disconnect_client(socket_id);
            return RET_SEND_FAIL;
        } else if (res >= 0 && (static_cast<size_t>(res) != buf_size)) {
            LOGE("[tpc_server] error: fail to send data (buffer size)");
            disconnect_client(socket_id);
            return RET_SEND_FAIL;
        }

        return RET_SEND_SUCCESS;
    }

    ret_send send(const conn_info &client, const uint8_t *buffer, size_t buf_size)
    {
        return this->send(client.socket_id, buffer, buf_size);
    }

    ret_recv recv(SOCKET socket_id, uint8_t *buffer, size_t *buf_size)
    {
        if (cfg::print_msg_frag) {
            LOGD("[tpc_server] recv: %zu", *buf_size);
        }

        ssize_t res = ::recv(socket_id, (char *)buffer, (int)*buf_size, 0);

        if (res == SOCKET_ERROR || res <= 0) {
            if (res < 0) {
                LOGE("[tpc_server] error: fail to receive from socket (%d)", (int)socket_id);
            }
            disconnect_client(socket_id);
            return res == 0 ? RET_RECV_CLOSED : RET_RECV_FAIL;
        }
        *buf_size = static_cast<size_t>(res);
        return RET_RECV_SUCCESS;
    }

    inline ret_recv recv(const conn_info &client, uint8_t *buffer, size_t *buf_size)
    {
        return recv(client.socket_id, buffer, buf_size);
    }

    ret_recv try_recv(SOCKET socket_id, uint8_t *buffer, size_t *buf_size, const int timeout_millis)
    {
        struct pollfd fds;
        fds.fd = socket_id;
        fds.events = POLLIN;
        fds.revents = 0;
        int ready = poll(&fds, 1, timeout_millis);
        if (ready > 0 && (fds.revents & POLLIN)) {
            return recv(socket_id, buffer, buf_size);
        }
        if (ready > 0 && (fds.revents & POLLERR)) {
            return RET_RECV_FAIL;
        }
        return RET_RECV_TIMEOUT;
    }

    inline ret_recv try_recv(const conn_info &client, uint8_t *buffer, size_t *buf_size,
                             const int timeout_millis)
    {
        return try_recv(client.socket_id, buffer, buf_size, timeout_millis);
    }

    bool disconnect_client(SOCKET socket_id)
    {
        if (!is_active()) {
            return false;
        }

        for (size_t i = 0; i < clients_.size(); i++) {
            if (clients_[i].socket_id == socket_id) {
                ::shutdown(clients_[i].socket_id, SHUT_RDWR);

                close_socket(clients_[i].socket_id);

                clients_.erase(clients_.begin() + i);
                LOGI("[tcp_server] client disconnected: %d", static_cast<int>(socket_id));
                return true;
            }
        }

        return false;
    }

    bool is_client_active(const conn_info &client)
    {
        for (size_t i = 0; i < clients_.size(); i++) {
            if (clients_[i].socket_id == client.socket_id) {
                return true;
            }
        }
        return false;
    }

    inline bool disconnect_client(const conn_info &client)
    {
        return disconnect_client(client.socket_id);
    }

    inline size_t total_clients() { return clients_.size(); }

    inline std::vector<conn_info> connected_clients() { return clients_; }

    inline conn_info &connection_info() { return conn_; }

    bool is_socket_active(SOCKET socket_id)
    {
        for (size_t i = 0; i < clients_.size(); i++) {
            if (clients_[i].socket_id == socket_id) {
                struct pollfd fds;
                fds.fd = socket_id;
                fds.events = POLLERR;
                fds.revents = 0;
                int ready = poll(&fds, 1, 1);
                if (ready > 0 && (fds.revents & POLLERR)) {
                    return false;
                }
                return true;
            }
        }
        return false;
    }

  private:
    void on_client_connected(SOCKET socket_id, const char *address, uint16_t port)
    {
        clients_.push_back(conn_info(socket_id, address, port));
    }

    conn_info conn_;
    std::vector<conn_info> clients_;
};

} // namespace dc
