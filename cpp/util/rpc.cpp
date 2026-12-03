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

#include "rpc.h"
#include "log.h"
#include "util/platform.h"

#include <chrono>

namespace dc {
// A peer that stops reading would otherwise hold a send, and any lock around it, for good
static const int SEND_TIMEOUT_SECONDS = 30;

int connect_with_timeout(SOCKET fd, const struct sockaddr *addr, socklen_t addr_len,
                         int timeout_millis)
{
    if (bsx_compat::set_nonblocking(fd, true) != 0) {
        return -1;
    }
    int rv = ::connect(fd, addr, addr_len);
    if (rv != 0 && bsx_compat::errno_is_in_progress(bsx_compat::socket_errno())) {
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLOUT;
        pfd.revents = 0;
        int ready;
        do {
            ready = poll(&pfd, 1, timeout_millis);
        } while (ready < 0 && bsx_compat::errno_is_interrupted(bsx_compat::socket_errno()));
        int err{0};
        socklen_t err_len = sizeof(err);
        rv = ready == 1 && 0 == getsockopt(fd, SOL_SOCKET, SO_ERROR, (char *)&err, &err_len) &&
                     err == 0
                 ? 0
                 : -1;
    }
    if (bsx_compat::set_nonblocking(fd, false) != 0 || rv != 0) {
        return -1;
    }
    if (0 != bsx_compat::set_send_timeout(fd, SEND_TIMEOUT_SECONDS)) {
        return -1;
    }
#ifdef SO_NOSIGPIPE
    const int no_sigpipe = 1;
    if (0 != setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &no_sigpipe, sizeof(no_sigpipe))) {
        return -1;
    }
#endif
    return 0;
}

static bool set_common_options(SOCKET s, const char *tag)
{
    int flag = 1;
    if (setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char *)&flag, sizeof(int)) == SOCKET_ERROR) {
        LOGE("[%s] error: fail to set option TCP_NODELAY", tag);
        return false;
    }

    const int txrx_buffer = cfg::socket_buffer_sizes;
    if (setsockopt(s, SOL_SOCKET, SO_SNDBUF, (const char *)&txrx_buffer, sizeof(txrx_buffer)) ==
        SOCKET_ERROR) {
        LOGE("[%s] error: fail to set socket tx buffer size", tag);
        return false;
    }
    int receive_buffer_size = cfg::socket_buffer_sizes;
    if (setsockopt(s, SOL_SOCKET, SO_RCVBUF, (const char *)&receive_buffer_size,
                   sizeof(receive_buffer_size)) == SOCKET_ERROR) {
        LOGE("[%s] error: fail to set socket rx buffer size", tag);
        return false;
    }
    return true;
}

bool tcp_client::connect(int timeout_millis)
{
    if (is_active()) {
        return false;
    }
    bsx::platform_init();

    struct addrinfo hints = {};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    struct addrinfo *list{nullptr};
    const std::string port = std::to_string(conn_.port);
    if (0 != getaddrinfo(conn_.address.c_str(), port.c_str(), &hints, &list)) {
        LOGE("[tcp_client] error: Could not resolve %s", conn_.address.c_str());
        return false;
    }

    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_millis);
    bool connected{false};
    for (struct addrinfo *cur = list; cur && !connected; cur = cur->ai_next) {
        int left = -1;
        if (timeout_millis >= 0) {
            left = (int)std::chrono::duration_cast<std::chrono::milliseconds>(
                       deadline - std::chrono::steady_clock::now())
                       .count();
            if (left <= 0) {
                break;
            }
        }
        conn_.socket_id = socket(cur->ai_family, cur->ai_socktype, cur->ai_protocol);
        if (!socket_valid(conn_.socket_id)) {
            continue;
        }
        if (set_common_options(conn_.socket_id, "tcp_client") &&
            0 == connect_with_timeout(conn_.socket_id, cur->ai_addr, (socklen_t)cur->ai_addrlen,
                                      left)) {
            connected = true;
        } else {
            close();
        }
    }
    freeaddrinfo(list);

    if (!connected) {
        LOGE("[tcp_client] error: failed to connect to %s:%u", conn_.address.c_str(),
             (unsigned)conn_.port);
    }
    return connected;
}

bool tcp_server::listen()
{
    if (is_active()) {
        LOGE("[tpc_server] error: socket is already active");
        return false;
    }
    bsx::platform_init();

    conn_.socket_id = socket(AF_INET, SOCK_STREAM, 0);
    if (!socket_valid(conn_.socket_id)) {
        LOGE("[tpc_server] error: fail to create socket");
        return false;
    }

    if (!set_common_options(conn_.socket_id, "tpc_server")) {
        close();
        return false;
    }

    const int reuse = 1;
    if (setsockopt(conn_.socket_id, SOL_SOCKET, SO_REUSEADDR, (const char *)&reuse,
                   sizeof(reuse)) == SOCKET_ERROR) {
        LOGE("[tpc_server] error: fail to set SO_REUSEADDR to 1");
        close();
        return false;
    }

    struct sockaddr_in server_addr;
    server_addr.sin_family = AF_INET;
    server_addr.sin_port = htons(conn_.port);
    server_addr.sin_addr.s_addr = INADDR_ANY;

    if (inet_pton(AF_INET, conn_.address.c_str(), &(server_addr.sin_addr)) <= 0) {
        LOGE("[tpc_server] error: invalid ip address %s", conn_.address.c_str());
        close();
        return false;
    }

    if (::bind(conn_.socket_id, (struct sockaddr *)&server_addr, sizeof(server_addr)) ==
        SOCKET_ERROR) {
        LOGE("[tpc_server] Bind failed");
        return false;
    }

    if (::listen(conn_.socket_id, 5) == SOCKET_ERROR) {
        LOGE("[tpc_server] Listen failed");
        return false;
    }

    return true;
}
} // namespace dc
