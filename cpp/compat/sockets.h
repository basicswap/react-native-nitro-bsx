/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

// One include for the socket api, so the rest of the code can be written
// against the posix names and signed error returns on every platform.

#ifndef BSX_COMPAT_SOCKETS_H
#define BSX_COMPAT_SOCKETS_H

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif

#include <winsock2.h>
#include <ws2tcpip.h>

#include <windows.h>

// windows.h leaks these as object-like macros and they are plain identifiers
// in this codebase.  Nothing here needs them after the headers are in.
#undef interface
#undef IN
#undef OUT
#undef DELETE
#undef ERROR
#undef STRICT
#undef OPTIONAL
#undef small
#undef near
#undef far
#undef FAR
#undef NEAR
#undef IGNORE
#undef THIS
#undef min
#undef max

#ifdef _MSC_VER
#include <BaseTsd.h>
typedef SSIZE_T ssize_t;
#endif

#define SHUT_RDWR SD_BOTH
#define SHUT_RD SD_RECEIVE
#define SHUT_WR SD_SEND

// winsock has the poll call under another name with the same shape
inline int poll(struct pollfd *fds, unsigned long nfds, int timeout)
{
    return WSAPoll(fds, nfds, timeout);
}

namespace bsx_compat {

inline int close_socket(SOCKET s) { return closesocket(s); }

inline int socket_errno() { return WSAGetLastError(); }

inline bool errno_is_in_progress(int e) { return e == WSAEWOULDBLOCK || e == WSAEINPROGRESS; }

inline bool errno_is_interrupted(int e) { return e == WSAEINTR; }

inline int set_nonblocking(SOCKET s, bool on)
{
    u_long mode = on ? 1 : 0;
    return ioctlsocket(s, FIONBIO, &mode) == 0 ? 0 : -1;
}

inline int set_send_timeout(SOCKET s, int seconds)
{
    const DWORD millis = (DWORD)seconds * 1000;
    return setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&millis, sizeof(millis));
}

inline ssize_t send_no_sigpipe(SOCKET s, const void *buf, size_t len)
{
    return ::send(s, (const char *)buf, (int)len, 0);
}

} // namespace bsx_compat

#else

#include <arpa/inet.h>
#include <cerrno>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>

typedef int SOCKET;
#ifndef INVALID_SOCKET
#define INVALID_SOCKET (-1)
#endif
#ifndef SOCKET_ERROR
#define SOCKET_ERROR (-1)
#endif

namespace bsx_compat {

inline int close_socket(SOCKET s) { return ::close(s); }

inline int socket_errno() { return errno; }

inline bool errno_is_in_progress(int e) { return e == EINPROGRESS; }

inline bool errno_is_interrupted(int e) { return e == EINTR; }

inline int set_nonblocking(SOCKET s, bool on)
{
    const int flags = fcntl(s, F_GETFL, 0);
    if (flags < 0) {
        return -1;
    }
    const int next = on ? (flags | O_NONBLOCK) : (flags & ~O_NONBLOCK);
    return fcntl(s, F_SETFL, next) < 0 ? -1 : 0;
}

inline int set_send_timeout(SOCKET s, int seconds)
{
    struct timeval tv = {seconds, 0};
    return setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

// A plain send on a socket the peer reset raises SIGPIPE, whose default ends the process
inline ssize_t send_no_sigpipe(SOCKET s, const void *buf, size_t len)
{
#ifdef MSG_NOSIGNAL
    return ::send(s, buf, len, MSG_NOSIGNAL);
#else
    return ::send(s, buf, len, 0);
#endif
}

} // namespace bsx_compat

#endif

namespace bsx_compat {

// Sockets are unsigned on windows, so neither -1 nor a sign test is portable
inline bool socket_valid(SOCKET s) { return s != INVALID_SOCKET; }

} // namespace bsx_compat

#endif
