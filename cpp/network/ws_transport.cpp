/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#ifdef __EMSCRIPTEN__

#include "network/ws_transport.h"

#include "support/coop.h"
#include "util/log.h"

#include <emscripten.h>
#include <emscripten/threading.h>

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <map>

namespace bsx {

namespace {

// Live transports by id, so a javascript event can find its object, and an
// event for a transport that is gone is dropped rather than dereferenced.
// Events run under the lock, so unregistering waits out one in progress.
std::mutex g_registry_mtx;
std::map<int, WsTransport *> g_registry;
int g_next_id{1};

const size_t MAX_RECEIVED_BYTES = 16 * 1048576;

int registerTransport(WsTransport *t)
{
    std::lock_guard<std::mutex> lock(g_registry_mtx);
    const int id = g_next_id++;
    g_registry[id] = t;
    return id;
}

void unregisterTransport(int id)
{
    std::lock_guard<std::mutex> lock(g_registry_mtx);
    g_registry.erase(id);
}

template <typename F> void withTransport(int id, F &&fn)
{
    std::lock_guard<std::mutex> lock(g_registry_mtx);
    const auto it = g_registry.find(id);
    if (it != g_registry.end()) {
        fn(*it->second);
    }
}

} // namespace

// clang-format off
// While the core is yielded (mbsxCoop), a socket event must not call back
// into wasm: that stack is unwound.  The bytes wait in mbsxWsQ and the
// scheduler applies them once it is running again.  The threaded build
// delivers straight into wasm, as before.  The queue holds at most
// MAX_RECEIVED_BYTES per socket, the same bound the transport keeps on its
// own buffer: a server that sends more while the core is away has that
// socket closed and its queued bytes dropped, instead of growing the heap.
EM_JS(void, mbsx_ws_js_connect, (int id, const char *host, int port), {
    const QUEUE_LIMIT = 16 * 1048576;
    const deliver = (ev) => {
        if (Module['mbsxCoop']) {
            const q = Module['mbsxWsQ'] = Module['mbsxWsQ'] || [];
            const held = Module['mbsxWsQBytes'] = Module['mbsxWsQBytes'] || {};
            if (ev.kind === 'data') {
                const total = (held[ev.id] || 0) + ev.bytes.length;
                if (total > QUEUE_LIMIT) {
                    console.error('mbsx ws', ev.id, 'queued more than', QUEUE_LIMIT, 'bytes while the core was yielded; closing');
                    const ws = Module['mbsxWs'] && Module['mbsxWs'][ev.id];
                    if (ws) { delete Module['mbsxWs'][ev.id]; ws.onclose = null; ws.onmessage = null; ws.close(); }
                    for (let i = q.length - 1; i >= 0; i--) if (q[i].id === ev.id && q[i].kind === 'data') q.splice(i, 1);
                    held[ev.id] = 0;
                    q.push({ kind: 'close', id: ev.id });
                    return;
                }
                held[ev.id] = total;
            } else if (ev.kind === 'close') {
                held[ev.id] = 0;
            }
            q.push(ev);
        }
        else if (ev.kind === 'open') Module['_mbsx_ws_on_open'](ev.id);
        else if (ev.kind === 'close') Module['_mbsx_ws_on_close'](ev.id);
        else {
            if (typeof growMemViews === 'function') growMemViews();
            const p = Module['_malloc'](ev.bytes.length);
            HEAPU8.set(ev.bytes, p);
            Module['_mbsx_ws_on_data'](ev.id, p, ev.bytes.length);
            Module['_free'](p);
        }
    };
    const h = UTF8ToString(host);
    const url = Module['mbsxWsUrl'] ? Module['mbsxWsUrl'](h, port)
                                    : 'ws://127.0.0.1:9100/' + h + '/' + port;
    Module['mbsxWs'] = Module['mbsxWs'] || {};
    let ws;
    try {
        ws = new WebSocket(url);
    } catch (e) {
        console.error('mbsx ws connect', url, e);
        deliver({ kind: 'close', id });
        return;
    }
    ws.binaryType = 'arraybuffer';
    ws.onopen = () => deliver({ kind: 'open', id });
    ws.onmessage = (ev) => deliver({ kind: 'data', id, bytes: new Uint8Array(ev.data) });
    ws.onerror = () => { /* onclose follows */ };
    ws.onclose = () => {
        delete Module['mbsxWs'][id];
        deliver({ kind: 'close', id });
    };
    Module['mbsxWs'][id] = ws;
});

EM_JS(void, mbsx_ws_drain, (), {
    const q = Module['mbsxWsQ'];
    if (!q || !q.length) return;
    Module['mbsxWsQ'] = [];
    Module['mbsxWsQBytes'] = {};
    if (typeof growMemViews === 'function') growMemViews();
    for (const ev of q) {
        if (ev.kind === 'open') Module['_mbsx_ws_on_open'](ev.id);
        else if (ev.kind === 'close') Module['_mbsx_ws_on_close'](ev.id);
        else {
            const p = Module['_malloc'](ev.bytes.length);
            HEAPU8.set(ev.bytes, p);
            Module['_mbsx_ws_on_data'](ev.id, p, ev.bytes.length);
            Module['_free'](p);
        }
    }
});

EM_JS(void, mbsx_ws_js_send, (int id, const unsigned char *data, int len), {
    const ws = Module['mbsxWs'] && Module['mbsxWs'][id];
    if (typeof growMemViews === 'function') growMemViews();
    if (ws && ws.readyState === 1) {
        ws.send(HEAPU8.slice(data, data + len));
    }
    Module['_free'](data);
});

EM_JS(void, mbsx_ws_js_close, (int id), {
    const ws = Module['mbsxWs'] && Module['mbsxWs'][id];
    if (ws) {
        delete Module['mbsxWs'][id];
        ws.onclose = null;
        ws.close();
    }
});
// clang-format on

extern "C" {
EMSCRIPTEN_KEEPALIVE void mbsx_ws_on_open(int id)
{
    withTransport(id, [](WsTransport &t) { t.onOpen(); });
}
EMSCRIPTEN_KEEPALIVE void mbsx_ws_on_data(int id, const unsigned char *data, int len)
{
    withTransport(id, [&](WsTransport &t) { t.onData(data, (size_t)len); });
}
EMSCRIPTEN_KEEPALIVE void mbsx_ws_on_close(int id)
{
    withTransport(id, [](WsTransport &t) { t.onClose(); });
}
}

WsTransport::WsTransport() { m_id = registerTransport(this); }

WsTransport::~WsTransport()
{
    close();
    unregisterTransport(m_id);
}

bool WsTransport::setAddress(const char *host, uint16_t port)
{
    m_host = host ? host : "";
    m_port = port;
    return !m_host.empty();
}

bool WsTransport::connect()
{
    // The threaded build posts the open to the module thread and waits here,
    // on a core thread.  The single-threaded build is already on that thread
    // and waits by yielding, which is what lets the open event arrive.
#if defined(__EMSCRIPTEN_PTHREADS__)
    if (emscripten_is_main_runtime_thread()) {
        LOGE("WsTransport: connect on the module thread would never see the open event");
        return false;
    }
#endif
    std::unique_lock<std::mutex> lock(m_mtx);
    if (m_state == State::OPEN || m_state == State::CONNECTING) {
        return false;
    }
    m_state = State::CONNECTING;
    m_received.clear();
    lock.unlock();

#if defined(__EMSCRIPTEN_PTHREADS__)
    emscripten_async_run_in_main_runtime_thread(EM_FUNC_SIG_VIII, (void *)mbsx_ws_js_connect, m_id,
                                                m_host.c_str(), (int)m_port);
#else
    mbsx_ws_js_connect(m_id, m_host.c_str(), (int)m_port);
#endif

    lock.lock();
    const bool opened = coopWait(lock, m_cv, CONNECT_TIMEOUT_MILLIS,
                                 [this] { return m_state != State::CONNECTING; });
    if (!opened || m_state != State::OPEN) {
        LOGW("WsTransport: %s:%d %s", m_host.c_str(), m_port,
             opened ? "refused" : "connect timed out");
        m_state = State::CLOSED;
        lock.unlock();
#if defined(__EMSCRIPTEN_PTHREADS__)
        emscripten_async_run_in_main_runtime_thread(EM_FUNC_SIG_VI, (void *)mbsx_ws_js_close, m_id);
#else
        mbsx_ws_js_close(m_id);
#endif
        return false;
    }
    return true;
}

bool WsTransport::close()
{
    {
        std::lock_guard<std::mutex> lock(m_mtx);
        if (m_state == State::IDLE || m_state == State::CLOSED) {
            m_state = State::CLOSED;
            return false;
        }
        m_state = State::CLOSED;
    }
    m_cv.notify_all();
#if defined(__EMSCRIPTEN_PTHREADS__)
    if (emscripten_is_main_runtime_thread()) {
        mbsx_ws_js_close(m_id);
    } else {
        emscripten_async_run_in_main_runtime_thread(EM_FUNC_SIG_VI, (void *)mbsx_ws_js_close, m_id);
    }
#else
    mbsx_ws_js_close(m_id);
#endif
    return true;
}

bool WsTransport::isActive()
{
    std::lock_guard<std::mutex> lock(m_mtx);
    return m_state == State::OPEN;
}

SendResult WsTransport::send(const unsigned char *data, size_t len)
{
    {
        std::lock_guard<std::mutex> lock(m_mtx);
        if (m_state != State::OPEN) {
            return SendResult::FAILED;
        }
    }
    // The copy is freed by the javascript side once sent.
    unsigned char *copy = (unsigned char *)std::malloc(len);
    if (!copy) {
        return SendResult::FAILED;
    }
    std::memcpy(copy, data, len);
#if defined(__EMSCRIPTEN_PTHREADS__)
    if (emscripten_is_main_runtime_thread()) {
        mbsx_ws_js_send(m_id, copy, (int)len);
    } else {
        emscripten_async_run_in_main_runtime_thread(EM_FUNC_SIG_VIII, (void *)mbsx_ws_js_send, m_id,
                                                    copy, (int)len);
    }
#else
    mbsx_ws_js_send(m_id, copy, (int)len);
#endif
    return SendResult::OK;
}

bool WsTransport::waitReadable(int timeout_millis)
{
    std::unique_lock<std::mutex> lock(m_mtx);
    coopWait(lock, m_cv, timeout_millis,
             [this] { return !m_received.empty() || m_state != State::OPEN; });
    return !m_received.empty();
}

RecvResult WsTransport::tryRecv(uint8_t *buffer, size_t *len, int timeout_millis)
{
    if (!len) {
        return RecvResult::FAILED;
    }
    std::unique_lock<std::mutex> lock(m_mtx);
    coopWait(lock, m_cv, timeout_millis,
             [this] { return !m_received.empty() || m_state != State::OPEN; });
    if (m_received.empty()) {
        *len = 0;
        return m_state == State::OPEN ? RecvResult::TIMEOUT : RecvResult::FAILED;
    }
    const size_t n = std::min(*len, m_received.size());
    std::copy(m_received.begin(), m_received.begin() + n, buffer);
    m_received.erase(m_received.begin(), m_received.begin() + n);
    *len = n;
    return RecvResult::OK;
}

void WsTransport::onOpen()
{
    {
        std::lock_guard<std::mutex> lock(m_mtx);
        if (m_state == State::CONNECTING) {
            m_state = State::OPEN;
        }
    }
    m_cv.notify_all();
}

void WsTransport::onData(const unsigned char *data, size_t len)
{
    bool overflow{false};
    {
        std::lock_guard<std::mutex> lock(m_mtx);
        if (m_state != State::OPEN) {
            return;
        }
        overflow = m_received.size() + len > MAX_RECEIVED_BYTES;
        if (!overflow) {
            m_received.insert(m_received.end(), data, data + len);
        }
    }
    if (overflow) {
        LOGW("WsTransport: %s:%d sent more than %zu unread bytes, closing", m_host.c_str(), m_port,
             MAX_RECEIVED_BYTES);
        close();
        return;
    }
    m_cv.notify_all();
}

void WsTransport::onClose()
{
    {
        std::lock_guard<std::mutex> lock(m_mtx);
        m_state = State::CLOSED;
    }
    m_cv.notify_all();
}

} // namespace bsx

#endif // __EMSCRIPTEN__
