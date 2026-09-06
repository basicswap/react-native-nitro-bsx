/*Copyright (c) 2025-2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace bsx {

constexpr int CONNECT_TIMEOUT_MILLIS{20000};

enum class SendResult {
    OK,
    FAILED,
};

enum class RecvResult {
    OK,
    TIMEOUT,
    FAILED,
};

/**
 * One connection to a chain server.
 *
 * Its own vocabulary rather than darc-rpc's, so a tls implementation is a
 * sibling of the tcp one rather than a branch inside it.
 */
class Transport {
  public:
    virtual ~Transport() = default;

    virtual bool setAddress(const char *host, uint16_t port) = 0;
    virtual bool connect() = 0;
    virtual bool close() = 0;
    virtual bool isActive() = 0;

    virtual SendResult send(const unsigned char *data, size_t len) = 0;
    virtual RecvResult tryRecv(uint8_t *buffer, size_t *len, int timeout_millis) = 0;
    // Wakes a tryRecv waiting on another thread; close() only once that reader is done
    virtual void interrupt() {}
};

/**
 * What establishes that a server is the one we meant to reach.
 *
 * Chain validation and pinning are separate axes; these are the combinations
 * worth naming. NONE is for a local server that regenerates its certificate,
 * and must never be reachable on mainnet.
 */
enum class VerifyCertsMode {
    NONE,     // connect to anything
    PINNED,   // no chain check, trust on first use, a mismatch is fatal
    OPTIONAL, // valid chain may rotate, anything else falls back to the pin
    STRICT,   // a valid chain is required
};

bool verifyCertsModeFromString(const std::string &name, VerifyCertsMode &mode_out);
const char *verifyCertsModeToString(VerifyCertsMode mode);

struct TlsOptions {
    VerifyCertsMode mode{VerifyCertsMode::PINNED};
    // Trust anchors in PEM. A self-signed server certificate works here too:
    // openssl req -x509 sets CA:TRUE, so it validates as a chain of one.
    std::string ca_pem;
    // Whether the certificate has to name the host. The name is still sent for
    // SNI when this is off, or the server would answer with a different
    // certificate than the one being judged.
    bool verify_hostname{true};
    // The whole handshake, not each read: a peer sending a byte at a time must not hold a connect
    int handshake_timeout_millis{CONNECT_TIMEOUT_MILLIS};
};

// An empty host is a direct connection; anything else is dialled instead of the
// target, which is then reached by name through it.
struct ProxyOptions {
    std::string host;
    uint16_t port{0};
    // The proxy answers the greeting itself, so a slow one is an unusable proxy
    // rather than a slow target.
    int greeting_timeout_millis{10000};
    // The connect reply waits on the proxy reaching the target, which for tor
    // means building a circuit.
    int connect_timeout_millis{60000};

    bool inUse() const { return !host.empty(); }
};

/**
 * Decides whether a server's certificate is the one we expect.
 *
 * Injected rather than looked up here: the pins live in the module's database
 * and a transport has no business reaching it. A false return fails the
 * connection, so the answer must be "trusted", never "probably".
 *
 * chain_valid is false whenever no chain was checked, so it can never be read
 * as "verified" on the strength of a check that did not run.
 */
using CertVerifier =
    std::function<bool(const std::string &host, uint16_t port,
                       const std::vector<unsigned char> &sha256_fingerprint, bool chain_valid)>;

/** Null for a protocol with no implementation, which the caller must fail on. */
std::unique_ptr<Transport> makeTransport(const std::string &protocol,
                                         CertVerifier verifier = nullptr,
                                         const TlsOptions &tls_options = {},
                                         const ProxyOptions &proxy = {});

} // namespace bsx
