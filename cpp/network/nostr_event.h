/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include <atomic>
#include <cstdint>
#include <string>
#include <vector>

#include <contrib/nlohmann/json.hpp>

typedef struct secp256k1_context_struct secp256k1_context;

namespace bsx {
namespace nostr {

struct Event {
    std::string id;     // hex, sha256 of serialise()
    std::string pubkey; // hex, 32-byte x-only
    int64_t created_at{0};
    int64_t kind{0};
    std::vector<std::vector<std::string>> tags;
    std::string content;
    std::string sig; // hex, 64-byte BIP-340
};

// NIP-01's [0, pubkey, created_at, kind, tags, content] with no whitespace: the bytes the id hashes.
std::string serialise(const Event &event);

int xonlyPubkey(std::string &pubkey_hex, const secp256k1_context *ctx,
                const unsigned char *seckey32);

// Fills pubkey, id and sig; aux_rand32 is BIP-340's auxiliary randomness.
int sign(Event &event, const secp256k1_context *ctx, const unsigned char *seckey32,
         const unsigned char *aux_rand32);

bool verify(const Event &event, const secp256k1_context *ctx);

int leadingZeroBits(const unsigned char *data, size_t len);

// NIP-13: appends a nonce tag committing to bits and searches for an id with that many leading
// zero bits. The pubkey must be set; sign afterwards. 0 found, 1 refused or stopped.
int minePow(Event &event, int bits, const std::atomic<bool> &keep_going);

// To and from the event object of a relay message. fromJson refuses missing or mistyped fields.
nlohmann::json toJson(const Event &event);
int fromJson(Event &event, const nlohmann::json &j, std::string &str_error);

// A key tweaked by tagged_sha256("mbsx/nostr", pubkey33): a peer holding the pubkey knows the Nostr key
int derivedXonlyPubkey(std::string &pubkey_hex, const secp256k1_context *ctx,
                       const unsigned char *pubkey33);
int derivedSeckey(unsigned char *out32, const secp256k1_context *ctx,
                  const unsigned char *seckey32);

} // namespace nostr
} // namespace bsx
