/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "network/nostr_event.h"

#include "crypto/util.h"
#include "support/coop.h"
#include "util/str.h"

#include <cstring>
#include <secp256k1.h>
#include <secp256k1_extrakeys.h>
#include <secp256k1_schnorrsig.h>

namespace bsx {
namespace nostr {

namespace {

const char NOSTR_TWEAK_TAG[] = "mbsx/nostr";

int eventHash(unsigned char *out32, const Event &event)
{
    const std::string serialised = serialise(event);
    return sha256(out32, (const unsigned char *)serialised.data(), serialised.size());
}

bool isLowerHex(const std::string &str, size_t size)
{
    if (str.size() != size) {
        return false;
    }
    for (char c : str) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            return false;
        }
    }
    return true;
}

int tweakOf(unsigned char *out32, const secp256k1_context *ctx, const unsigned char *pubkey33)
{
    return secp256k1_tagged_sha256(ctx, out32, (const unsigned char *)NOSTR_TWEAK_TAG,
                                   sizeof(NOSTR_TWEAK_TAG) - 1, pubkey33, 33)
               ? 0
               : 1;
}

} // namespace

std::string serialise(const Event &event)
{
    const nlohmann::json j = {0,          event.pubkey, event.created_at,
                              event.kind, event.tags,   event.content};
    return j.dump(-1, ' ', false, nlohmann::json::error_handler_t::strict);
}

int xonlyPubkey(std::string &pubkey_hex, const secp256k1_context *ctx,
                const unsigned char *seckey32)
{
    secp256k1_keypair keypair;
    secp256k1_xonly_pubkey xonly;
    unsigned char out[32];
    if (!secp256k1_keypair_create(ctx, &keypair, seckey32) ||
        !secp256k1_keypair_xonly_pub(ctx, &xonly, nullptr, &keypair) ||
        !secp256k1_xonly_pubkey_serialize(ctx, out, &xonly)) {
        return 1;
    }
    pubkey_hex = hex_str(out, sizeof(out));
    return 0;
}

int sign(Event &event, const secp256k1_context *ctx, const unsigned char *seckey32,
         const unsigned char *aux_rand32)
{
    secp256k1_keypair keypair;
    if (!secp256k1_keypair_create(ctx, &keypair, seckey32) ||
        0 != xonlyPubkey(event.pubkey, ctx, seckey32)) {
        return 1;
    }
    unsigned char hash[32], sig[64];
    if (0 != eventHash(hash, event) ||
        !secp256k1_schnorrsig_sign32(ctx, sig, hash, &keypair, aux_rand32)) {
        return 1;
    }
    event.id = hex_str(hash, sizeof(hash));
    event.sig = hex_str(sig, sizeof(sig));
    return 0;
}

int leadingZeroBits(const unsigned char *data, size_t len)
{
    int bits = 0;
    for (size_t i = 0; i < len; ++i) {
        if (data[i] == 0) {
            bits += 8;
            continue;
        }
        for (unsigned char b = data[i]; !(b & 0x80); b <<= 1) {
            ++bits;
        }
        break;
    }
    return bits;
}

int minePow(Event &event, int bits, const std::atomic<bool> &keep_going)
{
    if (bits < 1 || bits > 256 || !isLowerHex(event.pubkey, 64)) {
        return 1;
    }
    for (const auto &tag : event.tags) {
        if (!tag.empty() && tag[0] == "nonce") {
            return 1;
        }
    }
    event.tags.push_back({"nonce", "N", std::to_string(bits)});
    // Tag values are escaped JSON strings, so this unescaped run can only be the nonce tag
    const std::string marker = "[\"nonce\",\"N\",";
    const std::string serialised = serialise(event);
    const size_t at = serialised.find(marker);
    if (at == std::string::npos) {
        event.tags.pop_back();
        return 1;
    }
    const size_t nonce_at = at + marker.find('N');
    const std::string prefix = serialised.substr(0, nonce_at);
    const std::string suffix = serialised.substr(nonce_at + 1);
    std::string buf;
    unsigned char id[32];
    for (uint64_t nonce = 0;; ++nonce) {
        if (nonce % 4096 == 0) {
            if (!keep_going) {
                event.tags.pop_back();
                return 1;
            }
            if constexpr (kCoop) {
                coopPause(0);
            }
        }
        const std::string nonce_str = std::to_string(nonce);
        buf.assign(prefix).append(nonce_str).append(suffix);
        if (0 != sha256(id, (const unsigned char *)buf.data(), buf.size())) {
            event.tags.pop_back();
            return 1;
        }
        if (leadingZeroBits(id, sizeof(id)) >= bits) {
            event.tags.back()[1] = nonce_str;
            return 0;
        }
    }
}

bool verify(const Event &event, const secp256k1_context *ctx)
{
    if (!isLowerHex(event.id, 64) || !isLowerHex(event.pubkey, 64) || !isLowerHex(event.sig, 128)) {
        return false;
    }
    std::vector<unsigned char> pubkey, sig;
    unsigned char hash[32];
    if (0 != decode_hex(pubkey, event.pubkey) || 0 != decode_hex(sig, event.sig) ||
        0 != eventHash(hash, event) || hex_str(hash, sizeof(hash)) != event.id) {
        return false;
    }
    secp256k1_xonly_pubkey xonly;
    return secp256k1_xonly_pubkey_parse(ctx, &xonly, pubkey.data()) &&
           secp256k1_schnorrsig_verify(ctx, sig.data(), hash, sizeof(hash), &xonly);
}

nlohmann::json toJson(const Event &event)
{
    return {{"id", event.id},     {"pubkey", event.pubkey}, {"created_at", event.created_at},
            {"kind", event.kind}, {"tags", event.tags},     {"content", event.content},
            {"sig", event.sig}};
}

int fromJson(Event &event, const nlohmann::json &j, std::string &str_error)
{
    if (!j.is_object()) {
        str_error = "event is not an object";
        return 1;
    }
    for (const char *name : {"id", "pubkey", "content", "sig"}) {
        if (!j.contains(name) || !j[name].is_string()) {
            str_error = std::string("event field ") + name + " is missing or not a string";
            return 1;
        }
    }
    for (const char *name : {"created_at", "kind"}) {
        if (!j.contains(name) || !j[name].is_number_integer()) {
            str_error = std::string("event field ") + name + " is missing or not an integer";
            return 1;
        }
    }
    if (!j.contains("tags") || !j["tags"].is_array()) {
        str_error = "event tags are missing or not an array";
        return 1;
    }
    Event out;
    for (const auto &tag : j["tags"]) {
        if (!tag.is_array()) {
            str_error = "event tag is not an array";
            return 1;
        }
        std::vector<std::string> values;
        for (const auto &value : tag) {
            if (!value.is_string()) {
                str_error = "event tag value is not a string";
                return 1;
            }
            values.push_back(value.get<std::string>());
        }
        out.tags.push_back(std::move(values));
    }
    out.id = j["id"].get<std::string>();
    out.pubkey = j["pubkey"].get<std::string>();
    out.created_at = j["created_at"].get<int64_t>();
    out.kind = j["kind"].get<int64_t>();
    out.content = j["content"].get<std::string>();
    out.sig = j["sig"].get<std::string>();
    event = std::move(out);
    return 0;
}

int derivedXonlyPubkey(std::string &pubkey_hex, const secp256k1_context *ctx,
                       const unsigned char *pubkey33)
{
    secp256k1_pubkey pubkey;
    secp256k1_xonly_pubkey xonly;
    unsigned char tweak[32], out[32];
    if (!secp256k1_ec_pubkey_parse(ctx, &pubkey, pubkey33, 33) ||
        0 != tweakOf(tweak, ctx, pubkey33) || !secp256k1_ec_pubkey_tweak_add(ctx, &pubkey, tweak) ||
        !secp256k1_xonly_pubkey_from_pubkey(ctx, &xonly, nullptr, &pubkey) ||
        !secp256k1_xonly_pubkey_serialize(ctx, out, &xonly)) {
        return 1;
    }
    pubkey_hex = hex_str(out, sizeof(out));
    return 0;
}

int derivedSeckey(unsigned char *out32, const secp256k1_context *ctx, const unsigned char *seckey32)
{
    secp256k1_pubkey pubkey;
    unsigned char pubkey33[33], tweak[32];
    size_t len = sizeof(pubkey33);
    if (!secp256k1_ec_pubkey_create(ctx, &pubkey, seckey32) ||
        !secp256k1_ec_pubkey_serialize(ctx, pubkey33, &len, &pubkey, SECP256K1_EC_COMPRESSED) ||
        0 != tweakOf(tweak, ctx, pubkey33)) {
        return 1;
    }
    std::memcpy(out32, seckey32, 32);
    return secp256k1_ec_seckey_tweak_add(ctx, out32, tweak) ? 0 : 1;
}

} // namespace nostr
} // namespace bsx
