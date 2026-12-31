/*Copyright (c) 2025-2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "messages_npb.h"
#include "crypto/common.h"
#include "crypto/util.h"
#include "util/int.h"
#include "util/log.h"

#include <algorithm>
#include <cctype>
#include <climits>
#include <cstring>
#include <tuple>
#include <typeinfo>

namespace bsx {
namespace npb {

int push_varint(std::vector<unsigned char> &out, int64_t i)
{
    int nb = 0;
    while (i > 0x7F) {
        out.push_back((i & 0x7F) | 0x80);
        i = i >> 7;
        nb++;
    }
    out.push_back(i);
    return nb + 1;
}

int CoinPrices::unpack(std::map<int, int64_t> &out) const
{
    out.clear();
    size_t o = 0;
    while (o < prices.size()) {
        int64_t coin_id, price;
        int nb = decode_varint(coin_id, prices.data() + o, prices.size() - o);
        if (nb < 1) {
            LOGE("CoinPrices: bad coin id.");
            return 1;
        }
        o += nb;
        nb = decode_varint(price, prices.data() + o, prices.size() - o);
        if (nb < 1) {
            LOGE("CoinPrices: bad price.");
            return 1;
        }
        o += nb;
        if (coin_id < 1 || coin_id > INT_MAX) {
            LOGE("CoinPrices: coin id out of range.");
            return 1;
        }
        if (price < 1) {
            LOGE("CoinPrices: price out of range.");
            return 1;
        }
        out[(int)coin_id] = price;
    }
    return 0;
}

static void push_string(std::vector<unsigned char> &out, const std::string &s)
{
    push_varint(out, s.size());
    out.insert(out.end(), s.begin(), s.end());
}

namespace {
const int64_t MAX_FEE_BPS = 10000;

class Reader {
  public:
    Reader(const unsigned char *data, size_t size) : m_data(data), m_size(size) {}
    bool done() const { return m_o >= m_size; }
    size_t left() const { return m_size - m_o; }
    bool readInt(int64_t &v)
    {
        int nb = decode_varint(v, m_data + m_o, m_size - m_o);
        if (nb < 1) {
            return false;
        }
        m_o += nb;
        return true;
    }
    bool readCount(int64_t &n) { return readInt(n) && n >= 0 && (size_t)n <= left(); }
    bool readId(int &v, int64_t min)
    {
        int64_t i;
        if (!readInt(i) || i < min || i > INT_MAX) {
            return false;
        }
        v = (int)i;
        return true;
    }
    bool readString(std::string &s)
    {
        int64_t len;
        if (!readCount(len)) {
            return false;
        }
        s.assign((const char *)m_data + m_o, len);
        m_o += len;
        return true;
    }
    bool readBody(Reader &body)
    {
        int64_t len;
        if (!readCount(len)) {
            return false;
        }
        body = Reader(m_data + m_o, len);
        m_o += len;
        return true;
    }
    bool readParties(std::vector<int> &parties)
    {
        int64_t n;
        if (!readCount(n)) {
            return false;
        }
        for (int64_t i = 0; i < n; i++) {
            int party;
            if (!readId(party, FEE_PARTY_APP) || party > FEE_PARTY_PROVIDER) {
                return false;
            }
            parties.push_back(party);
        }
        return true;
    }

  private:
    const unsigned char *m_data;
    size_t m_size;
    size_t m_o{0};
};

void push_parties(std::vector<unsigned char> &out, const std::vector<int> &parties)
{
    push_varint(out, parties.size());
    for (int party : parties) {
        push_varint(out, party);
    }
}

bool readFeeSpec(Reader &reader, FeeSpec &fee, const FeeRule &rule, int version)
{
    if (!(reader.readId(fee.coin, 1) && (fee.coin == rule.coin_a || fee.coin == rule.coin_b) &&
          reader.readInt(fee.bps) && fee.bps >= 1 && fee.bps <= MAX_FEE_BPS &&
          reader.readString(fee.desc) && reader.readParties(fee.payer) &&
          reader.readString(fee.address) && !fee.address.empty())) {
        return false;
    }
    fee.view_key.clear();
    if (version < SETTINGS_VERSION_REFERRERS &&
        !(reader.readString(fee.view_key) &&
          (fee.view_key.empty() ||
           (fee.view_key.size() == 64 && std::all_of(
                                             fee.view_key.begin(), fee.view_key.end(),
                                             [](unsigned char c) { return std::isxdigit(c); }))))) {
        return false;
    }
    if (!reader.readId(fee.tx, 0) || fee.tx > FEE_LOCK_B_SPEND) {
        return false;
    }
    if (version < SETTINGS_VERSION_REFERRERS) {
        return true;
    }
    int64_t referrers;
    if (!reader.readInt(referrers) || (referrers != 0 && referrers != 1)) {
        return false;
    }
    fee.referrers = referrers == 1;
    return true;
}

bool readFeeRule(Reader &reader, FeeRule &rule, int version)
{
    int64_t collapse, n;
    if (!reader.readId(rule.coin_a, 0) || !reader.readId(rule.coin_b, 0) ||
        !reader.readInt(rule.priority) || rule.priority < 0 || !reader.readParties(rule.payer) ||
        !reader.readInt(collapse) || (collapse != 0 && collapse != 1) ||
        !reader.readInt(rule.raise_max_bps) || rule.raise_max_bps < 0 ||
        rule.raise_max_bps > MAX_FEE_BPS || !reader.readCount(n)) {
        return false;
    }
    rule.collapse = collapse == 1;
    for (int64_t i = 0; i < n; i++) {
        FeeSpec fee;
        if (!readFeeSpec(reader, fee, rule, version)) {
            return false;
        }
        rule.fees.push_back(std::move(fee));
    }
    return reader.done();
}
} // namespace

bool validReferrer(const std::string &referrer)
{
    return referrer.size() <= MAX_REFERRER_BYTES &&
           std::all_of(referrer.begin(), referrer.end(), [](unsigned char c) {
               return c < 0x80 && (std::isalnum(c) || c == '.' || c == '_' || c == '-');
           });
}

int packFeeOutputs(std::vector<unsigned char> &out, const std::vector<FeeOutput> &outputs)
{
    out.clear();
    for (const auto &output : outputs) {
        push_varint(out, output.payer);
        push_varint(out, output.lock);
        push_varint(out, output.coin);
        push_string(out, output.address);
        push_varint(out, output.amount);
        push_string(out, output.desc);
    }
    return 0;
}

static bool readFeeOutput(Reader &reader, FeeOutput &output)
{
    return reader.readId(output.payer, FEE_PARTY_APP) && output.payer <= FEE_PARTY_PROVIDER &&
           reader.readId(output.lock, FEE_LOCK_A) && output.lock <= FEE_LOCK_B_SPEND &&
           reader.readId(output.coin, 1) && reader.readString(output.address) &&
           !output.address.empty() && reader.readInt(output.amount) && output.amount >= 1 &&
           reader.readString(output.desc);
}

int unpackFeeOutputs(std::vector<FeeOutput> &out, const std::vector<unsigned char> &data)
{
    out.clear();
    Reader reader(data.data(), data.size());
    while (!reader.done()) {
        FeeOutput output;
        if (!readFeeOutput(reader, output)) {
            LOGE("Malformed fee outputs.");
            return 1;
        }
        out.push_back(std::move(output));
    }
    return 0;
}

int packCoreTokenFees(std::vector<unsigned char> &out, const std::vector<CoreTokenFee> &fees)
{
    out.clear();
    for (const auto &fee : fees) {
        std::vector<unsigned char> packed;
        packFeeOutputs(packed, {fee.fee});
        out.insert(out.end(), packed.begin(), packed.end());
        push_varint(out, fee.tokens);
    }
    return 0;
}

int unpackCoreTokenFees(std::vector<CoreTokenFee> &out, const std::vector<unsigned char> &data)
{
    out.clear();
    Reader reader(data.data(), data.size());
    while (!reader.done()) {
        CoreTokenFee fee;
        if (!readFeeOutput(reader, fee.fee) || !reader.readInt(fee.tokens) || fee.tokens < 0) {
            LOGE("Malformed CoreToken fees.");
            return 1;
        }
        out.push_back(std::move(fee));
    }
    return 0;
}

int ServerSettings::packFeeRules(std::vector<unsigned char> &out, const std::vector<FeeRule> &rules,
                                 int version)
{
    if (version != SETTINGS_VERSION_FEE_TX && version != SETTINGS_VERSION_REFERRERS) {
        return 1;
    }
    std::vector<std::vector<unsigned char>> bodies;
    for (const auto &rule : rules) {
        std::vector<unsigned char> body;
        push_varint(body, std::min(rule.coin_a, rule.coin_b));
        push_varint(body, std::max(rule.coin_a, rule.coin_b));
        push_varint(body, rule.priority);
        push_parties(body, rule.payer);
        push_varint(body, rule.collapse ? 1 : 0);
        push_varint(body, rule.raise_max_bps);
        push_varint(body, rule.fees.size());
        for (const auto &fee : rule.fees) {
            push_varint(body, fee.coin);
            push_varint(body, fee.bps);
            push_string(body, fee.desc);
            push_parties(body, fee.payer);
            push_string(body, fee.address);
            // Layout 4 goes to apps, which leave the XMR lock-B fee checks to the glue
            if (version < SETTINGS_VERSION_REFERRERS) {
                push_string(body, fee.view_key);
            }
            push_varint(body, fee.tx);
            if (version >= SETTINGS_VERSION_REFERRERS) {
                push_varint(body, fee.referrers ? 1 : 0);
            }
        }
        bodies.push_back(std::move(body));
    }
    std::sort(bodies.begin(), bodies.end());
    out.clear();
    for (const auto &body : bodies) {
        push_varint(out, body.size());
        out.insert(out.end(), body.begin(), body.end());
    }
    return 0;
}

int ServerSettings::unpackFeeRules(std::vector<FeeRule> &out) const
{
    out.clear();
    if (version != SETTINGS_VERSION_FEE_TX && version != SETTINGS_VERSION_REFERRERS) {
        LOGE("ServerSettings: unknown version %d.", version);
        return 1;
    }
    Reader outer(fee_rules.data(), fee_rules.size());
    while (!outer.done()) {
        Reader body(nullptr, 0);
        FeeRule rule;
        if (!outer.readBody(body) || !readFeeRule(body, rule, version)) {
            LOGE("ServerSettings: malformed fee rules.");
            return 1;
        }
        out.push_back(std::move(rule));
    }
    return 0;
}

int ServerSettings::hash(std::vector<unsigned char> &out) const
{
    std::vector<unsigned char> bytes;
    if (0 != to_bytes(bytes)) {
        return 1;
    }
    unsigned char h[32];
    sha256(h, bytes.data(), bytes.size());
    out.resize(20);
    ripemd160(out.data(), h, 32);
    return 0;
}

static int get_map(const std::vector<Field> *&out, const NonProtobuf *instance)
{
    if (typeid(*instance) == typeid(Handshake)) {
        out = &Handshake_map;
        return 0;
    }
    if (typeid(*instance) == typeid(ServerSettings)) {
        out = &ServerSettings_map;
        return 0;
    }
    if (typeid(*instance) == typeid(BridgedOffer)) {
        out = &BridgedOffer_map;
        return 0;
    }
    if (typeid(*instance) == typeid(BridgeAccept)) {
        out = &BridgeAccept_map;
        return 0;
    }
    if (typeid(*instance) == typeid(PrivateOffer)) {
        out = &PrivateOffer_map;
        return 0;
    }
    if (typeid(*instance) == typeid(PrivateAccept)) {
        out = &PrivateAccept_map;
        return 0;
    }
    if (typeid(*instance) == typeid(SwapLockSigs)) {
        out = &SwapLockSigs_map;
        return 0;
    }
    if (typeid(*instance) == typeid(DebugCoins)) {
        out = &DebugCoins_map;
        return 0;
    }
    if (typeid(*instance) == typeid(SwapRequest)) {
        out = &SwapRequest_map;
        return 0;
    }
    if (typeid(*instance) == typeid(SwapSetup)) {
        out = &SwapSetup_map;
        return 0;
    }
    if (typeid(*instance) == typeid(SwapSign)) {
        out = &SwapSign_map;
        return 0;
    }
    if (typeid(*instance) == typeid(RequestRevoke)) {
        out = &RequestRevoke_map;
        return 0;
    }
    if (typeid(*instance) == typeid(BridgedOfferRevoke)) {
        out = &BridgedOfferRevoke_map;
        return 0;
    }
    if (typeid(*instance) == typeid(SwapRelease)) {
        out = &SwapRelease_map;
        return 0;
    }
    if (typeid(*instance) == typeid(BlockHeader)) {
        out = &BlockHeader_map;
        return 0;
    }
    if (typeid(*instance) == typeid(Ack)) {
        out = &Ack_map;
        return 0;
    }
    if (typeid(*instance) == typeid(CoinPrices)) {
        out = &CoinPrices_map;
        return 0;
    }
    if (typeid(*instance) == typeid(HeaderRootRequest)) {
        out = &HeaderRootRequest_map;
        return 0;
    }
    if (typeid(*instance) == typeid(OffersEstimateRequest)) {
        out = &OffersEstimateRequest_map;
        return 0;
    }
    if (typeid(*instance) == typeid(OffersEstimate)) {
        out = &OffersEstimate_map;
        return 0;
    }
    if (typeid(*instance) == typeid(HeaderRoot)) {
        out = &HeaderRoot_map;
        return 0;
    }
    if (typeid(*instance) == typeid(SwapRecoveryRequest)) {
        out = &SwapRecoveryRequest_map;
        return 0;
    }
    if (typeid(*instance) == typeid(SwapRecovery)) {
        out = &SwapRecovery_map;
        return 0;
    }
    if (typeid(*instance) == typeid(SwapEnded)) {
        out = &SwapEnded_map;
        return 0;
    }
    if (typeid(*instance) == typeid(RefundHandover)) {
        out = &RefundHandover_map;
        return 0;
    }
    if (typeid(*instance) == typeid(CoreTokens)) {
        out = &CoreTokens_map;
        return 0;
    }
    if (typeid(*instance) == typeid(KeepAlive)) {
        out = &KeepAlive_map;
        return 0;
    }

    return 1;
}

const Field *find_field(const std::vector<Field> *fields, size_t field_num)
{
    for (const auto &field : *fields) {
        if (field_num == field.m_num) {
            return &field;
        }
    }
    return NULL;
}

int NonProtobuf::from_bytes(const unsigned char *data, size_t data_len)
{
    const std::vector<Field> *fields;
    if (0 != get_map(fields, this)) {
        LOGE("NonProtobuf, get_map: Unknown class type.");
        return 1;
    }

    size_t o = 0;
    while (o < data_len) {
        int64_t tag;
        int lv = decode_varint(tag, data + o, data_len - o);
        if (lv < 1) {
            LOGE("NonProtobuf: decode_varint failed.");
            return 1;
        }
        o += lv;
        size_t wire_type = tag & 7;
        size_t field_num = tag >> 3;
        const Field *field = find_field(fields, field_num);
        if (!field) {
            LOGE("NonProtobuf: Unknown field num %zu.", field_num);
            return 1;
        }
        if (field->m_type != wire_type) {
            LOGE("NonProtobuf: Mismatched field type %zu, %zu.", field->m_type, wire_type);
            return 1;
        }
        if (wire_type == NPB_INT && field->m_type_variant == NPB_INT64) {
            int64_t NonProtobuf::*pm = (int64_t NonProtobuf::*)field->m_member_p;
            lv = decode_varint(this->*pm, data + o, data_len - o);
            if (lv < 1) {
                LOGE("NonProtobuf: decode_varint failed.");
                return 1;
            }
            o += lv;
        } else if (wire_type == NPB_INT) {
            int NonProtobuf::*pm = (int NonProtobuf::*)field->m_member_p;
            lv = decode_varint((uint32_t &)(this->*pm), data + o, data_len - o);
            if (lv < 1) {
                LOGE("NonProtobuf: decode_varint failed.");
                return 1;
            }
            o += lv;
        } else if (wire_type == NPB_BYTES) {
            int64_t data_size;
            lv = decode_varint(data_size, data + o, data_len - o);
            if (lv < 1) {
                LOGE("NonProtobuf: decode_varint failed.");
                return 1;
            }
            if (data_size < 1) {
                LOGE("NonProtobuf: Invalid data_size.");
                return 1;
            }
            o += lv;
            if (data_size > (int64_t)(data_len - o)) {
                LOGE("NonProtobuf: Invalid data_size.");
                return 1;
            }
            unsigned char *p_data{nullptr};
            if (field->m_type_variant == NPB_STR) {
                std::string &value = this->*((std::string NonProtobuf::*)field->m_member_p);
                value.resize(data_size);
                p_data = (unsigned char *)value.data();
            } else {
                std::vector<unsigned char> &value =
                    this->*((std::vector<unsigned char> NonProtobuf::*)field->m_member_p);
                value.resize(data_size);
                p_data = value.data();
            }
            if (p_data && data_size) {
                memcpy(p_data, data + o, data_size);
            }
            o += data_size;
        } else {
            LOGE("NonProtobuf: Unknown field type");
            return 1;
        }
    }

    return 0;
}

int NonProtobuf::to_bytes(std::vector<unsigned char> &out, bool append) const
{
    const std::vector<Field> *fields;
    if (0 != get_map(fields, this)) {
        LOGE("NonProtobuf: Unknown class type");
        return 1;
    }
    if (!append) {
        out.resize(0);
    }
    for (const auto &field : *fields) {
        int tag = (field.m_num << 3) | field.m_type;
        if (field.m_type == NPB_INT) {
            if (field.m_type_variant == NPB_INT64) {
                int64_t NonProtobuf::*pm = (int64_t NonProtobuf::*)field.m_member_p;
                if (field.m_omit_zero && this->*pm == 0) {
                    continue;
                }
                push_varint(out, tag);
                push_varint(out, this->*pm); // value
            } else {
                int NonProtobuf::*pm = (int NonProtobuf::*)field.m_member_p;
                if (field.m_omit_zero && this->*pm == 0) {
                    continue;
                }
                push_varint(out, tag);
                push_varint(out, this->*pm); // value
            }
        } else if (field.m_type == NPB_BYTES && field.m_type_variant == NPB_STR) {
            const std::string &value = this->*((const std::string NonProtobuf::*)field.m_member_p);
            if (value.size() < 1) {
                continue;
            }
            push_varint(out, tag);
            push_varint(out, value.size());
            size_t o = out.size();
            out.resize(o + value.size());
            memcpy(out.data() + o, value.data(), value.size());
        } else if (field.m_type == NPB_BYTES) {
            const std::vector<unsigned char> &value =
                this->*((const std::vector<unsigned char> NonProtobuf::*)field.m_member_p);
            if (value.size() < 1) {
                continue;
            }
            push_varint(out, tag);
            push_varint(out, value.size());
            size_t o = out.size();
            out.resize(o + value.size());
            if (value.size()) {
                memcpy(out.data() + o, value.data(), value.size());
            }
        } else {
            LOGE("NonProtobuf: Unknown field type");
            return 1;
        }
    }
    return 0;
}

int SwapRequest::ownershipCommitment(unsigned char *out,
                                     const std::vector<unsigned char> &server_pubkey,
                                     const std::vector<unsigned char> &app_pkh) const
{
    const bool names_app = protocol_version >= PROTOCOL_PROOF_NAMES_APP;
    if (names_app && app_pkh.size() != 20) {
        return 1;
    }
    SwapRequest unsigned_request(*this);
    unsigned_request.ownership_proof.clear();
    const std::string tag = names_app ? "mbsx app ownership proof" : "mbsx ownership proof";
    std::vector<unsigned char> data(tag.begin(), tag.end());
    data.insert(data.end(), server_pubkey.begin(), server_pubkey.end());
    if (names_app) {
        data.insert(data.end(), app_pkh.begin(), app_pkh.end());
    }
    if (0 != unsigned_request.to_bytes(data, true)) {
        return 1;
    }
    return sha256(out, data.data(), data.size());
}

static int providerContext(std::vector<unsigned char> &context, const NonProtobuf &msg,
                           const std::vector<Field> &fields, std::initializer_list<int> covered)
{
    context.clear();
    for (int num : covered) {
        const auto field = std::find_if(fields.begin(), fields.end(),
                                        [num](const Field &f) { return f.m_num == num; });
        if (field == fields.end()) {
            return 1;
        }
        if (field->m_type == NPB_INT) {
            const int64_t value =
                field->m_type_variant == NPB_INT64
                    ? msg.*((const int64_t NonProtobuf::*)field->m_member_p)
                    : (int64_t)(msg.*((const int NonProtobuf::*)field->m_member_p));
            unsigned char le[8];
            WriteLE64(le, (uint64_t)value);
            context.insert(context.end(), le, le + 8);
            continue;
        }
        const unsigned char *data;
        size_t size;
        if (field->m_type_variant == NPB_STR) {
            const std::string &value = msg.*((const std::string NonProtobuf::*)field->m_member_p);
            data = (const unsigned char *)value.data();
            size = value.size();
        } else {
            const std::vector<unsigned char> &value =
                msg.*((const std::vector<unsigned char> NonProtobuf::*)field->m_member_p);
            data = value.data();
            size = value.size();
        }
        unsigned char le[4];
        WriteLE32(le, (uint32_t)size);
        context.insert(context.end(), le, le + 4);
        context.insert(context.end(), data, data + size);
    }
    return 0;
}

int providerOfferContext(std::vector<unsigned char> &context, const PrivateOffer &offer)
{
    return providerContext(context, offer, PrivateOffer_map,
                           {2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 14, 15, 16, 17, 18});
}

int providerProofHash(unsigned char *hash, const char *message,
                      const std::vector<unsigned char> &key,
                      const std::vector<unsigned char> &context)
{
    std::vector<unsigned char> preimage(message, message + strlen(message));
    preimage.insert(preimage.end(), key.begin(), key.end());
    preimage.insert(preimage.end(), context.begin(), context.end());
    return sha256(hash, preimage.data(), preimage.size());
}

int providerSetupContext(std::vector<unsigned char> &context, const SwapSetup &setup)
{
    return providerContext(
        context, setup, SwapSetup_map,
        {2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25});
}

int payloadId(std::vector<unsigned char> &out, int msg_type,
              const std::vector<unsigned char> &smsg_id, const unsigned char *msg_data,
              size_t msg_len)
{
    if (smsg_id.size() < 8) {
        return 1;
    }
    static const char tag[] = "mbsx payload id";
    std::vector<unsigned char> hashed(tag, tag + sizeof(tag) - 1);
    hashed.push_back((unsigned char)msg_type);
    size_t o = 0;
    while (o < msg_len) {
        const size_t start = o;
        int64_t tag_num;
        int lv = decode_varint(tag_num, msg_data + o, msg_len - o);
        if (lv < 1) {
            return 1;
        }
        o += lv;
        int64_t value;
        lv = decode_varint(value, msg_data + o, msg_len - o);
        if (lv < 1) {
            return 1;
        }
        o += lv;
        if ((tag_num & 7) == NPB_BYTES) {
            if (value < 0 || (uint64_t)value > msg_len - o) {
                return 1;
            }
            o += value;
        } else if ((tag_num & 7) != NPB_INT) {
            return 1;
        }
        // The relaying glue sets provider_reliability
        if (msg_type == GLUE_PRIVATE_OFFER && (tag_num >> 3) == 13) {
            continue;
        }
        hashed.insert(hashed.end(), msg_data + start, msg_data + o);
    }
    unsigned char hash[20];
    if (0 != ripemd160(hash, hashed.data(), hashed.size())) {
        return 1;
    }
    out.assign(smsg_id.begin(), smsg_id.begin() + 8);
    out.insert(out.end(), hash, hash + sizeof(hash));
    return 0;
}
const char *to_str(int message_type)
{
    switch (message_type) {
        case GLUE_HANDSHAKE:
            return "GLUE_HANDSHAKE";
        case GLUE_DEBUG_DATA:
            return "GLUE_DEBUG_DATA";
        case GLUE_SWAP_REQUEST:
            return "GLUE_SWAP_REQUEST";
        case GLUE_SWAP_SETUP:
            return "GLUE_SWAP_SETUP";
        case GLUE_SWAP_SIGN:
            return "GLUE_SWAP_SIGN";
        case GLUE_SWAP_RELEASE:
            return "GLUE_SWAP_RELEASE";
        case GLUE_BLOCK_HEADER:
            return "GLUE_BLOCK_HEADER";
        case GLUE_ACK:
            return "GLUE_ACK";
        case GLUE_COIN_PRICES:
            return "GLUE_COIN_PRICES";
        case GLUE_BRIDGED_OFFER:
            return "GLUE_BRIDGED_OFFER";
        case GLUE_BRIDGE_ACCEPT:
            return "GLUE_BRIDGE_ACCEPT";
        case GLUE_REQUEST_REVOKE:
            return "GLUE_REQUEST_REVOKE";
        case GLUE_BRIDGED_OFFER_REVOKE:
            return "GLUE_BRIDGED_OFFER_REVOKE";
        case GLUE_HEADER_ROOT_REQUEST:
            return "GLUE_HEADER_ROOT_REQUEST";
        case GLUE_HEADER_ROOT:
            return "GLUE_HEADER_ROOT";
        case GLUE_PRIVATE_OFFER:
            return "GLUE_PRIVATE_OFFER";
        case GLUE_PRIVATE_ACCEPT:
            return "GLUE_PRIVATE_ACCEPT";
        case GLUE_SWAP_LOCK_SIGS:
            return "GLUE_SWAP_LOCK_SIGS";
        case GLUE_OFFERS_ESTIMATE_REQUEST:
            return "GLUE_OFFERS_ESTIMATE_REQUEST";
        case GLUE_OFFERS_ESTIMATE:
            return "GLUE_OFFERS_ESTIMATE";
        case GLUE_SWAP_RECOVERY_REQUEST:
            return "GLUE_SWAP_RECOVERY_REQUEST";
        case GLUE_SWAP_RECOVERY:
            return "GLUE_SWAP_RECOVERY";
        case GLUE_SWAP_ENDED:
            return "GLUE_SWAP_ENDED";
        case GLUE_CORE_TOKENS:
            return "GLUE_CORE_TOKENS";
        case GLUE_KEEPALIVE:
            return "GLUE_KEEPALIVE";
        case GLUE_REFUND_HANDOVER:
            return "GLUE_REFUND_HANDOVER";
        default:
            break;
    }
    return "Unknown";
}

} // namespace npb
} // namespace bsx
