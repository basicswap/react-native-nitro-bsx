/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "wallet/xmr/epee.h"

#include <cstring>

namespace bsx {
namespace xmr {
namespace epee {
namespace {

constexpr uint32_t SIGNATURE_A = 0x01011101;
constexpr uint32_t SIGNATURE_B = 0x01020101;
constexpr uint8_t FORMAT_VERSION = 1;
constexpr int MAX_DEPTH = 100;
// An empty object is one byte, so a 64 MiB reply could otherwise hold tens of millions of values
constexpr size_t MAX_VALUES = 1000000;
constexpr uint8_t FLAG_ARRAY = 0x80;

enum Types : uint8_t {
    INT64 = 1,
    INT32,
    INT16,
    INT8,
    UINT64,
    UINT32,
    UINT16,
    UINT8,
    DOUBLE,
    STRING,
    BOOL,
    OBJECT,
    ARRAY,
};

size_t minSize(uint8_t type)
{
    switch (type) {
        case INT64:
        case UINT64:
        case DOUBLE:
            return 8;
        case INT32:
        case UINT32:
            return 4;
        case INT16:
        case UINT16:
            return 2;
        default:
            return 1;
    }
}

class Reader {
  public:
    explicit Reader(std::span<const unsigned char> data) : m_data(data) {}

    bool header()
    {
        uint64_t a{0}, b{0}, version{0};
        if (!little(a, 4) || !little(b, 4) || !little(version, 1)) {
            return false;
        }
        if (a != SIGNATURE_A || b != SIGNATURE_B || version != FORMAT_VERSION) {
            return fail("not epee portable storage");
        }
        return true;
    }

    bool section(nlohmann::json &out, int depth)
    {
        if (depth > MAX_DEPTH) {
            return fail("nested too deep");
        }
        size_t count{0};
        if (!varint(count)) {
            return false;
        }
        if (count > remaining()) {
            return fail("more fields than bytes");
        }
        if (!countValues(count)) {
            return false;
        }
        out = nlohmann::json::object();
        while (count--) {
            uint64_t name_len{0};
            if (!little(name_len, 1)) {
                return false;
            }
            if (name_len == 0 || name_len > remaining()) {
                return fail("a field name is missing");
            }
            std::string name(reinterpret_cast<const char *>(m_data.data() + m_pos), name_len);
            m_pos += name_len;
            if (out.contains(name)) {
                return fail("duplicate field");
            }
            uint64_t type{0};
            if (!little(type, 1) || !entry(out[name], (uint8_t)type, depth)) {
                return false;
            }
        }
        return true;
    }

    std::string m_error;

  private:
    size_t remaining() const { return m_data.size() - m_pos; }

    bool countValues(size_t count)
    {
        if (count > MAX_VALUES - m_values) {
            return fail("too many values");
        }
        m_values += count;
        return true;
    }

    bool fail(const char *error)
    {
        if (m_error.empty()) {
            m_error = error;
        }
        return false;
    }

    bool little(uint64_t &v, size_t size)
    {
        if (remaining() < size) {
            return fail("truncated");
        }
        v = 0;
        for (size_t i = 0; i < size; ++i) {
            v |= (uint64_t)m_data[m_pos + i] << (8 * i);
        }
        m_pos += size;
        return true;
    }

    bool varint(size_t &v)
    {
        if (remaining() < 1) {
            return fail("truncated");
        }
        static constexpr size_t sizes[4] = {1, 2, 4, 8};
        uint64_t raw{0};
        if (!little(raw, sizes[m_data[m_pos] & 0x03])) {
            return false;
        }
        v = (size_t)(raw >> 2);
        return true;
    }

    bool entry(nlohmann::json &out, uint8_t type, int depth)
    {
        return type & FLAG_ARRAY ? array(out, type & ~FLAG_ARRAY, depth) : value(out, type, depth);
    }

    bool value(nlohmann::json &out, uint8_t type, int depth)
    {
        uint64_t v{0};
        switch (type) {
            case INT64:
            case INT32:
            case INT16:
            case INT8: {
                const size_t size = minSize(type);
                if (!little(v, size)) {
                    return false;
                }
                if (size < 8 && (v >> (8 * size - 1)) & 1) {
                    v |= ~uint64_t{0} << (8 * size);
                }
                out = (int64_t)v;
                return true;
            }
            case UINT64:
            case UINT32:
            case UINT16:
            case UINT8:
                if (!little(v, minSize(type))) {
                    return false;
                }
                out = v;
                return true;
            case DOUBLE: {
                if (!little(v, 8)) {
                    return false;
                }
                double d;
                memcpy(&d, &v, sizeof(d));
                out = d;
                return true;
            }
            case STRING: {
                size_t len{0};
                if (!varint(len)) {
                    return false;
                }
                if (len > remaining()) {
                    return fail("a string runs past the end");
                }
                out = nlohmann::json::binary(std::vector<std::uint8_t>(
                    m_data.begin() + m_pos, m_data.begin() + m_pos + len));
                m_pos += len;
                return true;
            }
            case BOOL:
                if (!little(v, 1)) {
                    return false;
                }
                if (v > 1) {
                    return fail("a bool isn't 0 or 1");
                }
                out = v == 1;
                return true;
            case OBJECT:
                return section(out, depth + 1);
            case ARRAY: {
                uint64_t inner{0};
                if (!little(inner, 1)) {
                    return false;
                }
                if (!(inner & FLAG_ARRAY)) {
                    return fail("an array entry isn't an array");
                }
                return array(out, (uint8_t)inner & ~FLAG_ARRAY, depth + 1);
            }
            default:
                return fail("unknown entry type");
        }
    }

    bool array(nlohmann::json &out, uint8_t type, int depth)
    {
        if (depth > MAX_DEPTH) {
            return fail("nested too deep");
        }
        size_t count{0};
        if (!varint(count)) {
            return false;
        }
        if (count > remaining() / minSize(type)) {
            return fail("more elements than bytes");
        }
        if (!countValues(count)) {
            return false;
        }
        out = nlohmann::json::array();
        while (count--) {
            nlohmann::json element;
            if (!value(element, type, depth)) {
                return false;
            }
            out.push_back(std::move(element));
        }
        return true;
    }

    std::span<const unsigned char> m_data;
    size_t m_pos{0};
    size_t m_values{0};
};

class Writer {
  public:
    std::vector<unsigned char> m_out;
    std::string m_error;

    void little(uint64_t v, size_t size)
    {
        for (size_t i = 0; i < size; ++i) {
            m_out.push_back((unsigned char)(v >> (8 * i)));
        }
    }

    bool varint(uint64_t v)
    {
        if (v <= 63) {
            little(v << 2, 1);
        } else if (v <= 16383) {
            little((v << 2) | 1, 2);
        } else if (v <= 1073741823) {
            little((v << 2) | 2, 4);
        } else if (v <= 4611686018427387903ULL) {
            little((v << 2) | 3, 8);
        } else {
            return fail("a size is too big");
        }
        return true;
    }

    bool section(const nlohmann::json &object)
    {
        if (!varint(object.size())) {
            return false;
        }
        for (const auto &[name, field] : object.items()) {
            if (name.empty() || name.size() > 255) {
                return fail("a field name isn't 1 to 255 bytes");
            }
            uint8_t type{0};
            if (!typeOf(type, field)) {
                return false;
            }
            m_out.push_back((unsigned char)name.size());
            m_out.insert(m_out.end(), name.begin(), name.end());
            m_out.push_back(type);
            if (!(type & FLAG_ARRAY) ? !value(field) : !array(field)) {
                return false;
            }
        }
        return true;
    }

  private:
    bool fail(const char *error)
    {
        if (m_error.empty()) {
            m_error = error;
        }
        return false;
    }

    bool typeOf(uint8_t &type, const nlohmann::json &field)
    {
        if (field.is_number_unsigned()) {
            type = UINT64;
        } else if (field.is_number_integer()) {
            type = INT64;
        } else if (field.is_number_float()) {
            type = DOUBLE;
        } else if (field.is_boolean()) {
            type = BOOL;
        } else if (field.is_binary() || field.is_string()) {
            type = STRING;
        } else if (field.is_object()) {
            type = OBJECT;
        } else if (field.is_array()) {
            if (field.empty()) {
                return fail("an empty array has no element type");
            }
            uint8_t element{0};
            if (!typeOf(element, field.front())) {
                return false;
            }
            for (const auto &e : field) {
                uint8_t other{0};
                if (!typeOf(other, e) || other != element) {
                    return fail("an array mixes element types");
                }
            }
            type = element & FLAG_ARRAY ? ARRAY | FLAG_ARRAY : element | FLAG_ARRAY;
        } else {
            return fail("a field has no epee type");
        }
        return true;
    }

    bool value(const nlohmann::json &field)
    {
        if (field.is_number_unsigned()) {
            little(field.get<uint64_t>(), 8);
        } else if (field.is_number_integer()) {
            little((uint64_t)field.get<int64_t>(), 8);
        } else if (field.is_number_float()) {
            const double d = field.get<double>();
            uint64_t v;
            memcpy(&v, &d, sizeof(v));
            little(v, 8);
        } else if (field.is_boolean()) {
            m_out.push_back(field.get<bool>() ? 1 : 0);
        } else if (field.is_binary()) {
            const auto &bytes = field.get_binary();
            if (!varint(bytes.size())) {
                return false;
            }
            m_out.insert(m_out.end(), bytes.begin(), bytes.end());
        } else if (field.is_string()) {
            const auto &text = field.get_ref<const std::string &>();
            if (!varint(text.size())) {
                return false;
            }
            m_out.insert(m_out.end(), text.begin(), text.end());
        } else if (field.is_object()) {
            return section(field);
        } else if (field.is_array()) {
            uint8_t type{0};
            if (!typeOf(type, field)) {
                return false;
            }
            m_out.push_back(type);
            return array(field);
        }
        return true;
    }

    bool array(const nlohmann::json &field)
    {
        if (!varint(field.size())) {
            return false;
        }
        for (const auto &e : field) {
            if (!value(e)) {
                return false;
            }
        }
        return true;
    }
};

} // namespace

int fromBinary(nlohmann::json &out, std::span<const unsigned char> data, std::string &str_error)
{
    Reader reader(data);
    if (!reader.header() || !reader.section(out, 0)) {
        str_error = reader.m_error;
        return 1;
    }
    return 0;
}

int toBinary(std::vector<unsigned char> &out, const nlohmann::json &object, std::string &str_error)
{
    if (!object.is_object()) {
        str_error = "not an object";
        return 1;
    }
    Writer writer;
    writer.little(SIGNATURE_A, 4);
    writer.little(SIGNATURE_B, 4);
    writer.little(FORMAT_VERSION, 1);
    if (!writer.section(object)) {
        str_error = writer.m_error;
        return 1;
    }
    out = std::move(writer.m_out);
    return 0;
}

} // namespace epee
} // namespace xmr
} // namespace bsx
