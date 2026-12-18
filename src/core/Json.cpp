// SPDX-License-Identifier: Apache-2.0
#include "contour/core/Json.h"

#include <charconv>
#include <cmath>
#include <cstdio>
#include <limits>

namespace contour::json {
namespace {

constexpr int kMaxDepth = 64;
constexpr size_t kMaxInputBytes = 16u * 1024u * 1024u;

bool isDigit(char c) { return c >= '0' && c <= '9'; }

void appendUtf8(std::string& out, uint32_t cp) {
    if (cp <= 0x7F) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FF) {
        out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp <= 0xFFFF) {
        out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else {
        out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
}

void escapeString(std::string& out, const std::string& s) {
    out.push_back('"');
    for (char raw : s) {
        const unsigned char c = static_cast<unsigned char>(raw);
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    out.push_back('"');
}

class Parser {
  public:
    explicit Parser(std::string_view text) : text_(text) {}

    Result<Value> parseDocument() {
        skipWs();
        auto v = parseValue(0);
        if (!v.isOk()) return v;
        skipWs();
        if (pos_ != text_.size()) return fail("trailing data at offset " + std::to_string(pos_));
        return v;
    }

  private:
    Result<Value> fail(const std::string& msg) const {
        return Result<Value>::fail(ErrorCode::ParseError, msg + " (offset " + std::to_string(pos_) + ")");
    }

    void skipWs() {
        while (pos_ < text_.size()) {
            const char c = text_[pos_];
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                ++pos_;
            } else {
                break;
            }
        }
    }

    bool consume(char expected) {
        if (pos_ < text_.size() && text_[pos_] == expected) {
            ++pos_;
            return true;
        }
        return false;
    }

    Result<Value> parseValue(int depth) {
        if (depth > kMaxDepth) return fail("nesting too deep");
        skipWs();
        if (pos_ >= text_.size()) return fail("unexpected end of input");
        const char c = text_[pos_];
        if (c == '{') return parseObject(depth);
        if (c == '[') return parseArray(depth);
        if (c == '"') {
            auto s = parseString();
            if (!s.isOk()) return Result<Value>::fail(s.error().code, s.error().message);
            return Result<Value>::ok(Value(s.take()));
        }
        if (c == 't') {
            if (text_.substr(pos_, 4) == "true") {
                pos_ += 4;
                return Result<Value>::ok(Value(true));
            }
            return fail("invalid literal");
        }
        if (c == 'f') {
            if (text_.substr(pos_, 5) == "false") {
                pos_ += 5;
                return Result<Value>::ok(Value(false));
            }
            return fail("invalid literal");
        }
        if (c == 'n') {
            if (text_.substr(pos_, 4) == "null") {
                pos_ += 4;
                return Result<Value>::ok(Value());
            }
            return fail("invalid literal");
        }
        if (c == '-' || isDigit(c)) return parseNumber();
        return fail("unexpected character");
    }

    Result<Value> parseObject(int depth) {
        ++pos_;  // '{'
        Value obj = Value::object();
        skipWs();
        if (consume('}')) return Result<Value>::ok(std::move(obj));
        while (true) {
            skipWs();
            if (pos_ >= text_.size() || text_[pos_] != '"') return fail("expected object key");
            auto key = parseString();
            if (!key.isOk()) return Result<Value>::fail(key.error().code, key.error().message);
            skipWs();
            if (!consume(':')) return fail("expected ':'");
            auto value = parseValue(depth + 1);
            if (!value.isOk()) return value;
            obj.set(key.value(), value.take());
            skipWs();
            if (consume(',')) continue;
            if (consume('}')) break;
            return fail("expected ',' or '}'");
        }
        return Result<Value>::ok(std::move(obj));
    }

    Result<Value> parseArray(int depth) {
        ++pos_;  // '['
        Value arr = Value::array();
        skipWs();
        if (consume(']')) return Result<Value>::ok(std::move(arr));
        while (true) {
            auto value = parseValue(depth + 1);
            if (!value.isOk()) return value;
            arr.push(value.take());
            skipWs();
            if (consume(',')) continue;
            if (consume(']')) break;
            return fail("expected ',' or ']'");
        }
        return Result<Value>::ok(std::move(arr));
    }

    Result<std::string> parseString() {
        if (!consume('"')) return Result<std::string>::fail(ErrorCode::ParseError, "expected string");
        std::string out;
        while (pos_ < text_.size()) {
            const unsigned char c = static_cast<unsigned char>(text_[pos_++]);
            if (c == '"') return Result<std::string>::ok(std::move(out));
            if (c != '\\') {
                if (c < 0x20) {
                    return Result<std::string>::fail(ErrorCode::ParseError, "raw control character in string");
                }
                out.push_back(static_cast<char>(c));
                continue;
            }
            if (pos_ >= text_.size()) {
                return Result<std::string>::fail(ErrorCode::ParseError, "truncated escape");
            }
            const char esc = text_[pos_++];
            switch (esc) {
                case '"': out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/': out.push_back('/'); break;
                case 'b': out.push_back('\b'); break;
                case 'f': out.push_back('\f'); break;
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                case 'u': {
                    auto cp = parseHex4();
                    if (!cp.isOk()) return Result<std::string>::fail(cp.error().code, cp.error().message);
                    uint32_t code = cp.value();
                    if (code >= 0xD800 && code <= 0xDBFF) {
                        // surrogate pair
                        if (pos_ + 1 < text_.size() && text_[pos_] == '\\' && text_[pos_ + 1] == 'u') {
                            pos_ += 2;
                            auto lo = parseHex4();
                            if (!lo.isOk()) return Result<std::string>::fail(lo.error().code, lo.error().message);
                            if (lo.value() >= 0xDC00 && lo.value() <= 0xDFFF) {
                                code = 0x10000 + ((code - 0xD800) << 10) + (lo.value() - 0xDC00);
                            } else {
                                return Result<std::string>::fail(ErrorCode::ParseError, "invalid surrogate pair");
                            }
                        } else {
                            return Result<std::string>::fail(ErrorCode::ParseError, "lone surrogate");
                        }
                    }
                    appendUtf8(out, code);
                    break;
                }
                default:
                    return Result<std::string>::fail(ErrorCode::ParseError, "unknown escape sequence");
            }
        }
        return Result<std::string>::fail(ErrorCode::ParseError, "unterminated string");
    }

    Result<uint32_t> parseHex4() {
        if (pos_ + 4 > text_.size()) {
            return Result<uint32_t>::fail(ErrorCode::ParseError, "truncated \\u escape");
        }
        uint32_t value = 0;
        for (int i = 0; i < 4; ++i) {
            const char c = text_[pos_++];
            value <<= 4;
            if (c >= '0' && c <= '9') {
                value |= static_cast<uint32_t>(c - '0');
            } else if (c >= 'a' && c <= 'f') {
                value |= static_cast<uint32_t>(c - 'a' + 10);
            } else if (c >= 'A' && c <= 'F') {
                value |= static_cast<uint32_t>(c - 'A' + 10);
            } else {
                return Result<uint32_t>::fail(ErrorCode::ParseError, "invalid hex digit");
            }
        }
        return Result<uint32_t>::ok(value);
    }

    Result<Value> parseNumber() {
        const size_t start = pos_;
        if (pos_ < text_.size() && text_[pos_] == '-') ++pos_;
        if (pos_ >= text_.size() || !isDigit(text_[pos_])) return fail("invalid number");
        while (pos_ < text_.size() && isDigit(text_[pos_])) ++pos_;
        bool isInteger = true;
        if (pos_ < text_.size() && text_[pos_] == '.') {
            isInteger = false;
            ++pos_;
            if (pos_ >= text_.size() || !isDigit(text_[pos_])) return fail("invalid fraction");
            while (pos_ < text_.size() && isDigit(text_[pos_])) ++pos_;
        }
        if (pos_ < text_.size() && (text_[pos_] == 'e' || text_[pos_] == 'E')) {
            isInteger = false;
            ++pos_;
            if (pos_ < text_.size() && (text_[pos_] == '+' || text_[pos_] == '-')) ++pos_;
            if (pos_ >= text_.size() || !isDigit(text_[pos_])) return fail("invalid exponent");
            while (pos_ < text_.size() && isDigit(text_[pos_])) ++pos_;
        }
        const std::string token(text_.substr(start, pos_ - start));
        if (isInteger) {
            int64_t value = 0;
            const auto res = std::from_chars(token.data(), token.data() + token.size(), value);
            if (res.ec == std::errc() && res.ptr == token.data() + token.size()) {
                return Result<Value>::ok(Value(value));
            }
            // вышли за int64 — сохраняем как double
        }
        double d = 0.0;
        const auto res = std::from_chars(token.data(), token.data() + token.size(), d);
        if (res.ec != std::errc()) return fail("number out of range");
        return Result<Value>::ok(Value(d));
    }

    std::string_view text_;
    size_t pos_ = 0;
};

}  // namespace

bool Value::asBool(bool def) const { return type_ == Type::Bool ? bool_ : def; }

int64_t Value::asInt(int64_t def) const {
    if (type_ == Type::Int) return int_;
    if (type_ == Type::Double) return static_cast<int64_t>(double_);
    return def;
}

double Value::asDouble(double def) const {
    if (type_ == Type::Double) return double_;
    if (type_ == Type::Int) return static_cast<double>(int_);
    return def;
}

std::string Value::asString(std::string def) const { return type_ == Type::String ? string_ : std::move(def); }

void Value::push(Value v) {
    if (type_ != Type::Array) {
        type_ = Type::Array;
        array_.clear();
    }
    array_.push_back(std::move(v));
}

void Value::set(const std::string& key, Value v) {
    if (type_ != Type::Object) {
        type_ = Type::Object;
        object_.clear();
    }
    object_[key] = std::move(v);
}

const Value* Value::find(const std::string& key) const {
    if (type_ != Type::Object) return nullptr;
    const auto it = object_.find(key);
    return it == object_.end() ? nullptr : &it->second;
}

void Value::dumpTo(std::string& out) const {
    switch (type_) {
        case Type::Null:
            out += "null";
            break;
        case Type::Bool:
            out += bool_ ? "true" : "false";
            break;
        case Type::Int:
            out += std::to_string(int_);
            break;
        case Type::Double: {
            char buf[64];
            const auto res = std::to_chars(buf, buf + sizeof(buf), double_);
            out.append(buf, res.ptr);
            break;
        }
        case Type::String:
            escapeString(out, string_);
            break;
        case Type::Array: {
            out.push_back('[');
            bool first = true;
            for (const auto& item : array_) {
                if (!first) out.push_back(',');
                first = false;
                item.dumpTo(out);
            }
            out.push_back(']');
            break;
        }
        case Type::Object: {
            out.push_back('{');
            bool first = true;
            for (const auto& [key, value] : object_) {
                if (!first) out.push_back(',');
                first = false;
                escapeString(out, key);
                out.push_back(':');
                value.dumpTo(out);
            }
            out.push_back('}');
            break;
        }
    }
}

std::string Value::dump() const {
    std::string out;
    dumpTo(out);
    return out;
}

void Value::dumpPrettyTo(std::string& out, int indent, int depth) const {
    const std::string pad = std::string(static_cast<size_t>(indent * (depth + 1)), ' ');
    const std::string padEnd = std::string(static_cast<size_t>(indent * depth), ' ');
    if (type_ == Type::Object) {
        if (object_.empty()) {
            out += "{}";
            return;
        }
        out += "{\n";
        bool first = true;
        for (const auto& [key, value] : object_) {
            if (!first) out += ",\n";
            first = false;
            out += pad;
            escapeString(out, key);
            out += ": ";
            value.dumpPrettyTo(out, indent, depth + 1);
        }
        out += "\n" + padEnd + "}";
        return;
    }
    if (type_ == Type::Array) {
        if (array_.empty()) {
            out += "[]";
            return;
        }
        out += "[\n";
        bool first = true;
        for (const auto& item : array_) {
            if (!first) out += ",\n";
            first = false;
            out += pad;
            item.dumpPrettyTo(out, indent, depth + 1);
        }
        out += "\n" + padEnd + "]";
        return;
    }
    dumpTo(out);
}

std::string Value::dumpPretty(int indent) const {
    std::string out;
    dumpPrettyTo(out, indent, 0);
    return out;
}

Result<Value> Value::parse(std::string_view text) {
    if (text.size() > kMaxInputBytes) {
        return Result<Value>::fail(ErrorCode::ParseError, "input too large");
    }
    Parser p(text);
    return p.parseDocument();
}

}  // namespace contour::json
