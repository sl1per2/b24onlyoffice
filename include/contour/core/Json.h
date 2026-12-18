// SPDX-License-Identifier: Apache-2.0
//
// JSON: собственный минимальный тип значения.
//
// Почему не сторонняя библиотека: (1) протокол заданий и инвентарь должны иметь
// детерминированную каноническую форму для подписи (RFC 8785-подобную);
// (2) сертификация требует минимизировать и контролировать зависимости;
// (3) парсер ограничен по глубине и размеру — это часть модели угроз.
#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <vector>

#include "contour/core/Result.h"

namespace contour::json {

class Value;

using ArrayValue = std::vector<Value>;
using ObjectValue = std::map<std::string, Value>;  // std::map => ключи уже отсортированы

class Value {
  public:
    enum class Type { Null, Bool, Int, Double, String, Array, Object };

    Value() = default;
    explicit Value(bool b) : type_(Type::Bool), bool_(b) {}
    explicit Value(int v) : type_(Type::Int), int_(v) {}
    explicit Value(int64_t v) : type_(Type::Int), int_(v) {}
    explicit Value(uint64_t v) : type_(Type::Int), int_(static_cast<int64_t>(v)) {}
    explicit Value(double v) : type_(Type::Double), double_(v) {}
    explicit Value(std::string v) : type_(Type::String), string_(std::move(v)) {}
    explicit Value(const char* v) : type_(Type::String), string_(v == nullptr ? "" : v) {}
    explicit Value(ArrayValue v) : type_(Type::Array), array_(std::move(v)) {}
    explicit Value(ObjectValue v) : type_(Type::Object), object_(std::move(v)) {}

    static Value array() {
        Value v;
        v.type_ = Type::Array;
        return v;
    }
    static Value object() {
        Value v;
        v.type_ = Type::Object;
        return v;
    }

    Type type() const { return type_; }
    bool isNull() const { return type_ == Type::Null; }
    bool isObject() const { return type_ == Type::Object; }
    bool isArray() const { return type_ == Type::Array; }
    bool isString() const { return type_ == Type::String; }
    bool isInt() const { return type_ == Type::Int; }
    bool isNumber() const { return type_ == Type::Int || type_ == Type::Double; }

    bool asBool(bool def = false) const;
    int64_t asInt(int64_t def = 0) const;
    double asDouble(double def = 0.0) const;
    std::string asString(std::string def = std::string()) const;

    const ArrayValue& items() const { return array_; }
    ArrayValue& items() { return array_; }
    const ObjectValue& fields() const { return object_; }
    ObjectValue& fields() { return object_; }

    void push(Value v);
    void set(const std::string& key, Value v);
    const Value* find(const std::string& key) const;

    // Строгая каноническая сериализация: без пробелов, ключи отсортированы,
    // числа — кратчайшая форма. Используется для подписи и хэшей.
    std::string dump() const;
    // Человекочитаемая форма (для логов и файлов, не для подписи).
    std::string dumpPretty(int indent = 2) const;

    static Result<Value> parse(std::string_view text);

  private:
    void dumpTo(std::string& out) const;
    void dumpPrettyTo(std::string& out, int indent, int depth) const;

    Type type_ = Type::Null;
    bool bool_ = false;
    int64_t int_ = 0;
    double double_ = 0.0;
    std::string string_;
    ArrayValue array_;
    ObjectValue object_;
};

}  // namespace contour::json
