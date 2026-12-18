// SPDX-License-Identifier: Apache-2.0
#include "TestHarness.h"
#include "contour/core/Json.h"

using contour::json::Value;

TEST(json_roundtrip_preserves_values) {
    const std::string text = R"({"a":1,"b":"x","c":[true,false,null],"d":{"e":2.5}})";
    auto parsed = Value::parse(text);
    CHECK_OK(parsed);
    const auto canonical = parsed.value().dump();
    auto reparsed = Value::parse(canonical);
    CHECK_OK(reparsed);
    CHECK_EQ(reparsed.value().dump(), canonical);
    CHECK_EQ(parsed.value().find("a")->asInt(), 1);
    CHECK_EQ(parsed.value().find("b")->asString(), std::string("x"));
}

// Каноническая форма обязана быть детерминированной: подпись считается по ней.
TEST(json_canonical_sorts_keys) {
    Value object = Value::object();
    object.set("z", Value(1));
    object.set("a", Value(2));
    object.set("m", Value(3));
    CHECK_EQ(object.dump(), std::string(R"({"a":2,"m":3,"z":1})"));
}

TEST(json_escapes_and_unicode) {
    auto parsed = Value::parse(R"({"s":"\u0444\u0435\u0439\u0441\ud83d\ude00"})");
    CHECK_OK(parsed);
    const auto text = parsed.value().find("s")->asString();
    CHECK_EQ(text, std::string("фейс😀"));

    Value object = Value::object();
    object.set("quote", Value(std::string("a\"b\nc")));
    CHECK_EQ(object.dump(), std::string("{\"quote\":\"a\\\"b\\nc\"}"));
}

TEST(json_rejects_malformed_input) {
    CHECK_ERR(Value::parse("{\"a\":1} trailing"), contour::ErrorCode::ParseError);
    CHECK_ERR(Value::parse("{\"a\":}"), contour::ErrorCode::ParseError);
    CHECK_ERR(Value::parse("{\"a\":\"\\q\"}"), contour::ErrorCode::ParseError);
    CHECK_ERR(Value::parse("[1,2"), contour::ErrorCode::ParseError);
}

// Глубина ограничена: защита от «JSON-бомбы» со стороны недоверенных данных.
TEST(json_rejects_excessive_nesting) {
    std::string deep;
    for (int i = 0; i < 200; ++i) deep += "[";
    for (int i = 0; i < 200; ++i) deep += "]";
    CHECK_ERR(Value::parse(deep), contour::ErrorCode::ParseError);
}

TEST(json_integer_vs_double) {
    auto parsed = Value::parse(R"({"i":42,"d":4.2,"big":9007199254740993})");
    CHECK_OK(parsed);
    CHECK(parsed.value().find("i")->isInt());
    CHECK(!parsed.value().find("d")->isInt());
    CHECK_EQ(parsed.value().find("i")->asInt(), 42);
}
