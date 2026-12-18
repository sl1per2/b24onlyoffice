// SPDX-License-Identifier: Apache-2.0
//
// Минимальный тестовый харнесс: без внешних зависимостей, чтобы сборка
// в закрытом контуре не требовала скачивания фреймворков.
#pragma once

#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace contour_test {

struct Failure : std::runtime_error {
    using std::runtime_error::runtime_error;
};

using Fn = void (*)();

struct Case {
    std::string name;
    Fn fn;
};

std::vector<Case>& registry();

struct Registrar {
    Registrar(const char* name, Fn fn);
};

int runAll();

}  // namespace contour_test

#define TEST(name)                                             \
    static void name();                                        \
    static ::contour_test::Registrar contour_test_reg_##name(#name, name); \
    static void name()

#define CHECK(cond)                                                                     \
    do {                                                                                \
        if (!(cond)) {                                                                  \
            std::ostringstream os;                                                      \
            os << __FILE__ << ":" << __LINE__ << ": CHECK failed: " #cond;              \
            throw ::contour_test::Failure(os.str());                                    \
        }                                                                               \
    } while (0)

#define CHECK_EQ(a, b)                                                                              \
    do {                                                                                            \
        const auto& _a = (a);                                                                       \
        const auto& _b = (b);                                                                       \
        if (!(_a == _b)) {                                                                          \
            std::ostringstream os;                                                                  \
            os << __FILE__ << ":" << __LINE__ << ": CHECK_EQ failed: " #a " != " #b                 \
               << " [" << _a << " != " << _b << "]";                                                \
            throw ::contour_test::Failure(os.str());                                                \
        }                                                                                           \
    } while (0)

#define CHECK_OK(expr)                                                                              \
    do {                                                                                            \
        const auto& _r = (expr);                                                                    \
        if (!_r.isOk()) {                                                                           \
            std::ostringstream os;                                                                  \
            os << __FILE__ << ":" << __LINE__ << ": expected success, got "                        \
               << _r.error().toString();                                                            \
            throw ::contour_test::Failure(os.str());                                                \
        }                                                                                           \
    } while (0)

#define CHECK_ERR(expr, expectedCode)                                                               \
    do {                                                                                            \
        const auto& _r = (expr);                                                                    \
        if (_r.isOk()) {                                                                            \
            std::ostringstream os;                                                                  \
            os << __FILE__ << ":" << __LINE__ << ": expected failure " #expectedCode;               \
            throw ::contour_test::Failure(os.str());                                                \
        }                                                                                           \
        if (_r.error().code != (expectedCode)) {                                                    \
            std::ostringstream os;                                                                  \
            os << __FILE__ << ":" << __LINE__ << ": expected " #expectedCode ", got "               \
               << _r.error().toString();                                                            \
            throw ::contour_test::Failure(os.str());                                                \
        }                                                                                           \
    } while (0)
