// SPDX-License-Identifier: Apache-2.0
// Контур — платформа управления уязвимостями и обновлениями.
//
// Result/Status: ошибки передаются значениями, без исключений в горячем пути.
// Это требование к сертифицируемому коду: каждое действие агента имеет
// явный результат и явную причину отказа (см. docs/06-agent-trust.md).
#pragma once

#include <optional>
#include <string>
#include <utility>

namespace contour {

enum class ErrorCode {
    Ok = 0,
    InvalidArgument,
    ParseError,
    NotFound,
    IoError,
    CryptoError,
    PolicyViolation,
    SignatureInvalid,
    Expired,
    ReplayDetected,
    HostMismatch,
    Duplicate,
    NotImplemented,
    DbError,
    Internal,
};

inline const char* toString(ErrorCode code) {
    switch (code) {
        case ErrorCode::Ok: return "ok";
        case ErrorCode::InvalidArgument: return "invalid_argument";
        case ErrorCode::ParseError: return "parse_error";
        case ErrorCode::NotFound: return "not_found";
        case ErrorCode::IoError: return "io_error";
        case ErrorCode::CryptoError: return "crypto_error";
        case ErrorCode::PolicyViolation: return "policy_violation";
        case ErrorCode::SignatureInvalid: return "signature_invalid";
        case ErrorCode::Expired: return "expired";
        case ErrorCode::ReplayDetected: return "replay_detected";
        case ErrorCode::HostMismatch: return "host_mismatch";
        case ErrorCode::Duplicate: return "duplicate";
        case ErrorCode::NotImplemented: return "not_implemented";
        case ErrorCode::DbError: return "db_error";
        case ErrorCode::Internal: return "internal";
    }
    return "unknown";
}

struct Error {
    ErrorCode code = ErrorCode::Ok;
    std::string message;

    Error() = default;
    Error(ErrorCode c, std::string m) : code(c), message(std::move(m)) {}

    std::string toString() const {
        return std::string(contour::toString(code)) + ": " + message;
    }
};

struct Status {
    Error err_;

    Status() = default;

    static Status ok() { return Status{}; }
    static Status fail(ErrorCode c, std::string m) {
        Status s;
        s.err_ = Error{c, std::move(m)};
        return s;
    }

    bool isOk() const { return err_.code == ErrorCode::Ok; }
    bool isError() const { return !isOk(); }
    const Error& error() const { return err_; }
    explicit operator bool() const { return isOk(); }
};

template <typename T>
class Result {
  public:
    static Result ok(T value) {
        Result r;
        r.value_.emplace(std::move(value));
        return r;
    }
    static Result fail(ErrorCode c, std::string m) {
        Result r;
        r.err_ = Error{c, std::move(m)};
        return r;
    }
    static Result fail(Status s) {
        Result r;
        r.err_ = s.error();
        return r;
    }

    bool isOk() const { return value_.has_value(); }
    bool isError() const { return !isOk(); }
    explicit operator bool() const { return isOk(); }

    // Допустимо вызывать только после проверки isOk().
    const T& value() const { return *value_; }
    T& value() { return *value_; }
    T take() { return std::move(*value_); }
    const Error& error() const { return err_; }

    T valueOr(T fallback) const { return value_.has_value() ? *value_ : std::move(fallback); }

  private:
    std::optional<T> value_;
    Error err_;
};

}  // namespace contour
