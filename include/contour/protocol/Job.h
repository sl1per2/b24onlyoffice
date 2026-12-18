// SPDX-License-Identifier: Apache-2.0
//
// Подписанное задание (job envelope) — единственный способ, которым агент
// получает команду. Поля и проверки описаны в docs/06-agent-trust.md, §6.5.
#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "contour/core/Json.h"
#include "contour/core/Result.h"

namespace contour::protocol {

inline constexpr const char* kJobSchema = "contour.job/v1";

struct JobEnvelope {
    std::string schema = kJobSchema;
    std::string jobId;
    std::string planId;
    std::string hostId;
    std::string hostFingerprint;
    std::string issuer;
    std::string keyId;
    uint64_t seq = 0;
    std::string issuedAt;   // ISO8601, UTC
    std::string expiresAt;  // ISO8601, UTC
    std::string action;
    json::Value params = json::Value::object();
    json::Value constraints = json::Value::object();
    std::vector<uint8_t> signature;  // ed25519, 64 байта

    // Содержимое подписи: все поля, кроме signature.
    json::Value toPayloadJson() const;
    std::string canonicalPayload() const;

    // Полное представление (с подписью в base64) — то, что лежит в спуле/API.
    json::Value toJson() const;

    static Result<JobEnvelope> fromJson(const json::Value& value);
};

struct JobResult {
    std::string schema = "contour.result/v1";
    std::string jobId;
    std::string hostId;
    std::string status;  // ok | failed | rejected
    std::string startedAt;
    std::string finishedAt;
    std::string message;
    json::Value detail = json::Value::object();

    json::Value toJson() const;
    static Result<JobResult> fromJson(const json::Value& value);
};

}  // namespace contour::protocol
