// SPDX-License-Identifier: Apache-2.0
#include "contour/protocol/Job.h"

#include "contour/core/Util.h"

namespace contour::protocol {
namespace {

Result<std::string> requireString(const json::Value& root, const char* key) {
    const auto* field = root.find(key);
    if (field == nullptr || !field->isString() || field->asString().empty()) {
        return Result<std::string>::fail(ErrorCode::ParseError, std::string("missing or empty field: ") + key);
    }
    return Result<std::string>::ok(field->asString());
}

}  // namespace

json::Value JobEnvelope::toPayloadJson() const {
    json::Value v = json::Value::object();
    v.set("schema", json::Value(schema));
    v.set("job_id", json::Value(jobId));
    v.set("plan_id", json::Value(planId));
    v.set("host_id", json::Value(hostId));
    v.set("host_fingerprint", json::Value(hostFingerprint));
    v.set("issuer", json::Value(issuer));
    v.set("key_id", json::Value(keyId));
    v.set("seq", json::Value(static_cast<int64_t>(seq)));
    v.set("issued_at", json::Value(issuedAt));
    v.set("expires_at", json::Value(expiresAt));
    v.set("action", json::Value(action));
    v.set("params", params);
    v.set("constraints", constraints);
    return v;
}

std::string JobEnvelope::canonicalPayload() const { return toPayloadJson().dump(); }

json::Value JobEnvelope::toJson() const {
    json::Value v = toPayloadJson();
    v.set("signature", json::Value(util::base64Encode(signature)));
    return v;
}

Result<JobEnvelope> JobEnvelope::fromJson(const json::Value& value) {
    if (!value.isObject()) {
        return Result<JobEnvelope>::fail(ErrorCode::ParseError, "job must be a JSON object");
    }
    JobEnvelope job;

    auto schema = requireString(value, "schema");
    if (!schema.isOk()) return Result<JobEnvelope>::fail(schema.error().code, schema.error().message);
    if (schema.value() != kJobSchema) {
        return Result<JobEnvelope>::fail(ErrorCode::ParseError, "unsupported job schema: " + schema.value());
    }
    job.schema = schema.value();

    struct Field {
        const char* key;
        std::string* target;
    };
    const Field stringFields[] = {
        {"job_id", &job.jobId},       {"plan_id", &job.planId},
        {"host_id", &job.hostId},     {"host_fingerprint", &job.hostFingerprint},
        {"issuer", &job.issuer},      {"key_id", &job.keyId},
        {"issued_at", &job.issuedAt}, {"expires_at", &job.expiresAt},
        {"action", &job.action},
    };
    for (const auto& f : stringFields) {
        auto s = requireString(value, f.key);
        if (!s.isOk()) return Result<JobEnvelope>::fail(s.error().code, s.error().message);
        *f.target = s.value();
    }

    const auto* seq = value.find("seq");
    if (seq == nullptr || !seq->isInt() || seq->asInt() <= 0) {
        return Result<JobEnvelope>::fail(ErrorCode::ParseError, "seq must be a positive integer");
    }
    job.seq = static_cast<uint64_t>(seq->asInt());

    if (const auto* params = value.find("params"); params != nullptr) {
        if (!params->isObject()) {
            return Result<JobEnvelope>::fail(ErrorCode::ParseError, "params must be an object");
        }
        job.params = *params;
    }
    if (const auto* constraints = value.find("constraints"); constraints != nullptr) {
        if (!constraints->isObject()) {
            return Result<JobEnvelope>::fail(ErrorCode::ParseError, "constraints must be an object");
        }
        job.constraints = *constraints;
    }

    const auto* signature = value.find("signature");
    if (signature == nullptr || !signature->isString() || signature->asString().empty()) {
        return Result<JobEnvelope>::fail(ErrorCode::SignatureInvalid, "missing signature");
    }
    auto raw = util::base64Decode(signature->asString());
    if (!raw.isOk()) {
        return Result<JobEnvelope>::fail(ErrorCode::SignatureInvalid, "signature is not valid base64");
    }
    if (raw.value().size() != 64) {
        return Result<JobEnvelope>::fail(ErrorCode::SignatureInvalid, "signature must be 64 bytes");
    }
    job.signature = raw.take();

    // Валидация временных меток на этапе разбора: некорректное задание
    // не должно доехать до логики исполнения.
    if (!util::parseIso8601(job.issuedAt).isOk() || !util::parseIso8601(job.expiresAt).isOk()) {
        return Result<JobEnvelope>::fail(ErrorCode::ParseError, "invalid issued_at/expires_at");
    }

    return Result<JobEnvelope>::ok(std::move(job));
}

json::Value JobResult::toJson() const {
    json::Value v = json::Value::object();
    v.set("schema", json::Value(schema));
    v.set("job_id", json::Value(jobId));
    v.set("host_id", json::Value(hostId));
    v.set("status", json::Value(status));
    v.set("started_at", json::Value(startedAt));
    v.set("finished_at", json::Value(finishedAt));
    v.set("message", json::Value(message));
    v.set("detail", detail);
    return v;
}

Result<JobResult> JobResult::fromJson(const json::Value& value) {
    if (!value.isObject()) {
        return Result<JobResult>::fail(ErrorCode::ParseError, "result must be a JSON object");
    }
    JobResult result;
    auto jobId = requireString(value, "job_id");
    if (!jobId.isOk()) return Result<JobResult>::fail(jobId.error().code, jobId.error().message);
    result.jobId = jobId.value();

    auto hostId = requireString(value, "host_id");
    if (!hostId.isOk()) return Result<JobResult>::fail(hostId.error().code, hostId.error().message);
    result.hostId = hostId.value();

    auto status = requireString(value, "status");
    if (!status.isOk()) return Result<JobResult>::fail(status.error().code, status.error().message);
    result.status = status.value();

    if (const auto* f = value.find("schema"); f != nullptr && f->isString()) result.schema = f->asString();
    if (const auto* f = value.find("started_at"); f != nullptr && f->isString()) result.startedAt = f->asString();
    if (const auto* f = value.find("finished_at"); f != nullptr && f->isString())
        result.finishedAt = f->asString();
    if (const auto* f = value.find("message"); f != nullptr && f->isString()) result.message = f->asString();
    if (const auto* f = value.find("detail"); f != nullptr && f->isObject()) result.detail = *f;

    return Result<JobResult>::ok(std::move(result));
}

}  // namespace contour::protocol
