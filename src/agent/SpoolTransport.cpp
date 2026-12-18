// SPDX-License-Identifier: Apache-2.0
#include "contour/agent/Transport.h"

#include "contour/core/Util.h"

namespace contour::agent {

SpoolTransport::SpoolTransport(std::filesystem::path root) : root_(std::move(root)) {}

std::filesystem::path SpoolTransport::jobsDir(const std::string& hostId) const {
    return root_ / "jobs" / hostId;
}

std::filesystem::path SpoolTransport::outboxDir(const std::string& hostId) const {
    return root_ / "outbox" / hostId;
}

std::filesystem::path SpoolTransport::processedDir(const std::string& hostId) const {
    return root_ / "processed" / hostId;
}

Result<EnrollmentRecord> SpoolTransport::fetch(const std::string& token) {
    // Токен используется как имя файла: ограничиваем алфавит, чтобы исключить
    // выход за пределы каталога enroll/.
    if (token.empty() || token.find("..") != std::string::npos || token.find('/') != std::string::npos) {
        return Result<EnrollmentRecord>::fail(ErrorCode::InvalidArgument, "invalid enrollment token");
    }
    const auto path = root_ / "enroll" / (token + ".json");
    auto content = util::readFile(path);
    if (content.isError()) {
        return Result<EnrollmentRecord>::fail(ErrorCode::NotFound, "enrollment record not found");
    }
    auto parsed = json::Value::parse(content.value());
    if (parsed.isError()) {
        return Result<EnrollmentRecord>::fail(ErrorCode::ParseError, "invalid enrollment record");
    }
    const auto& record = parsed.value();
    auto hostId = record.find("host_id");
    if (hostId == nullptr || !hostId->isString() || hostId->asString().empty()) {
        return Result<EnrollmentRecord>::fail(ErrorCode::ParseError, "enrollment record requires host_id");
    }
    auto keys = record.find("keys");
    if (keys == nullptr) {
        return Result<EnrollmentRecord>::fail(ErrorCode::ParseError, "enrollment record requires keys");
    }
    auto store = TrustStore::fromJson(*keys);
    if (store.isError()) return Result<EnrollmentRecord>::fail(store.error().code, store.error().message);

    EnrollmentRecord out;
    out.hostId = hostId->asString();
    for (const auto& key : store.value().keys()) out.keys.push_back(key);
    out.issuedAt = record.find("issued_at") != nullptr ? record.find("issued_at")->asString() : "";
    return Result<EnrollmentRecord>::ok(std::move(out));
}

Result<std::optional<protocol::JobEnvelope>> SpoolTransport::next(const std::string& hostId) {
    const auto dir = jobsDir(hostId);
    for (const auto& path : util::listFilesSorted(dir, ".json")) {
        auto content = util::readFile(path);
        if (content.isError()) {
            return Result<std::optional<protocol::JobEnvelope>>::fail(ErrorCode::IoError,
                                                                      "cannot read job file: " + path.string());
        }
        auto parsed = json::Value::parse(content.value());
        if (parsed.isError()) {
            return Result<std::optional<protocol::JobEnvelope>>::fail(ErrorCode::ParseError,
                                                                      "invalid job file: " + path.string());
        }
        auto job = protocol::JobEnvelope::fromJson(parsed.value());
        if (job.isError()) {
            return Result<std::optional<protocol::JobEnvelope>>::fail(job.error().code, job.error().message);
        }
        return Result<std::optional<protocol::JobEnvelope>>::ok(std::make_optional(job.take()));
    }
    return Result<std::optional<protocol::JobEnvelope>>::ok(std::nullopt);
}

Status SpoolTransport::ack(const std::string& hostId, const std::string& jobId) {
    const auto dir = jobsDir(hostId);
    for (const auto& path : util::listFilesSorted(dir, ".json")) {
        if (path.stem().string().find(jobId) == std::string::npos) continue;
        auto st = util::ensureDir(processedDir(hostId));
        if (st.isError()) return st;
        std::error_code ec;
        std::filesystem::rename(path, processedDir(hostId) / path.filename(), ec);
        if (ec) {
            return Status::fail(ErrorCode::IoError, "cannot move job to processed: " + path.string());
        }
        return Status::ok();
    }
    return Status::fail(ErrorCode::NotFound, "job file not found: " + jobId);
}

Status SpoolTransport::pushInventory(const protocol::InventoryReport& report) {
    auto st = util::ensureDir(outboxDir(report.hostId));
    if (st.isError()) return st;
    const std::string name = "inventory-" + report.collectedAt + ".json";
    std::string safe;
    for (char c : name) {
        safe.push_back((c == ':' || c == ' ') ? '-' : c);
    }
    return util::writeFileAtomic(outboxDir(report.hostId) / safe, report.toJson().dumpPretty());
}

Status SpoolTransport::pushResult(const protocol::JobResult& result) {
    auto st = util::ensureDir(outboxDir(result.hostId));
    if (st.isError()) return st;
    return util::writeFileAtomic(outboxDir(result.hostId) / ("result-" + result.jobId + ".json"),
                                 result.toJson().dumpPretty());
}

}  // namespace contour::agent
