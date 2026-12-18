// SPDX-License-Identifier: Apache-2.0
#include "contour/agent/Journal.h"

#include <algorithm>
#include <fstream>
#include <sstream>

#include "contour/core/Util.h"

namespace contour::agent {

Journal::Journal(std::filesystem::path path, const crypto::IDigest& digest)
    : path_(std::move(path)), digest_(digest) {}

std::string Journal::computeHash(uint64_t seq, const std::string& timestamp, const std::string& type,
                                 const std::string& payloadCanonical, const std::string& prevHash) const {
    std::ostringstream ss;
    ss << seq << '\n' << timestamp << '\n' << type << '\n' << payloadCanonical << '\n' << prevHash;
    const std::string material = ss.str();
    const auto hash = digest_.sha256(std::span<const uint8_t>(
        reinterpret_cast<const uint8_t*>(material.data()), material.size()));
    return util::hexEncode(std::span<const uint8_t>(hash.data(), hash.size()));
}

Status Journal::open() {
    entries_.clear();
    jobIds_.clear();
    lastSeq_ = 0;
    lastJobSeq_ = 0;
    lastHash_.clear();

    std::error_code ec;
    if (!std::filesystem::exists(path_, ec)) {
        util::ensureDir(path_.parent_path());
        return Status::ok();
    }

    auto content = util::readFile(path_);
    if (content.isError()) return Status::fail(content.error().code, content.error().message);

    std::istringstream stream(content.value());
    std::string line;
    uint64_t expectedSeq = 1;
    std::string expectedPrev;

    while (std::getline(stream, line)) {
        if (line.empty()) continue;
        auto parsed = json::Value::parse(line);
        if (parsed.isError()) {
            return Status::fail(ErrorCode::ParseError, "journal is corrupted at line " + std::to_string(expectedSeq));
        }
        const auto& record = parsed.value();
        JournalEntry entry;
        entry.seq = static_cast<uint64_t>(record.find("seq") != nullptr ? record.find("seq")->asInt() : 0);
        entry.timestamp = record.find("ts") != nullptr ? record.find("ts")->asString() : "";
        entry.type = record.find("type") != nullptr ? record.find("type")->asString() : "";
        entry.prevHash = record.find("prev") != nullptr ? record.find("prev")->asString() : "";
        entry.hash = record.find("hash") != nullptr ? record.find("hash")->asString() : "";
        if (const auto* payload = record.find("payload"); payload != nullptr) entry.payload = *payload;

        if (entry.seq != expectedSeq) {
            return Status::fail(ErrorCode::ParseError, "journal sequence broken at " + std::to_string(expectedSeq));
        }
        if (entry.prevHash != expectedPrev) {
            return Status::fail(ErrorCode::ParseError, "journal hash chain broken at " + std::to_string(entry.seq));
        }
        const std::string computed =
            computeHash(entry.seq, entry.timestamp, entry.type, entry.payload.dump(), entry.prevHash);
        if (computed != entry.hash) {
            return Status::fail(ErrorCode::ParseError, "journal record tampered at " + std::to_string(entry.seq));
        }

        if (const auto* jobId = entry.payload.find("job_id"); jobId != nullptr && jobId->isString()) {
            jobIds_.push_back(jobId->asString());
        }
        if (const auto* jobSeq = entry.payload.find("job_seq"); jobSeq != nullptr && jobSeq->isInt()) {
            lastJobSeq_ = std::max(lastJobSeq_, static_cast<uint64_t>(jobSeq->asInt()));
        }

        expectedSeq = entry.seq + 1;
        expectedPrev = entry.hash;
        lastSeq_ = entry.seq;
        lastHash_ = entry.hash;
        entries_.push_back(std::move(entry));
    }
    return Status::ok();
}

Status Journal::append(const std::string& type, const json::Value& payload) {
    JournalEntry entry;
    entry.seq = lastSeq_ + 1;
    entry.timestamp = util::iso8601Now();
    entry.type = type;
    entry.payload = payload;
    entry.prevHash = lastHash_;
    entry.hash = computeHash(entry.seq, entry.timestamp, entry.type, entry.payload.dump(), entry.prevHash);

    json::Value record = json::Value::object();
    record.set("seq", json::Value(static_cast<int64_t>(entry.seq)));
    record.set("ts", json::Value(entry.timestamp));
    record.set("type", json::Value(entry.type));
    record.set("payload", entry.payload);
    record.set("prev", json::Value(entry.prevHash));
    record.set("hash", json::Value(entry.hash));

    util::ensureDir(path_.parent_path());
    std::ofstream out(path_, std::ios::app);
    if (!out) {
        return Status::fail(ErrorCode::IoError, "cannot open journal for append: " + path_.string());
    }
    out << record.dump() << "\n";
    out.flush();
    if (!out) {
        return Status::fail(ErrorCode::IoError, "journal append failed");
    }

    if (const auto* jobId = payload.find("job_id"); jobId != nullptr && jobId->isString()) {
        jobIds_.push_back(jobId->asString());
    }
    if (const auto* jobSeq = payload.find("job_seq"); jobSeq != nullptr && jobSeq->isInt()) {
        lastJobSeq_ = std::max(lastJobSeq_, static_cast<uint64_t>(jobSeq->asInt()));
    }
    lastSeq_ = entry.seq;
    lastHash_ = entry.hash;
    entries_.push_back(std::move(entry));
    return Status::ok();
}

bool Journal::hasJob(const std::string& jobId) const {
    return std::find(jobIds_.begin(), jobIds_.end(), jobId) != jobIds_.end();
}

Status Journal::verifyChain() const {
    std::string prev;
    uint64_t expected = 1;
    for (const auto& entry : entries_) {
        if (entry.seq != expected) {
            return Status::fail(ErrorCode::ParseError, "journal sequence broken");
        }
        if (entry.prevHash != prev) {
            return Status::fail(ErrorCode::ParseError, "journal hash chain broken");
        }
        const std::string computed =
            computeHash(entry.seq, entry.timestamp, entry.type, entry.payload.dump(), entry.prevHash);
        if (computed != entry.hash) {
            return Status::fail(ErrorCode::ParseError, "journal record tampered");
        }
        prev = entry.hash;
        ++expected;
    }
    return Status::ok();
}

}  // namespace contour::agent
