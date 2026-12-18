// SPDX-License-Identifier: Apache-2.0
//
// Журнал агента: неизменяемая (append-only) цепочка записей.
//
// Задачи:
//   1) аудит: что агент получил и что сделал (требование НДВ/ГОСТ Р 56939);
//   2) защита от повтора: помним последний seq и идентификаторы заданий;
//   3) обнаружение подмены: каждая запись содержит хэш предыдущей.
#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

#include "contour/core/Json.h"
#include "contour/core/Result.h"
#include "contour/crypto/Crypto.h"

namespace contour::agent {

struct JournalEntry {
    uint64_t seq = 0;
    std::string timestamp;
    std::string type;
    json::Value payload = json::Value::object();
    std::string prevHash;
    std::string hash;
};

class Journal {
  public:
    Journal(std::filesystem::path path, const crypto::IDigest& digest);

    // Читает существующий журнал; при повреждении цепочки — ошибка.
    Status open();

    Status append(const std::string& type, const json::Value& payload);

    uint64_t lastSeq() const { return lastSeq_; }
    // Последний применённый seq *задания* (не записи журнала) — защита от replay.
    uint64_t lastJobSeq() const { return lastJobSeq_; }
    bool hasJob(const std::string& jobId) const;
    Status verifyChain() const;
    const std::vector<JournalEntry>& entries() const { return entries_; }

  private:
    std::string computeHash(uint64_t seq, const std::string& timestamp, const std::string& type,
                            const std::string& payloadCanonical, const std::string& prevHash) const;

    std::filesystem::path path_;
    const crypto::IDigest& digest_;
    std::vector<JournalEntry> entries_;
    std::vector<std::string> jobIds_;
    uint64_t lastSeq_ = 0;
    uint64_t lastJobSeq_ = 0;
    std::string lastHash_;
};

}  // namespace contour::agent
