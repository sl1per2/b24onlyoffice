// SPDX-License-Identifier: Apache-2.0
//
// Транспорт «агент ↔ сервер».
//
// Реализация SpoolTransport обменивается файлами через каталог-спул: это
// (а) рабочий сценарий для изолированных контуров и air-gap-бандлов,
// (б) полностью детерминированная среда для тестов.
// Сетевой транспорт (mTLS/HTTP2) реализует те же интерфейсы и подключается
// без изменения агента (docs/06-agent-trust.md §6.4).
#pragma once

#include <filesystem>
#include <optional>
#include <string>
#include <vector>

#include "contour/agent/JobVerifier.h"
#include "contour/core/Result.h"
#include "contour/protocol/Inventory.h"
#include "contour/protocol/Job.h"

namespace contour::agent {

struct EnrollmentRecord {
    std::string hostId;
    std::vector<TrustedKey> keys;
    std::string issuedAt;
};

class IEnrollmentSource {
  public:
    virtual ~IEnrollmentSource() = default;
    virtual Result<EnrollmentRecord> fetch(const std::string& token) = 0;
};

class IJobSource {
  public:
    virtual ~IJobSource() = default;
    // Возвращает следующее необработанное задание или nullopt.
    virtual Result<std::optional<protocol::JobEnvelope>> next(const std::string& hostId) = 0;
    // Подтверждает обработку (перемещает файл задания в processed/).
    virtual Status ack(const std::string& hostId, const std::string& jobId) = 0;
};

class IResultSink {
  public:
    virtual ~IResultSink() = default;
    virtual Status pushInventory(const protocol::InventoryReport& report) = 0;
    virtual Status pushResult(const protocol::JobResult& result) = 0;
};

class SpoolTransport final : public IEnrollmentSource, public IJobSource, public IResultSink {
  public:
    explicit SpoolTransport(std::filesystem::path root);

    Result<EnrollmentRecord> fetch(const std::string& token) override;
    Result<std::optional<protocol::JobEnvelope>> next(const std::string& hostId) override;
    Status ack(const std::string& hostId, const std::string& jobId) override;
    Status pushInventory(const protocol::InventoryReport& report) override;
    Status pushResult(const protocol::JobResult& result) override;

    std::filesystem::path jobsDir(const std::string& hostId) const;
    std::filesystem::path outboxDir(const std::string& hostId) const;
    std::filesystem::path processedDir(const std::string& hostId) const;

  private:
    std::filesystem::path root_;
};

}  // namespace contour::agent
