// SPDX-License-Identifier: Apache-2.0
//
// Хранилище серверной части.
//
// Интерфейс отделён от реализации: PostgreSQL — основная СУБД, файловое
// хранилище — для демонстраций и тестов без БД. Серверный код не знает,
// какая реализация подключена.
#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <utility>
#include <vector>

#include "contour/core/Result.h"
#include "contour/protocol/Inventory.h"
#include "contour/protocol/Job.h"

namespace contour::server {

struct HostRow {
    std::string hostId;
    std::string hostname;
    std::string osId;
    std::string osVersion;
    std::string fingerprint;
    std::string lastSeen;
    int64_t packages = 0;
};

struct Summary {
    int64_t hosts = 0;
    int64_t packages = 0;
    int64_t inventories = 0;
    int64_t oscapFindings = 0;
    int64_t jobResults = 0;
    std::vector<std::pair<std::string, int64_t>> findingsBySeverity;
};

class IRepository {
  public:
    virtual ~IRepository() = default;

    virtual Status migrate(const std::filesystem::path& schemaPath) = 0;
    virtual Status storeInventory(const protocol::InventoryReport& report) = 0;
    virtual Status storeJobResult(const protocol::JobResult& result) = 0;
    virtual Result<Summary> summary() = 0;
    virtual Result<std::vector<HostRow>> hosts() = 0;
    virtual Result<std::string> fingerprintOf(const std::string& hostId) = 0;
};

// PostgreSQL (libpq). Если библиотека не была найдена при сборке, методы
// возвращают NotImplemented — сервер об этом сообщает явно, а не молча пишет
// данные «в никуда».
class PgRepository final : public IRepository {
  public:
    explicit PgRepository(std::string dsn);
    ~PgRepository() override;

    PgRepository(const PgRepository&) = delete;
    PgRepository& operator=(const PgRepository&) = delete;

    Status connect();
    Status migrate(const std::filesystem::path& schemaPath) override;
    Status storeInventory(const protocol::InventoryReport& report) override;
    Status storeJobResult(const protocol::JobResult& result) override;
    Result<Summary> summary() override;
    Result<std::vector<HostRow>> hosts() override;
    Result<std::string> fingerprintOf(const std::string& hostId) override;

  private:
    std::string dsn_;
    void* conn_ = nullptr;  // PGconn*
};

class FileRepository final : public IRepository {
  public:
    explicit FileRepository(std::filesystem::path root);
    Status migrate(const std::filesystem::path& schemaPath) override;
    Status storeInventory(const protocol::InventoryReport& report) override;
    Status storeJobResult(const protocol::JobResult& result) override;
    Result<Summary> summary() override;
    Result<std::vector<HostRow>> hosts() override;
    Result<std::string> fingerprintOf(const std::string& hostId) override;

  private:
    std::filesystem::path root_;
};

}  // namespace contour::server
