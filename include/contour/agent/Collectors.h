// SPDX-License-Identifier: Apache-2.0
//
// Сборщики инвентаря (аналог agent GLPI/FusionInventory, но с данными,
// пригодными для сопоставления с фидами уязвимостей).
//
// Каждый сборщик — отдельный класс с одной ответственностью. Ошибка одного
// сборщика не роняет инвентаризацию: агент фиксирует её и продолжает.
#pragma once

#include <filesystem>
#include <memory>
#include <string>
#include <vector>

#include "contour/core/Result.h"
#include "contour/protocol/Inventory.h"

namespace contour::agent {

class ICollector {
  public:
    virtual ~ICollector() = default;
    virtual std::string name() const = 0;
    virtual Status collect(protocol::InventoryReport& report) const = 0;
};

class OsReleaseCollector final : public ICollector {
  public:
    explicit OsReleaseCollector(std::filesystem::path osReleasePath = "/etc/os-release");
    std::string name() const override { return "os_release"; }
    Status collect(protocol::InventoryReport& report) const override;

  private:
    std::filesystem::path osReleasePath_;
};

class DpkgCollector final : public ICollector {
  public:
    explicit DpkgCollector(std::filesystem::path statusPath = "/var/lib/dpkg/status");
    std::string name() const override { return "dpkg"; }
    Status collect(protocol::InventoryReport& report) const override;

    // Публичный разбор — используется тестами и серверной валидацией.
    static Result<std::vector<protocol::PackageRecord>> parseStatus(std::string_view content);

  private:
    std::filesystem::path statusPath_;
};

class HardwareCollector final : public ICollector {
  public:
    explicit HardwareCollector(std::filesystem::path root = "/");
    std::string name() const override { return "hardware"; }
    Status collect(protocol::InventoryReport& report) const override;

  private:
    std::filesystem::path root_;
};

class NetworkCollector final : public ICollector {
  public:
    explicit NetworkCollector(std::filesystem::path root = "/");
    std::string name() const override { return "network"; }
    Status collect(protocol::InventoryReport& report) const override;

  private:
    std::filesystem::path root_;
};

class SystemdCollector final : public ICollector {
  public:
    explicit SystemdCollector(std::vector<std::filesystem::path> unitDirs = {"/lib/systemd/system",
                                                                              "/etc/systemd/system"});
    std::string name() const override { return "systemd"; }
    Status collect(protocol::InventoryReport& report) const override;

  private:
    std::vector<std::filesystem::path> unitDirs_;
};

class CollectorRegistry {
  public:
    void add(std::unique_ptr<ICollector> collector);
    Status runAll(protocol::InventoryReport& report) const;
    std::vector<std::string> names() const;
    size_t size() const { return collectors_.size(); }

  private:
    std::vector<std::unique_ptr<ICollector>> collectors_;
};

}  // namespace contour::agent
