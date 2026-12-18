// SPDX-License-Identifier: Apache-2.0
//
// Локальная политика хоста (defense in depth, docs/06-agent-trust.md §6.7).
//
// Даже корректно подписанное задание может быть отклонено агентом, если оно
// нарушает ограничения самого хоста. Это сознательно: подпись подтверждает
// источник, но не отменяет правила эксплуатации.
#pragma once

#include <chrono>
#include <string>
#include <vector>

#include "contour/core/Result.h"
#include "contour/protocol/Job.h"

namespace contour::agent {

struct PolicyConfig {
    std::vector<std::string> allowedActions{"collect_inventory", "run_oscap", "verify_version", "reboot"};
    std::vector<std::string> allowedRepos{"ubuntu-security", "debian-security", "astra", "microsoft"};
    size_t maxPackagesPerJob = 64;
    bool allowKernelChanges = false;
    bool allowReboot = false;
    bool requireSnapshotForReboot = true;
    bool enforceMaintenanceWindow = false;
    int windowStartHourUtc = 22;
    int windowEndHourUtc = 6;
};

class PolicyEngine {
  public:
    explicit PolicyEngine(PolicyConfig config);

    const PolicyConfig& config() const { return config_; }
    bool isActionAllowed(const std::string& action) const;

    // Полная проверка задания: действие, объём, репозитории, ядро, окно.
    Status check(const protocol::JobEnvelope& job, std::chrono::system_clock::time_point now) const;

  private:
    Status checkInstallPackages(const protocol::JobEnvelope& job) const;
    Status checkWindow(std::chrono::system_clock::time_point now) const;

    PolicyConfig config_;
};

}  // namespace contour::agent
