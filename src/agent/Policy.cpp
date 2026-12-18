// SPDX-License-Identifier: Apache-2.0
#include "contour/agent/Policy.h"

#include <algorithm>
#include <ctime>

namespace contour::agent {
namespace {

bool startsWith(const std::string& value, const std::string& prefix) {
    return value.size() >= prefix.size() && value.compare(0, prefix.size(), prefix) == 0;
}

bool isKernelPackage(const std::string& name) {
    static const char* kKernelPrefixes[] = {"linux-image", "linux-headers", "linux-modules",
                                            "linux-generic", "kernel", "kernel-core", "kernel-devel"};
    for (const char* prefix : kKernelPrefixes) {
        if (startsWith(name, prefix)) return true;
    }
    return false;
}

bool isBootloaderPackage(const std::string& name) {
    return startsWith(name, "grub") || startsWith(name, "shim") || startsWith(name, "systemd-boot");
}

}  // namespace

PolicyEngine::PolicyEngine(PolicyConfig config) : config_(std::move(config)) {}

bool PolicyEngine::isActionAllowed(const std::string& action) const {
    return std::find(config_.allowedActions.begin(), config_.allowedActions.end(), action) !=
           config_.allowedActions.end();
}

Status PolicyEngine::check(const protocol::JobEnvelope& job, std::chrono::system_clock::time_point now) const {
    if (!isActionAllowed(job.action)) {
        return Status::fail(ErrorCode::PolicyViolation, "action not allowed on this host: " + job.action);
    }

    if (job.action == "install_packages") {
        auto st = checkInstallPackages(job);
        if (st.isError()) return st;
    }

    if (job.action == "reboot") {
        if (!config_.allowReboot) {
            return Status::fail(ErrorCode::PolicyViolation, "reboot is disabled by host policy");
        }
        const auto* snapshot = job.params.find("snapshot");
        const bool hasSnapshot = snapshot != nullptr && snapshot->asString() == "required";
        if (config_.requireSnapshotForReboot && !hasSnapshot) {
            return Status::fail(ErrorCode::PolicyViolation, "reboot requires a verified snapshot");
        }
    }

    if (config_.enforceMaintenanceWindow) {
        auto st = checkWindow(now);
        if (st.isError()) return st;
    }

    return Status::ok();
}

Status PolicyEngine::checkInstallPackages(const protocol::JobEnvelope& job) const {
    const auto* packages = job.params.find("packages");
    if (packages == nullptr || !packages->isArray() || packages->items().empty()) {
        return Status::fail(ErrorCode::PolicyViolation, "install_packages requires a non-empty package list");
    }
    if (packages->items().size() > config_.maxPackagesPerJob) {
        return Status::fail(ErrorCode::PolicyViolation,
                            "package count exceeds host limit (" +
                                std::to_string(config_.maxPackagesPerJob) + ")");
    }
    for (const auto& item : packages->items()) {
        if (!item.isObject()) {
            return Status::fail(ErrorCode::PolicyViolation, "package entry must be an object");
        }
        const auto* name = item.find("name");
        const auto* version = item.find("version");
        const auto* repo = item.find("repo");
        const auto* checksum = item.find("sha256");
        if (name == nullptr || !name->isString() || name->asString().empty()) {
            return Status::fail(ErrorCode::PolicyViolation, "package name is required");
        }
        if (version == nullptr || !version->isString() || version->asString().empty()) {
            return Status::fail(ErrorCode::PolicyViolation, "package version is required");
        }
        if (checksum == nullptr || !checksum->isString() || checksum->asString().size() != 64) {
            return Status::fail(ErrorCode::PolicyViolation,
                                "package sha256 is required (pinning by hash)");
        }
        if (repo == nullptr || !repo->isString()) {
            return Status::fail(ErrorCode::PolicyViolation, "package repo is required");
        }
        const auto repoName = repo->asString();
        if (std::find(config_.allowedRepos.begin(), config_.allowedRepos.end(), repoName) ==
            config_.allowedRepos.end()) {
            return Status::fail(ErrorCode::PolicyViolation, "repository is not trusted: " + repoName);
        }
        const auto pkgName = name->asString();
        if (!config_.allowKernelChanges && (isKernelPackage(pkgName) || isBootloaderPackage(pkgName))) {
            return Status::fail(ErrorCode::PolicyViolation,
                                "kernel/bootloader changes require explicit host policy: " + pkgName);
        }
    }
    return Status::ok();
}

Status PolicyEngine::checkWindow(std::chrono::system_clock::time_point now) const {
    const std::time_t t = std::chrono::system_clock::to_time_t(now);
    std::tm tm{};
    gmtime_r(&t, &tm);
    const int hour = tm.tm_hour;
    const int start = config_.windowStartHourUtc;
    const int end = config_.windowEndHourUtc;
    const bool inside = (start <= end) ? (hour >= start && hour < end) : (hour >= start || hour < end);
    if (!inside) {
        return Status::fail(ErrorCode::PolicyViolation,
                            "outside maintenance window (" + std::to_string(start) + "-" +
                                std::to_string(end) + " UTC)");
    }
    return Status::ok();
}

}  // namespace contour::agent
