// SPDX-License-Identifier: Apache-2.0
#include <chrono>

#include "TestHarness.h"
#include "contour/agent/Policy.h"
#include "contour/core/Util.h"

namespace {

using contour::agent::PolicyConfig;
using contour::agent::PolicyEngine;
using contour::ErrorCode;

contour::protocol::JobEnvelope job(const std::string& action,
                                   const contour::json::Value& params = contour::json::Value::object()) {
    contour::protocol::JobEnvelope envelope;
    envelope.jobId = "job-1";
    envelope.hostId = "host-1";
    envelope.keyId = "key";
    envelope.seq = 1;
    envelope.issuedAt = contour::util::iso8601Now();
    envelope.expiresAt = contour::util::iso8601Now();
    envelope.action = action;
    envelope.params = params;
    return envelope;
}

contour::json::Value packages(std::initializer_list<std::tuple<std::string, std::string, std::string>> items) {
    contour::json::Value array = contour::json::Value::array();
    for (const auto& [name, repo, checksum] : items) {
        contour::json::Value pkg = contour::json::Value::object();
        pkg.set("name", contour::json::Value(name));
        pkg.set("version", contour::json::Value(std::string("1.0")));
        pkg.set("repo", contour::json::Value(repo));
        pkg.set("sha256", contour::json::Value(checksum));
        array.push(pkg);
    }
    contour::json::Value params = contour::json::Value::object();
    params.set("packages", array);
    return params;
}

const std::string kSha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

}  // namespace

TEST(policy_allows_known_action) {
    PolicyConfig config;
    PolicyEngine engine(config);
    CHECK_OK(engine.check(job("collect_inventory"), std::chrono::system_clock::now()));
    CHECK(engine.isActionAllowed("run_oscap"));
    CHECK(!engine.isActionAllowed("run_script"));
}

TEST(policy_rejects_unknown_action) {
    PolicyEngine engine(PolicyConfig{});
    CHECK_ERR(engine.check(job("run_command"), std::chrono::system_clock::now()), ErrorCode::PolicyViolation);
    CHECK_ERR(engine.check(job("shell"), std::chrono::system_clock::now()), ErrorCode::PolicyViolation);
}

TEST(policy_rejects_kernel_by_default) {
    PolicyConfig config;
    config.allowedActions = {"install_packages"};
    PolicyEngine engine(config);
    auto params = packages({{"linux-image-amd64", "debian-security", kSha}});
    CHECK_ERR(engine.check(job("install_packages", params), std::chrono::system_clock::now()),
              ErrorCode::PolicyViolation);

    config.allowKernelChanges = true;
    PolicyEngine permissive(config);
    CHECK_OK(permissive.check(job("install_packages", params), std::chrono::system_clock::now()));
}

TEST(policy_rejects_untrusted_repository) {
    PolicyConfig config;
    config.allowedActions = {"install_packages"};
    PolicyEngine engine(config);
    auto params = packages({{"openssl", "random-repo", kSha}});
    CHECK_ERR(engine.check(job("install_packages", params), std::chrono::system_clock::now()),
              ErrorCode::PolicyViolation);
}

TEST(policy_requires_sha256_pinning) {
    PolicyConfig config;
    config.allowedActions = {"install_packages"};
    PolicyEngine engine(config);
    auto params = packages({{"openssl", "debian-security", "short"}});
    CHECK_ERR(engine.check(job("install_packages", params), std::chrono::system_clock::now()),
              ErrorCode::PolicyViolation);
}

TEST(policy_limits_package_count) {
    PolicyConfig config;
    config.allowedActions = {"install_packages"};
    config.maxPackagesPerJob = 1;
    PolicyEngine engine(config);
    auto params = packages({{"openssl", "debian-security", kSha}, {"curl", "debian-security", kSha}});
    CHECK_ERR(engine.check(job("install_packages", params), std::chrono::system_clock::now()),
              ErrorCode::PolicyViolation);
}

TEST(policy_reboot_requires_snapshot) {
    PolicyConfig config;
    config.allowedActions = {"reboot"};
    config.allowReboot = true;
    config.requireSnapshotForReboot = true;
    PolicyEngine engine(config);

    CHECK_ERR(engine.check(job("reboot"), std::chrono::system_clock::now()), ErrorCode::PolicyViolation);

    contour::json::Value params = contour::json::Value::object();
    params.set("snapshot", contour::json::Value(std::string("required")));
    CHECK_OK(engine.check(job("reboot", params), std::chrono::system_clock::now()));
}

TEST(policy_reboot_disabled_rejected) {
    PolicyEngine engine(PolicyConfig{});
    CHECK_ERR(engine.check(job("reboot"), std::chrono::system_clock::now()), ErrorCode::PolicyViolation);
}

TEST(policy_maintenance_window_enforced) {
    PolicyConfig config;
    config.allowedActions = {"collect_inventory"};
    config.enforceMaintenanceWindow = true;
    config.windowStartHourUtc = 0;
    config.windowEndHourUtc = 1;
    PolicyEngine engine(config);
    // Полночь UTC почти всегда вне окна 00:00–01:00, кроме самого часа.
    const auto now = std::chrono::system_clock::now();
    auto verdict = engine.check(job("collect_inventory"), now + std::chrono::hours(6));
    CHECK_ERR(verdict, ErrorCode::PolicyViolation);
}
