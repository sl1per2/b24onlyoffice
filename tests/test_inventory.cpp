// SPDX-License-Identifier: Apache-2.0
#include <algorithm>

#include "TestHarness.h"
#include "contour/agent/Collectors.h"
#include "contour/core/Util.h"
#include "contour/crypto/Crypto.h"
#include "contour/protocol/Inventory.h"

namespace {

std::filesystem::path fixture(const std::string& name) {
    return std::filesystem::path(CONTOUR_TEST_FIXTURES) / name;
}

}  // namespace

TEST(dpkg_parser_reads_only_installed_packages) {
    auto content = contour::util::readFile(fixture("dpkg_status.txt"));
    CHECK_OK(content);
    auto packages = contour::agent::DpkgCollector::parseStatus(content.value());
    CHECK_OK(packages);
    CHECK_EQ(packages.value().size(), 3u);  // removed-pkg отброшен

    const auto has = [&](const std::string& name) {
        return std::any_of(packages.value().begin(), packages.value().end(),
                           [&](const contour::protocol::PackageRecord& p) { return p.name == name; });
    };
    CHECK(has("openssl"));
    CHECK(has("curl"));
    CHECK(has("libssl3"));
    CHECK(!has("removed-pkg"));

    for (const auto& pkg : packages.value()) {
        CHECK(!pkg.version.empty());
        CHECK(!pkg.purl.empty());
        CHECK_EQ(pkg.source, std::string("dpkg"));
    }
}

TEST(os_release_collector_parses_debian) {
    contour::agent::OsReleaseCollector collector(fixture("os-release"));
    contour::protocol::InventoryReport report;
    CHECK_OK(collector.collect(report));
    CHECK_EQ(report.os.id, std::string("debian"));
    CHECK_EQ(report.os.versionId, std::string("12"));
    CHECK_EQ(report.os.versionCodename, std::string("bookworm"));
    CHECK(!report.os.kernel.empty());
    CHECK(!report.os.hostname.empty());
}

TEST(inventory_json_roundtrip) {
    contour::protocol::InventoryReport report;
    report.hostId = "host-1";
    report.collectedAt = "2026-12-18T20:00:00Z";
    report.os.id = "debian";
    report.os.versionId = "12";
    report.os.hostname = "srv-1";
    report.hardware.cpuCores = 4;
    report.hardware.memoryBytes = 8ull * 1024 * 1024 * 1024;
    report.packages.push_back(contour::protocol::PackageRecord{"openssl", "3.0.11", "amd64", "dpkg",
                                                               "pkg:deb/openssl@3.0.11?arch=amd64"});
    report.network.push_back(contour::protocol::NetworkInterface{"eth0", "aa:bb:cc:dd:ee:ff", "up",
                                                                 {"10.0.0.5"}, {}});

    auto roundtrip = contour::protocol::InventoryReport::fromJson(report.toJson());
    CHECK_OK(roundtrip);
    CHECK_EQ(roundtrip.value().hostId, std::string("host-1"));
    CHECK_EQ(roundtrip.value().packages.size(), 1u);
    CHECK_EQ(roundtrip.value().packages[0].name, std::string("openssl"));
    CHECK_EQ(roundtrip.value().network[0].ipv4[0], std::string("10.0.0.5"));
    CHECK_EQ(roundtrip.value().hardware.memoryBytes, report.hardware.memoryBytes);
}

TEST(inventory_fingerprint_is_stable_and_sensitive) {
    contour::protocol::InventoryReport report;
    report.hostId = "host-1";
    report.os.id = "debian";
    report.os.hostname = "srv-1";
    report.hardware.serial = "SN-123";
    report.hardware.cpuModel = "Xeon";
    report.hardware.cpuCores = 8;
    report.hardware.memoryBytes = 1024;
    report.network.push_back(contour::protocol::NetworkInterface{"eth0", "aa:bb:cc:dd:ee:ff", "up", {}, {}});

    const auto first = report.fingerprint(*contour::crypto::crypto());
    const auto second = report.fingerprint(*contour::crypto::crypto());
    CHECK_EQ(first, second);
    CHECK_EQ(first.size(), 64u);

    report.hardware.serial = "SN-999";  // подмена «железа» меняет отпечаток
    const auto third = report.fingerprint(*contour::crypto::crypto());
    CHECK(first != third);
}

TEST(collectors_work_on_real_system) {
    // Интеграционная проверка на живой системе: агент обязан собирать данные
    // на Debian-хосте без внешних инструментов.
    contour::agent::CollectorRegistry registry;
    registry.add(std::make_unique<contour::agent::OsReleaseCollector>());
    registry.add(std::make_unique<contour::agent::HardwareCollector>());
    registry.add(std::make_unique<contour::agent::NetworkCollector>());
    registry.add(std::make_unique<contour::agent::DpkgCollector>());

    contour::protocol::InventoryReport report;
    (void)registry.runAll(report);
    CHECK(!report.os.name.empty());
    CHECK(report.hardware.cpuCores > 0);
    CHECK(report.hardware.memoryBytes > 0);
    CHECK(!report.packages.empty());
}
