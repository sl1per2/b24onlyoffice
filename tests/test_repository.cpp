// SPDX-License-Identifier: Apache-2.0
#include <cstdlib>
#include <iostream>

#include "TestHarness.h"
#include "contour/core/Util.h"
#include "contour/protocol/Inventory.h"
#include "contour/protocol/Job.h"
#include "contour/protocol/Oscap.h"
#include "contour/server/Repository.h"

namespace {

struct TempStore {
    std::filesystem::path dir;

    TempStore() {
        dir = std::filesystem::temp_directory_path() / ("contour-store-" + contour::util::uuidV4());
        std::filesystem::create_directories(dir);
    }
    ~TempStore() {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
};

contour::protocol::InventoryReport sampleInventory(const std::string& hostId, const std::string& collectedAt) {
    contour::protocol::InventoryReport report;
    report.hostId = hostId;
    report.collectedAt = collectedAt;
    report.os.id = "debian";
    report.os.name = "Debian GNU/Linux 12 (bookworm)";
    report.os.versionId = "12";
    report.os.hostname = "srv-1";
    report.os.kernel = "6.1.0-18-amd64";
    report.os.arch = "x86_64";
    report.hardware.cpuModel = "Xeon";
    report.hardware.cpuCores = 4;
    report.hardware.memoryBytes = 8ull * 1024 * 1024 * 1024;
    report.packages.push_back({"openssl", "3.0.11-1~deb12u2", "amd64", "dpkg", "pkg:deb/openssl@3.0.11"});
    report.packages.push_back({"curl", "7.88.1-10+deb12u5", "amd64", "dpkg", "pkg:deb/curl@7.88.1"});
    report.services.push_back({"ssh.service", "unknown", "enabled"});
    return report;
}

contour::protocol::JobResult sampleOscapResult(const std::string& hostId) {
    auto xml = contour::util::readFile(std::filesystem::path(CONTOUR_TEST_FIXTURES) / "arf_sample.xml");
    contour::protocol::OscapScanResult scan;
    scan.profile = "standard";
    scan.scannedAt = "2026-12-18T21:00:00Z";
    auto rules = contour::protocol::parseXccdfRuleResults(xml.value());
    scan.rules = rules.take();

    contour::protocol::JobResult result;
    result.jobId = "job-1";
    result.hostId = hostId;
    result.status = "ok";
    result.message = "oscap scan completed";
    result.startedAt = "2026-12-18T20:59:00Z";
    result.finishedAt = "2026-12-18T21:00:00Z";
    result.detail = contour::json::Value::object();
    result.detail.set("oscap", scan.toJson());
    return result;
}

}  // namespace

TEST(file_repository_stores_and_summarizes) {
    TempStore store;
    contour::server::FileRepository repo(store.dir);
    CHECK_OK(repo.migrate(""));

    CHECK_OK(repo.storeInventory(sampleInventory("host-1", "2026-12-18T20:00:00Z")));
    CHECK_OK(repo.storeInventory(sampleInventory("host-1", "2026-12-18T21:00:00Z")));
    CHECK_OK(repo.storeJobResult(sampleOscapResult("host-1")));

    auto summary = repo.summary();
    CHECK_OK(summary);
    CHECK_EQ(summary.value().hosts, 1);
    CHECK_EQ(summary.value().inventories, 2);
    CHECK_EQ(summary.value().jobResults, 1);
    CHECK_EQ(summary.value().oscapFindings, 2);  // два fail в фикстуре
    CHECK_EQ(summary.value().packages, 2);

    auto hosts = repo.hosts();
    CHECK_OK(hosts);
    CHECK_EQ(hosts.value().size(), 1u);
    CHECK_EQ(hosts.value()[0].hostId, std::string("host-1"));
    CHECK_EQ(hosts.value()[0].packages, 2);

    auto fingerprint = repo.fingerprintOf("host-1");
    CHECK_OK(fingerprint);
    CHECK_EQ(fingerprint.value().size(), 64u);
    CHECK_ERR(repo.fingerprintOf("unknown-host"), contour::ErrorCode::NotFound);
}

TEST(postgres_repository_roundtrip) {
    const char* dsn = std::getenv("CONTOUR_TEST_DSN");
    if (dsn == nullptr || std::string(dsn).empty()) {
        std::cout << "       (пропущено: CONTOUR_TEST_DSN не задан)\n";
        return;
    }
    contour::server::PgRepository repo(dsn);
    CHECK_OK(repo.connect());

    const auto schema = std::filesystem::path(CONTOUR_TEST_FIXTURES).parent_path().parent_path() / "sql" /
                        "001_init.sql";
    CHECK_OK(repo.migrate(schema));

    CHECK_OK(repo.storeInventory(sampleInventory("pg-host-1", "2026-12-18T20:00:00Z")));
    CHECK_OK(repo.storeJobResult(sampleOscapResult("pg-host-1")));
    // Идемпотентность: повторная отправка не должна ломать данные.
    CHECK_OK(repo.storeInventory(sampleInventory("pg-host-1", "2026-12-18T20:00:00Z")));
    CHECK_OK(repo.storeJobResult(sampleOscapResult("pg-host-1")));

    auto fingerprint = repo.fingerprintOf("pg-host-1");
    CHECK_OK(fingerprint);
    CHECK_EQ(fingerprint.value().size(), 64u);

    auto summary = repo.summary();
    CHECK_OK(summary);
    CHECK(summary.value().hosts >= 1);
    CHECK_EQ(summary.value().oscapFindings, 2);
}
