// SPDX-License-Identifier: Apache-2.0
#include <algorithm>
#include <map>
#include <set>

#include "contour/core/Util.h"
#include "contour/server/Repository.h"

namespace contour::server {

FileRepository::FileRepository(std::filesystem::path root) : root_(std::move(root)) {}

Status FileRepository::migrate(const std::filesystem::path& schemaPath) {
    (void)schemaPath;
    auto st = util::ensureDir(root_ / "inventories");
    if (st.isError()) return st;
    return util::ensureDir(root_ / "results");
}

Status FileRepository::storeInventory(const protocol::InventoryReport& report) {
    auto st = util::ensureDir(root_ / "inventories");
    if (st.isError()) return st;
    std::string safe = report.collectedAt;
    for (char& c : safe) {
        if (c == ':' || c == ' ') c = '-';
    }
    const auto path = root_ / "inventories" / (report.hostId + "-" + safe + ".json");
    return util::writeFileAtomic(path, report.toJson().dumpPretty());
}

Status FileRepository::storeJobResult(const protocol::JobResult& result) {
    auto st = util::ensureDir(root_ / "results");
    if (st.isError()) return st;
    return util::writeFileAtomic(root_ / "results" / (result.jobId + ".json"), result.toJson().dumpPretty());
}

Result<Summary> FileRepository::summary() {
    Summary summary;
    std::map<std::string, int64_t> bySeverity;
    std::set<std::string> hosts;
    std::set<std::string> packages;

    for (const auto& path : util::listFilesSorted(root_ / "inventories", ".json")) {
        auto content = util::readFile(path);
        if (content.isError()) continue;
        auto parsed = json::Value::parse(content.value());
        if (parsed.isError()) continue;
        auto report = protocol::InventoryReport::fromJson(parsed.value());
        if (report.isError()) continue;
        hosts.insert(report.value().hostId);
        summary.inventories++;
        for (const auto& pkg : report.value().packages) {
            packages.insert(report.value().hostId + "/" + pkg.name + "/" + pkg.arch);
        }
    }

    for (const auto& path : util::listFilesSorted(root_ / "results", ".json")) {
        auto content = util::readFile(path);
        if (content.isError()) continue;
        auto parsed = json::Value::parse(content.value());
        if (parsed.isError()) continue;
        auto result = protocol::JobResult::fromJson(parsed.value());
        if (result.isError()) continue;
        summary.jobResults++;
        const auto* oscap = result.value().detail.find("oscap");
        if (oscap == nullptr || !oscap->isObject()) continue;
        const auto* rules = oscap->find("rules");
        if (rules == nullptr || !rules->isArray()) continue;
        for (const auto& rule : rules->items()) {
            const auto* value = rule.find("result");
            if (value == nullptr || value->asString() != "fail") continue;
            const auto* severity = rule.find("severity");
            bySeverity[severity != nullptr ? severity->asString() : "unknown"]++;
            summary.oscapFindings++;
        }
    }

    summary.hosts = static_cast<int64_t>(hosts.size());
    summary.packages = static_cast<int64_t>(packages.size());
    for (const auto& [severity, count] : bySeverity) summary.findingsBySeverity.emplace_back(severity, count);
    return Result<Summary>::ok(std::move(summary));
}

Result<std::vector<HostRow>> FileRepository::hosts() {
    std::map<std::string, HostRow> rows;
    for (const auto& path : util::listFilesSorted(root_ / "inventories", ".json")) {
        auto content = util::readFile(path);
        if (content.isError()) continue;
        auto parsed = json::Value::parse(content.value());
        if (parsed.isError()) continue;
        auto report = protocol::InventoryReport::fromJson(parsed.value());
        if (report.isError()) continue;
        const auto& value = report.value();
        HostRow row;
        row.hostId = value.hostId;
        row.hostname = value.os.hostname;
        row.osId = value.os.id;
        row.osVersion = value.os.versionId;
        row.fingerprint = value.fingerprint(*crypto::crypto());
        row.lastSeen = value.collectedAt;
        row.packages = static_cast<int64_t>(value.packages.size());
        rows[value.hostId] = row;
    }
    std::vector<HostRow> out;
    out.reserve(rows.size());
    for (auto& [id, row] : rows) out.push_back(row);
    return Result<std::vector<HostRow>>::ok(std::move(out));
}

Result<std::string> FileRepository::fingerprintOf(const std::string& hostId) {
    auto all = hosts();
    if (all.isError()) return Result<std::string>::fail(all.error().code, all.error().message);
    for (const auto& row : all.value()) {
        if (row.hostId == hostId) return Result<std::string>::ok(row.fingerprint);
    }
    return Result<std::string>::fail(ErrorCode::NotFound, "host not found: " + hostId);
}

}  // namespace contour::server
