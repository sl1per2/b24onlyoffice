// SPDX-License-Identifier: Apache-2.0
#include "contour/protocol/Inventory.h"

#include "contour/core/Util.h"

namespace contour::protocol {
namespace {

json::Value toJsonArray(const std::vector<std::string>& items) {
    json::Value arr = json::Value::array();
    for (const auto& item : items) arr.push(json::Value(item));
    return arr;
}

std::vector<std::string> stringArray(const json::Value& value) {
    std::vector<std::string> out;
    if (!value.isArray()) return out;
    for (const auto& item : value.items()) {
        if (item.isString()) out.push_back(item.asString());
    }
    return out;
}

std::string str(const json::Value& obj, const char* key) {
    const auto* field = obj.find(key);
    return field != nullptr ? field->asString() : std::string();
}

uint64_t u64(const json::Value& obj, const char* key) {
    const auto* field = obj.find(key);
    return field != nullptr ? static_cast<uint64_t>(field->asInt(0)) : 0;
}

}  // namespace

json::Value InventoryReport::toJson() const {
    json::Value root = json::Value::object();
    root.set("schema", json::Value(schema));
    root.set("host_id", json::Value(hostId));
    root.set("collected_at", json::Value(collectedAt));

    json::Value osJson = json::Value::object();
    osJson.set("id", json::Value(os.id));
    osJson.set("name", json::Value(os.name));
    osJson.set("version_id", json::Value(os.versionId));
    osJson.set("version_codename", json::Value(os.versionCodename));
    osJson.set("kernel", json::Value(os.kernel));
    osJson.set("arch", json::Value(os.arch));
    osJson.set("hostname", json::Value(os.hostname));
    root.set("os", osJson);

    json::Value hw = json::Value::object();
    hw.set("cpu_model", json::Value(hardware.cpuModel));
    hw.set("cpu_cores", json::Value(static_cast<int64_t>(hardware.cpuCores)));
    hw.set("memory_bytes", json::Value(static_cast<int64_t>(hardware.memoryBytes)));
    hw.set("vendor", json::Value(hardware.vendor));
    hw.set("product", json::Value(hardware.product));
    hw.set("serial", json::Value(hardware.serial));
    hw.set("bios_version", json::Value(hardware.biosVersion));
    json::Value disks = json::Value::array();
    for (const auto& disk : hardware.disks) {
        json::Value d = json::Value::object();
        d.set("name", json::Value(disk.name));
        d.set("model", json::Value(disk.model));
        d.set("serial", json::Value(disk.serial));
        d.set("size_bytes", json::Value(static_cast<int64_t>(disk.sizeBytes)));
        disks.push(std::move(d));
    }
    hw.set("disks", disks);
    root.set("hardware", hw);

    json::Value pkgs = json::Value::array();
    for (const auto& p : packages) {
        json::Value item = json::Value::object();
        item.set("name", json::Value(p.name));
        item.set("version", json::Value(p.version));
        item.set("arch", json::Value(p.arch));
        item.set("source", json::Value(p.source));
        item.set("purl", json::Value(p.purl));
        pkgs.push(std::move(item));
    }
    root.set("packages", pkgs);

    json::Value net = json::Value::array();
    for (const auto& nic : network) {
        json::Value item = json::Value::object();
        item.set("name", json::Value(nic.name));
        item.set("mac", json::Value(nic.mac));
        item.set("state", json::Value(nic.state));
        item.set("ipv4", toJsonArray(nic.ipv4));
        item.set("ipv6", toJsonArray(nic.ipv6));
        net.push(std::move(item));
    }
    root.set("network", net);

    json::Value svc = json::Value::array();
    for (const auto& s : services) {
        json::Value item = json::Value::object();
        item.set("name", json::Value(s.name));
        item.set("state", json::Value(s.state));
        item.set("enabled", json::Value(s.enabled));
        svc.push(std::move(item));
    }
    root.set("services", svc);

    return root;
}

Result<InventoryReport> InventoryReport::fromJson(const json::Value& value) {
    if (!value.isObject()) {
        return Result<InventoryReport>::fail(ErrorCode::ParseError, "inventory must be an object");
    }
    InventoryReport report;
    report.schema = str(value, "schema");
    if (report.schema.empty()) report.schema = kInventorySchema;
    report.hostId = str(value, "host_id");
    report.collectedAt = str(value, "collected_at");
    if (report.hostId.empty()) {
        return Result<InventoryReport>::fail(ErrorCode::ParseError, "host_id is required");
    }

    if (const auto* os = value.find("os"); os != nullptr && os->isObject()) {
        report.os.id = str(*os, "id");
        report.os.name = str(*os, "name");
        report.os.versionId = str(*os, "version_id");
        report.os.versionCodename = str(*os, "version_codename");
        report.os.kernel = str(*os, "kernel");
        report.os.arch = str(*os, "arch");
        report.os.hostname = str(*os, "hostname");
    }
    if (const auto* hw = value.find("hardware"); hw != nullptr && hw->isObject()) {
        report.hardware.cpuModel = str(*hw, "cpu_model");
        report.hardware.cpuCores = static_cast<uint32_t>(u64(*hw, "cpu_cores"));
        report.hardware.memoryBytes = u64(*hw, "memory_bytes");
        report.hardware.vendor = str(*hw, "vendor");
        report.hardware.product = str(*hw, "product");
        report.hardware.serial = str(*hw, "serial");
        report.hardware.biosVersion = str(*hw, "bios_version");
        if (const auto* disks = hw->find("disks"); disks != nullptr && disks->isArray()) {
            for (const auto& d : disks->items()) {
                DiskInfo disk;
                disk.name = str(d, "name");
                disk.model = str(d, "model");
                disk.serial = str(d, "serial");
                disk.sizeBytes = u64(d, "size_bytes");
                report.hardware.disks.push_back(std::move(disk));
            }
        }
    }
    if (const auto* pkgs = value.find("packages"); pkgs != nullptr && pkgs->isArray()) {
        for (const auto& item : pkgs->items()) {
            PackageRecord p;
            p.name = str(item, "name");
            p.version = str(item, "version");
            p.arch = str(item, "arch");
            p.source = str(item, "source");
            p.purl = str(item, "purl");
            if (!p.name.empty()) report.packages.push_back(std::move(p));
        }
    }
    if (const auto* net = value.find("network"); net != nullptr && net->isArray()) {
        for (const auto& item : net->items()) {
            NetworkInterface nic;
            nic.name = str(item, "name");
            nic.mac = str(item, "mac");
            nic.state = str(item, "state");
            if (const auto* v4 = item.find("ipv4"); v4 != nullptr) nic.ipv4 = stringArray(*v4);
            if (const auto* v6 = item.find("ipv6"); v6 != nullptr) nic.ipv6 = stringArray(*v6);
            report.network.push_back(std::move(nic));
        }
    }
    if (const auto* svcs = value.find("services"); svcs != nullptr && svcs->isArray()) {
        for (const auto& item : svcs->items()) {
            ServiceRecord s;
            s.name = str(item, "name");
            s.state = str(item, "state");
            s.enabled = str(item, "enabled");
            if (!s.name.empty()) report.services.push_back(std::move(s));
        }
    }

    return Result<InventoryReport>::ok(std::move(report));
}

std::string InventoryReport::fingerprint(const crypto::IDigest& digest) const {
    json::Value identity = json::Value::object();
    identity.set("host_id", json::Value(hostId));
    identity.set("os_id", json::Value(os.id));
    identity.set("os_hostname", json::Value(os.hostname));
    identity.set("machine_serial", json::Value(hardware.serial));
    identity.set("product", json::Value(hardware.product));
    identity.set("cpu_model", json::Value(hardware.cpuModel));
    identity.set("cpu_cores", json::Value(static_cast<int64_t>(hardware.cpuCores)));
    identity.set("memory_bytes", json::Value(static_cast<int64_t>(hardware.memoryBytes)));
    json::Value macs = json::Value::array();
    for (const auto& nic : network) {
        if (!nic.mac.empty() && nic.mac != "00:00:00:00:00:00") macs.push(json::Value(nic.mac));
    }
    identity.set("macs", macs);

    const auto canonical = identity.dump();
    const auto hash = digest.sha256(std::span<const uint8_t>(
        reinterpret_cast<const uint8_t*>(canonical.data()), canonical.size()));
    return util::hexEncode(std::span<const uint8_t>(hash.data(), hash.size()));
}

}  // namespace contour::protocol
