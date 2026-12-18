// SPDX-License-Identifier: Apache-2.0
//
// Инвентарь хоста — модель «как в GLPI/FusionInventory», но машиночитаемая
// и пригодная для сопоставления с фидами уязвимостей (purl, версии, подписи).
#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "contour/core/Json.h"
#include "contour/core/Result.h"
#include "contour/crypto/Crypto.h"

namespace contour::protocol {

inline constexpr const char* kInventorySchema = "contour.inventory/v1";

struct PackageRecord {
    std::string name;
    std::string version;
    std::string arch;
    std::string source;  // dpkg | rpm | msi | store | ...
    std::string purl;    // pkg:deb/debian/openssl@3.0.3-1~deb12u2?arch=amd64
};

struct DiskInfo {
    std::string name;
    std::string model;
    std::string serial;
    uint64_t sizeBytes = 0;
};

struct HardwareInfo {
    std::string cpuModel;
    uint32_t cpuCores = 0;
    uint64_t memoryBytes = 0;
    std::string vendor;
    std::string product;
    std::string serial;
    std::string biosVersion;
    std::vector<DiskInfo> disks;
};

struct NetworkInterface {
    std::string name;
    std::string mac;
    std::string state;
    std::vector<std::string> ipv4;
    std::vector<std::string> ipv6;
};

struct ServiceRecord {
    std::string name;
    std::string state;    // active | inactive | unknown
    std::string enabled;  // enabled | disabled | unknown
};

struct OsInfo {
    std::string id;             // debian, ubuntu, astra, windows...
    std::string name;           // «Debian GNU/Linux»
    std::string versionId;      // 12
    std::string versionCodename;  // bookworm
    std::string kernel;
    std::string arch;
    std::string hostname;
};

struct InventoryReport {
    std::string schema = kInventorySchema;
    std::string hostId;
    std::string collectedAt;
    OsInfo os;
    HardwareInfo hardware;
    std::vector<PackageRecord> packages;
    std::vector<NetworkInterface> network;
    std::vector<ServiceRecord> services;

    json::Value toJson() const;
    static Result<InventoryReport> fromJson(const json::Value& value);

    // Отпечаток хоста: SHA-256 канонической формы идентифицирующих полей.
    // Используется в подписанном задании (host_fingerprint) — защита от
    // применения задания на другом хосте и от клонирования ВМ.
    std::string fingerprint(const crypto::IDigest& digest) const;
};

}  // namespace contour::protocol
