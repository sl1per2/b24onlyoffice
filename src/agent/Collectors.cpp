// SPDX-License-Identifier: Apache-2.0
#include "contour/agent/Collectors.h"

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <netinet/in.h>
#include <sys/utsname.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fstream>
#include <map>
#include <set>
#include <sstream>

#include "contour/core/Util.h"

namespace contour::agent {
namespace {

std::string trim(const std::string& value) {
    const auto begin = value.find_first_not_of(" \t\r\n");
    if (begin == std::string::npos) return std::string();
    const auto end = value.find_last_not_of(" \t\r\n");
    return value.substr(begin, end - begin + 1);
}

std::string unquote(const std::string& value) {
    if (value.size() >= 2 && (value.front() == '"' || value.front() == '\'') && value.back() == value.front()) {
        return value.substr(1, value.size() - 2);
    }
    return value;
}

// Чтение одного файла: если недоступен — пустая строка (не ошибка: часть
// sysfs/dmi полей закрыта правами и это нормальная ситуация).
std::string readOptional(const std::filesystem::path& path) {
    auto result = util::readFile(path);
    if (result.isError()) return std::string();
    return trim(result.value());
}

uint64_t parseU64(const std::string& text) {
    if (text.empty()) return 0;
    errno = 0;
    char* end = nullptr;
    const unsigned long long value = std::strtoull(text.c_str(), &end, 10);
    if (errno != 0) return 0;
    return static_cast<uint64_t>(value);
}

}  // namespace

OsReleaseCollector::OsReleaseCollector(std::filesystem::path osReleasePath)
    : osReleasePath_(std::move(osReleasePath)) {}

Status OsReleaseCollector::collect(protocol::InventoryReport& report) const {
    auto content = util::readFile(osReleasePath_);
    if (content.isError()) {
        return Status::fail(ErrorCode::IoError, "cannot read " + osReleasePath_.string());
    }
    std::map<std::string, std::string> fields;
    std::istringstream stream(content.value());
    std::string line;
    while (std::getline(stream, line)) {
        const auto eq = line.find('=');
        if (eq == std::string::npos) continue;
        fields[trim(line.substr(0, eq))] = unquote(trim(line.substr(eq + 1)));
    }

    auto& os = report.os;
    os.id = fields["ID"];
    os.name = fields.count("PRETTY_NAME") ? fields["PRETTY_NAME"] : fields["NAME"];
    os.versionId = fields["VERSION_ID"];
    os.versionCodename = fields["VERSION_CODENAME"];

    struct utsname info {};
    if (::uname(&info) == 0) {
        os.kernel = info.release;
        os.arch = info.machine;
        if (os.hostname.empty()) os.hostname = info.nodename;
    }
    if (os.hostname.empty()) os.hostname = util::hostname();

    if (os.id.empty() && !os.name.empty()) {
        // Astra и производные могут не иметь ID — не выдумываем, но фиксируем.
        os.id = "unknown";
    }
    return Status::ok();
}

DpkgCollector::DpkgCollector(std::filesystem::path statusPath) : statusPath_(std::move(statusPath)) {}

Result<std::vector<protocol::PackageRecord>> DpkgCollector::parseStatus(std::string_view content) {
    std::vector<protocol::PackageRecord> packages;
    std::istringstream stream{std::string(content)};
    std::string line;
    std::map<std::string, std::string> fields;

    auto flush = [&]() {
        if (fields.empty()) return;
        const auto status = fields["Status"];
        const bool installed = status.find("installed") != std::string::npos;
        const auto name = fields["Package"];
        if (installed && !name.empty()) {
            protocol::PackageRecord pkg;
            pkg.name = name;
            pkg.version = fields["Version"];
            pkg.arch = fields["Architecture"];
            pkg.source = "dpkg";
            pkg.purl = "pkg:deb/" + pkg.name + "@" + pkg.version + "?arch=" + pkg.arch;
            packages.push_back(std::move(pkg));
        }
        fields.clear();
    };

    while (std::getline(stream, line)) {
        if (line.empty() || line == "\r") {
            flush();
            continue;
        }
        if (line[0] == ' ' || line[0] == '\t') continue;  // продолжение предыдущего поля
        const auto colon = line.find(':');
        if (colon == std::string::npos) continue;
        fields[trim(line.substr(0, colon))] = trim(line.substr(colon + 1));
    }
    flush();

    std::sort(packages.begin(), packages.end(),
              [](const protocol::PackageRecord& a, const protocol::PackageRecord& b) {
                  return a.name < b.name;
              });
    return Result<std::vector<protocol::PackageRecord>>::ok(std::move(packages));
}

Status DpkgCollector::collect(protocol::InventoryReport& report) const {
    auto content = util::readFile(statusPath_);
    if (content.isError()) {
        return Status::fail(ErrorCode::IoError, "cannot read " + statusPath_.string());
    }
    auto packages = parseStatus(content.value());
    if (packages.isError()) return Status::fail(packages.error().code, packages.error().message);
    report.packages = packages.take();
    return Status::ok();
}

HardwareCollector::HardwareCollector(std::filesystem::path root) : root_(std::move(root)) {}

Status HardwareCollector::collect(protocol::InventoryReport& report) const {
    auto& hw = report.hardware;

    auto cpuinfo = util::readFile(root_ / "proc/cpuinfo");
    if (cpuinfo.isOk()) {
        std::istringstream stream(cpuinfo.value());
        std::string line;
        uint32_t processors = 0;
        while (std::getline(stream, line)) {
            if (line.rfind("processor", 0) == 0) ++processors;
            if (hw.cpuModel.empty() && line.rfind("model name", 0) == 0) {
                const auto colon = line.find(':');
                if (colon != std::string::npos) hw.cpuModel = trim(line.substr(colon + 1));
            }
        }
        hw.cpuCores = processors;
    }

    auto meminfo = util::readFile(root_ / "proc/meminfo");
    if (meminfo.isOk()) {
        std::istringstream stream(meminfo.value());
        std::string line;
        while (std::getline(stream, line)) {
            if (line.rfind("MemTotal:", 0) == 0) {
                std::istringstream parts(line.substr(9));
                uint64_t kb = 0;
                parts >> kb;
                hw.memoryBytes = kb * 1024ULL;
                break;
            }
        }
    }

    const auto dmi = root_ / "sys/class/dmi/id";
    hw.vendor = readOptional(dmi / "sys_vendor");
    hw.product = readOptional(dmi / "product_name");
    hw.serial = readOptional(dmi / "product_serial");
    hw.biosVersion = readOptional(dmi / "bios_version");

    const auto blockRoot = root_ / "sys/block";
    std::error_code ec;
    if (std::filesystem::is_directory(blockRoot, ec)) {
        for (const auto& entry : std::filesystem::directory_iterator(blockRoot, ec)) {
            const auto name = entry.path().filename().string();
            if (name.rfind("loop", 0) == 0 || name.rfind("ram", 0) == 0 || name.rfind("sr", 0) == 0 ||
                name.rfind("dm-", 0) == 0) {
                continue;
            }
            protocol::DiskInfo disk;
            disk.name = name;
            const uint64_t sectors = parseU64(readOptional(entry.path() / "size"));
            disk.sizeBytes = sectors * 512ULL;
            disk.model = readOptional(entry.path() / "device/model");
            disk.serial = readOptional(entry.path() / "device/serial");
            if (disk.sizeBytes > 0) hw.disks.push_back(std::move(disk));
        }
    }

    return Status::ok();
}

NetworkCollector::NetworkCollector(std::filesystem::path root) : root_(std::move(root)) {}

Status NetworkCollector::collect(protocol::InventoryReport& report) const {
    std::map<std::string, protocol::NetworkInterface> interfaces;
    std::vector<std::string> order;

    const auto netRoot = root_ / "sys/class/net";
    std::error_code ec;
    if (std::filesystem::is_directory(netRoot, ec)) {
        for (const auto& entry : std::filesystem::directory_iterator(netRoot, ec)) {
            const auto name = entry.path().filename().string();
            protocol::NetworkInterface nic;
            nic.name = name;
            nic.mac = readOptional(entry.path() / "address");
            nic.state = readOptional(entry.path() / "operstate");
            order.push_back(name);
            interfaces[name] = nic;
        }
    }

    struct ifaddrs* head = nullptr;
    if (::getifaddrs(&head) == 0) {
        for (struct ifaddrs* it = head; it != nullptr; it = it->ifa_next) {
            if (it->ifa_addr == nullptr || it->ifa_name == nullptr) continue;
            const std::string name = it->ifa_name;
            char buffer[INET6_ADDRSTRLEN] = {};
            if (it->ifa_addr->sa_family == AF_INET) {
                const auto* addr = reinterpret_cast<const struct sockaddr_in*>(it->ifa_addr);
                if (::inet_ntop(AF_INET, &addr->sin_addr, buffer, sizeof(buffer)) != nullptr) {
                    interfaces[name].ipv4.emplace_back(buffer);
                }
            } else if (it->ifa_addr->sa_family == AF_INET6) {
                const auto* addr = reinterpret_cast<const struct sockaddr_in6*>(it->ifa_addr);
                if (::inet_ntop(AF_INET6, &addr->sin6_addr, buffer, sizeof(buffer)) != nullptr) {
                    interfaces[name].ipv6.emplace_back(buffer);
                }
            }
            if (interfaces.find(name) == interfaces.end()) {
                protocol::NetworkInterface nic;
                nic.name = name;
                interfaces[name] = nic;
                order.push_back(name);
            }
        }
        ::freeifaddrs(head);
    }

    std::sort(order.begin(), order.end());
    for (const auto& name : order) {
        auto& nic = interfaces[name];
        if (nic.ipv4.empty() && nic.state.empty()) continue;  // шум: интерфейсы без адресов
        report.network.push_back(nic);
    }
    return Status::ok();
}

SystemdCollector::SystemdCollector(std::vector<std::filesystem::path> unitDirs)
    : unitDirs_(std::move(unitDirs)) {}

Status SystemdCollector::collect(protocol::InventoryReport& report) const {
    std::set<std::string> units;
    std::error_code ec;
    for (const auto& dir : unitDirs_) {
        if (!std::filesystem::is_directory(dir, ec)) continue;
        for (const auto& entry : std::filesystem::directory_iterator(dir, ec)) {
            const auto name = entry.path().filename().string();
            if (name.size() > 8 && name.compare(name.size() - 8, 8, ".service") == 0) {
                units.insert(name);
            }
        }
    }

    std::set<std::string> enabled;
    const auto wantsRoot = std::filesystem::path("/etc/systemd/system");
    if (std::filesystem::is_directory(wantsRoot, ec)) {
        for (const auto& entry : std::filesystem::directory_iterator(wantsRoot, ec)) {
            if (!entry.is_directory()) continue;
            const auto dirName = entry.path().filename().string();
            if (dirName.find(".wants") == std::string::npos) continue;
            for (const auto& unit : std::filesystem::directory_iterator(entry.path(), ec)) {
                enabled.insert(unit.path().filename().string());
            }
        }
    }

    for (const auto& unit : units) {
        protocol::ServiceRecord record;
        record.name = unit;
        // Состояние «active» требует обращения к systemd (D-Bus); в этой версии
        // агент не имеет права опрашивать менеджер служб во время инвентаризации,
        // поэтому фиксируется только факт наличия и включённости.
        record.state = "unknown";
        record.enabled = enabled.count(unit) != 0 ? "enabled" : "disabled";
        report.services.push_back(std::move(record));
    }
    return Status::ok();
}

void CollectorRegistry::add(std::unique_ptr<ICollector> collector) {
    if (collector) collectors_.push_back(std::move(collector));
}

Status CollectorRegistry::runAll(protocol::InventoryReport& report) const {
    Status result = Status::ok();
    for (const auto& collector : collectors_) {
        auto st = collector->collect(report);
        if (st.isError()) {
            // Фиксируем первую ошибку, но продолжаем: неполный инвентарь полезнее пустого.
            log::warn("collector '" + collector->name() + "' failed: " + st.error().message);
            if (result.isOk()) {
                result = Status::fail(st.error().code, collector->name() + ": " + st.error().message);
            }
        }
    }
    return result;
}

std::vector<std::string> CollectorRegistry::names() const {
    std::vector<std::string> out;
    for (const auto& collector : collectors_) out.push_back(collector->name());
    return out;
}

}  // namespace contour::agent
