// SPDX-License-Identifier: Apache-2.0
#include <algorithm>
#include <iostream>
#include <map>
#include <memory>
#include <string>

#include "contour/agent/Transport.h"
#include "contour/core/Util.h"
#include "contour/crypto/Crypto.h"
#include "contour/protocol/Job.h"
#include "contour/server/Repository.h"

namespace {

void usage() {
    std::cout <<
        "contour-server " CONTOUR_VERSION "\n"
        "Использование: contour-server <команда> [параметры]\n\n"
        "Команды:\n"
        "  migrate     Применить схему БД (--schema)\n"
        "  ingest      Принять инвентарь и результаты из спула (--spool)\n"
        "  enroll      Выдать enrollment-запись хосту (--spool --host --token --pubkey)\n"
        "  issue-job   Подписать и положить задание в спул (--spool --host --action --seq)\n"
        "  summary     Сводка по парку\n"
        "  hosts       Список хостов\n\n"
        "Хранилище: --dsn 'postgresql://...' или --store DIR (файловое).\n"
        "Параметры issue-job: --key-file, --key-id, --fingerprint, --plan, --ttl-hours, --params\n";
}

struct Args {
    std::map<std::string, std::string> values;
    std::map<std::string, bool> flags;

    bool has(const std::string& key) const {
        return values.count(key) != 0 || flags.count(key) != 0;
    }
    std::string get(const std::string& key, const std::string& fallback = std::string()) const {
        const auto it = values.find(key);
        return it == values.end() ? fallback : it->second;
    }
};

Args parseArgs(int argc, char** argv, int start) {
    Args args;
    for (int i = start; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg.rfind("--", 0) != 0) continue;
        const std::string key = arg.substr(2);
        if (i + 1 < argc && std::string(argv[i + 1]).rfind("--", 0) != 0) {
            args.values[key] = argv[++i];
        } else {
            args.flags[key] = true;
        }
    }
    return args;
}

std::unique_ptr<contour::server::IRepository> makeRepository(const Args& args) {
    if (args.has("dsn")) {
        auto repo = std::make_unique<contour::server::PgRepository>(args.get("dsn"));
        return repo;
    }
    if (args.has("store")) {
        return std::make_unique<contour::server::FileRepository>(args.get("store"));
    }
    return nullptr;
}

int fail(const std::string& message) {
    std::cerr << "ошибка: " << message << "\n";
    return 1;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        usage();
        return 2;
    }
    const std::string command = argv[1];
    const Args args = parseArgs(argc, argv, 2);

    if (command == "migrate") {
        auto repo = makeRepository(args);
        if (!repo) return fail("нужен --dsn или --store");
        const auto schema = args.get("schema", "sql/001_init.sql");
        auto st = repo->migrate(schema);
        if (st.isError()) return fail(st.error().toString());
        std::cout << "схема применена: " << schema << "\n";
        return 0;
    }

    if (command == "ingest") {
        auto repo = makeRepository(args);
        if (!repo) return fail("нужен --dsn или --store");
        if (!args.has("spool")) return fail("нужен --spool");
        const std::filesystem::path spool = args.get("spool");
        const auto outbox = spool / "outbox";
        std::error_code ec;
        int inventories = 0;
        int results = 0;
        int errors = 0;
        if (!std::filesystem::is_directory(outbox, ec)) {
            return fail("нет каталога outbox: " + outbox.string());
        }
        for (const auto& hostDir : std::filesystem::directory_iterator(outbox, ec)) {
            if (!hostDir.is_directory()) continue;
            for (const auto& file : std::filesystem::directory_iterator(hostDir.path(), ec)) {
                if (!file.is_regular_file()) continue;
                const auto name = file.path().filename().string();
                if (name.size() < 6 || name.substr(name.size() - 5) != ".json") continue;
                auto content = contour::util::readFile(file.path());
                if (content.isError()) {
                    ++errors;
                    continue;
                }
                auto parsed = contour::json::Value::parse(content.value());
                if (parsed.isError()) {
                    ++errors;
                    continue;
                }
                if (name.rfind("inventory-", 0) == 0) {
                    auto report = contour::protocol::InventoryReport::fromJson(parsed.value());
                    if (report.isError()) {
                        ++errors;
                        continue;
                    }
                    auto st = repo->storeInventory(report.value());
                    if (st.isError()) {
                        std::cerr << "  " << name << ": " << st.error().toString() << "\n";
                        ++errors;
                        continue;
                    }
                    ++inventories;
                } else if (name.rfind("result-", 0) == 0) {
                    auto result = contour::protocol::JobResult::fromJson(parsed.value());
                    if (result.isError()) {
                        ++errors;
                        continue;
                    }
                    auto st = repo->storeJobResult(result.value());
                    if (st.isError()) {
                        std::cerr << "  " << name << ": " << st.error().toString() << "\n";
                        ++errors;
                        continue;
                    }
                    ++results;
                } else {
                    continue;
                }
                const auto archive = spool / "ingested" / hostDir.path().filename();
                contour::util::ensureDir(archive);
                std::filesystem::rename(file.path(), archive / name, ec);
            }
        }
        std::cout << "принято: инвентарей " << inventories << ", результатов " << results
                  << ", ошибок " << errors << "\n";
        return errors == 0 ? 0 : 1;
    }

    if (command == "enroll") {
        if (!args.has("spool")) return fail("нужен --spool");
        const auto spool = std::filesystem::path(args.get("spool"));
        const auto hostId = args.get("host");
        const auto token = args.get("token");
        const auto pubkey = args.get("pubkey");
        if (hostId.empty() || token.empty() || pubkey.empty()) {
            return fail("нужны --host, --token, --pubkey");
        }
        auto keyBytes = contour::util::hexDecode(pubkey);
        if (keyBytes.isError() || keyBytes.value().size() != 32) {
            return fail("--pubkey должен быть 32 байта в hex");
        }
        contour::json::Value key = contour::json::Value::object();
        key.set("key_id", contour::json::Value(args.get("key-id", "ed25519-dev")));
        key.set("public_key_hex", contour::json::Value(pubkey));
        contour::json::Value keys = contour::json::Value::array();
        keys.push(key);

        contour::json::Value record = contour::json::Value::object();
        record.set("host_id", contour::json::Value(hostId));
        record.set("issued_at", contour::json::Value(contour::util::iso8601Now()));
        record.set("keys", keys);

        auto st = contour::util::ensureDir(spool / "enroll");
        if (st.isError()) return fail(st.error().toString());
        st = contour::util::writeFileAtomic(spool / "enroll" / (token + ".json"), record.dumpPretty());
        if (st.isError()) return fail(st.error().toString());
        std::cout << "enrollment-запись создана: enroll/" << token << ".json\n";
        return 0;
    }

    if (command == "issue-job") {
        if (!args.has("spool")) return fail("нужен --spool");
        const auto spool = std::filesystem::path(args.get("spool"));
        const auto hostId = args.get("host");
        const auto action = args.get("action");
        if (hostId.empty() || action.empty()) return fail("нужны --host и --action");
        if (!args.has("key-file")) return fail("нужен --key-file (hex приватного ключа)");

        auto keyContent = contour::util::readFile(args.get("key-file"));
        if (keyContent.isError()) return fail(keyContent.error().toString());
        auto privateKey = contour::util::hexDecode(
            std::string_view(keyContent.value()).substr(0, 64));
        if (privateKey.isError() || privateKey.value().size() != 32) {
            return fail("файл ключа должен содержать 32 байта в hex");
        }

        std::string fingerprint = args.get("fingerprint");
        if (fingerprint.empty()) {
            auto repo = makeRepository(args);
            if (repo) {
                auto fp = repo->fingerprintOf(hostId);
                if (fp.isOk()) fingerprint = fp.value();
            }
        }
        if (fingerprint.empty()) {
            return fail("неизвестен отпечаток хоста: укажите --fingerprint или используйте --dsn/--store с загруженным инвентарём");
        }

        contour::protocol::JobEnvelope job;
        job.jobId = contour::util::uuidV4();
        job.planId = args.get("plan", "manual");
        job.hostId = hostId;
        job.hostFingerprint = fingerprint;
        job.issuer = "contour-server";
        job.keyId = args.get("key-id", "ed25519-dev");
        job.seq = static_cast<uint64_t>(std::stoull(args.get("seq", "1")));
        job.issuedAt = contour::util::iso8601Now();
        const int ttlHours = std::stoi(args.get("ttl-hours", "24"));
        job.expiresAt = contour::util::iso8601(
            std::chrono::system_clock::now() + std::chrono::hours(ttlHours));
        job.action = action;

        if (args.has("params")) {
            auto paramsContent = contour::util::readFile(args.get("params"));
            if (paramsContent.isError()) return fail(paramsContent.error().toString());
            auto parsed = contour::json::Value::parse(paramsContent.value());
            if (parsed.isError()) return fail("--params: " + parsed.error().toString());
            job.params = parsed.take();
        }

        auto crypto = contour::crypto::crypto();
        job.signature.assign(64, 0);
        const auto canonical = job.canonicalPayload();
        auto st = crypto->sign(privateKey.value(),
                              std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(canonical.data()),
                                                       canonical.size()),
                              std::span<uint8_t>(job.signature.data(), job.signature.size()));
        if (st.isError()) return fail("подпись не удалась: " + st.error().toString());

        auto dirStatus = contour::util::ensureDir(spool / "jobs" / hostId);
        if (dirStatus.isError()) return fail(dirStatus.error().toString());
        const auto filename = std::to_string(job.seq) + "-" + job.jobId + ".json";
        st = contour::util::writeFileAtomic(spool / "jobs" / hostId / filename, job.toJson().dumpPretty());
        if (st.isError()) return fail(st.error().toString());

        std::cout << "задание подписано и помещено в спул\n"
                  << "  job_id: " << job.jobId << "\n"
                  << "  action: " << job.action << "\n"
                  << "  seq:    " << job.seq << "\n"
                  << "  файл:   " << (spool / "jobs" / hostId / filename).string() << "\n";
        return 0;
    }

    if (command == "summary" || command == "hosts") {
        auto repo = makeRepository(args);
        if (!repo) return fail("нужен --dsn или --store");

        if (command == "summary") {
            auto summary = repo->summary();
            if (summary.isError()) return fail(summary.error().toString());
            const auto& s = summary.value();
            std::cout << "Парк\n"
                      << "  хостов:            " << s.hosts << "\n"
                      << "  пакетов:           " << s.packages << "\n"
                      << "  снимков инвентаря: " << s.inventories << "\n"
                      << "  провалов SCAP:     " << s.oscapFindings << "\n"
                      << "  результатов jobs:  " << s.jobResults << "\n";
            for (const auto& [severity, count] : s.findingsBySeverity) {
                std::cout << "    " << severity << ": " << count << "\n";
            }
            return 0;
        }

        auto rows = repo->hosts();
        if (rows.isError()) return fail(rows.error().toString());
        std::cout << "host_id\thostname\tos\tversion\tpackages\tfingerprint\n";
        for (const auto& row : rows.value()) {
            std::cout << row.hostId << "\t" << row.hostname << "\t" << row.osId << "\t" << row.osVersion
                      << "\t" << row.packages << "\t" << row.fingerprint << "\n";
        }
        return 0;
    }

    usage();
    return 2;
}
