// SPDX-License-Identifier: Apache-2.0
#include <iostream>
#include <map>
#include <set>
#include <string>

#include "contour/agent/Agent.h"
#include "contour/agent/JobVerifier.h"
#include "contour/core/Util.h"

namespace {

void usage() {
    std::cout <<
        "contour-agent " CONTOUR_VERSION "\n"
        "Использование: contour-agent <команда> [параметры]\n\n"
        "Команды:\n"
        "  enroll       Зарегистрировать хост по enrollment-токену\n"
        "  inventory    Собрать инвентарь и вывести сводку (--out FILE — записать JSON)\n"
        "  scan         Выполнить OpenSCAP-сканирование (профиль из --profile)\n"
        "  run-once     Обработать задания из спула (--max N — до N заданий)\n"
        "  status       Показать состояние агента и журнала\n"
        "  verify-job   Проверить подписанное задание без исполнения (--job FILE)\n\n"
        "Параметры:\n"
        "  --spool DIR            каталог спула (по умолчанию /var/lib/contour/spool)\n"
        "  --state DIR            каталог состояния (по умолчанию /var/lib/contour/agent)\n"
        "  --token TOKEN          enrollment-токен\n"
        "  --job FILE             файл задания\n"
        "  --out FILE             записать результат в файл\n"
        "  --push                 отправить инвентарь в спул\n"
        "  --profile NAME         SCAP-профиль\n"
        "  --datastream PATH      SCAP datastream\n"
        "  --oscap PATH           путь к бинарнику oscap\n"
        "  --stub-oscap FILE      dev-заглушка OpenSCAP (fixture XML)\n"
        "  --allow-reboot         разрешить reboot-задания локальной политикой\n";
}

struct Args {
    std::map<std::string, std::string> values;
    std::set<std::string> flags;

    bool has(const std::string& key) const { return values.count(key) != 0 || flags.count(key) != 0; }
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
            args.flags.insert(key);
        }
    }
    return args;
}

contour::agent::AgentConfig buildConfig(const Args& args) {
    contour::agent::AgentConfig config;
    if (args.has("spool")) config.spoolRoot = args.get("spool");
    if (args.has("state")) config.stateDir = args.get("state");
    if (args.has("profile")) config.oscapProfile = args.get("profile");
    if (args.has("datastream")) config.scapDatastream = args.get("datastream");
    if (args.has("oscap")) config.oscapBinary = args.get("oscap");
    if (args.has("stub-oscap")) config.devStubOscapFixture = args.get("stub-oscap");
    if (args.has("allow-reboot")) config.policy.allowReboot = true;
    return config;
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

    auto agent = std::make_unique<contour::agent::Agent>(buildConfig(args), contour::crypto::crypto());
    auto st = agent->loadState();
    if (st.isError()) return fail(st.error().toString());

    if (command == "enroll") {
        if (!args.has("token")) return fail("требуется --token");
        auto result = agent->enroll(args.get("token"));
        if (result.isError()) return fail(result.error().toString());
        std::cout << "агент зарегистрирован\n"
                  << "  host_id:     " << agent->identity().hostId << "\n"
                  << "  fingerprint: " << agent->identity().fingerprint << "\n";
        return 0;
    }

    if (command == "inventory") {
        auto inventory = agent->collectInventory();
        if (inventory.isError()) return fail(inventory.error().toString());
        const auto& report = inventory.value();
        std::cout << "инвентарь собран\n"
                  << "  ОС:        " << report.os.name << " " << report.os.versionId << " (" << report.os.id
                  << ")\n"
                  << "  ядро:      " << report.os.kernel << " / " << report.os.arch << "\n"
                  << "  CPU:       " << report.hardware.cpuModel << " (" << report.hardware.cpuCores
                  << " ядер)\n"
                  << "  память:    " << report.hardware.memoryBytes / (1024 * 1024) << " МиБ\n"
                  << "  диски:     " << report.hardware.disks.size() << "\n"
                  << "  пакеты:    " << report.packages.size() << "\n"
                  << "  сеть:      " << report.network.size() << " интерфейсов\n"
                  << "  службы:    " << report.services.size() << "\n"
                  << "  fingerprint: " << report.fingerprint(*contour::crypto::crypto()) << "\n";
        if (args.has("out")) {
            auto write = contour::util::writeFileAtomic(args.get("out"), report.toJson().dumpPretty());
            if (write.isError()) return fail(write.error().toString());
            std::cout << "  записано в " << args.get("out") << "\n";
        }
        if (args.has("push")) {
            auto publish = agent->publishInventory();
            if (publish.isError()) return fail(publish.error().toString());
            std::cout << "  инвентарь отправлен в спул\n";
        }
        return 0;
    }

    if (command == "scan") {
        auto scan = agent->runOscap();
        if (scan.isError()) return fail(scan.error().toString());
        std::cout << "сканирование выполнено: профиль " << scan.value().profile << "\n"
                  << "  правил:   " << scan.value().rules.size() << "\n"
                  << "  pass:     " << scan.value().passCount() << "\n"
                  << "  fail:     " << scan.value().failCount() << "\n";
        if (args.has("out")) {
            auto write = contour::util::writeFileAtomic(args.get("out"), scan.value().toJson().dumpPretty());
            if (write.isError()) return fail(write.error().toString());
        }
        return 0;
    }

    if (command == "run-once") {
        const int max = args.has("max") ? std::stoi(args.get("max")) : 1;
        int processed = 0;
        for (int i = 0; i < max; ++i) {
            bool didWork = false;
            auto result = agent->runOnce(didWork);
            if (result.isError()) return fail(result.error().toString());
            if (!didWork) {
                std::cout << "очередь пуста\n";
                break;
            }
            ++processed;
            std::cout << "задание обработано (" << processed << ")\n";
        }
        std::cout << "журнал: seq=" << agent->journal().lastSeq()
                  << ", последний seq задания=" << agent->journal().lastJobSeq() << "\n";
        return 0;
    }

    if (command == "status") {
        std::cout << "агент " CONTOUR_VERSION "\n"
                  << "  зарегистрирован: " << (agent->isEnrolled() ? "да" : "нет") << "\n"
                  << "  host_id:     " << agent->identity().hostId << "\n"
                  << "  fingerprint: " << agent->identity().fingerprint << "\n"
                  << "  журнал: seq=" << agent->journal().lastSeq()
                  << ", последний seq задания=" << agent->journal().lastJobSeq() << "\n";
        auto chain = agent->journal().verifyChain();
        std::cout << "  целостность журнала: " << (chain.isOk() ? "ок" : chain.error().toString()) << "\n";
        return 0;
    }

    if (command == "verify-job") {
        if (!args.has("job")) return fail("требуется --job FILE");
        auto content = contour::util::readFile(args.get("job"));
        if (content.isError()) return fail(content.error().toString());
        auto parsed = contour::json::Value::parse(content.value());
        if (parsed.isError()) return fail(parsed.error().toString());
        auto job = contour::protocol::JobEnvelope::fromJson(parsed.value());
        if (job.isError()) return fail(job.error().toString());

        if (!agent->isEnrolled()) return fail("агент не зарегистрирован: нечего проверять");
        // Проверка без исполнения: тот же JobVerifier, что и в run-once.
        contour::agent::PolicyEngine policy(contour::agent::PolicyConfig{});
        contour::agent::JobVerifier verifier(*contour::crypto::crypto(), agent->trustStore(), agent->journal(),
                                             policy, agent->identity());
        auto verdict = verifier.verify(job.value(), std::chrono::system_clock::now());
        if (verdict.isError()) {
            std::cout << "ОТКЛОНЕНО: " << verdict.error().toString() << "\n";
            return 3;
        }
        std::cout << "ПРИНЯТО: подпись, хост, срок и политика в порядке\n";
        return 0;
    }

    usage();
    return 2;
}
