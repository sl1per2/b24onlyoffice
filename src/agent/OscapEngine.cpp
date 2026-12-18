// SPDX-License-Identifier: Apache-2.0
#include "contour/agent/OscapEngine.h"

#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "contour/core/Util.h"

namespace contour::agent {
namespace {

Result<protocol::OscapScanResult> buildResultFromFile(const std::filesystem::path& resultsPath,
                                                      const OscapRequest& request, int exitCode) {
    auto xml = util::readFile(resultsPath);
    if (xml.isError()) {
        return Result<protocol::OscapScanResult>::fail(ErrorCode::IoError,
                                                       "cannot read scap results: " + resultsPath.string());
    }
    auto rules = protocol::parseXccdfRuleResults(xml.value());
    if (rules.isError()) {
        return Result<protocol::OscapScanResult>::fail(rules.error().code, rules.error().message);
    }
    protocol::OscapScanResult result;
    result.profile = request.profile;
    result.datastream = request.datastream.string();
    result.resultsPath = resultsPath.string();
    result.scannedAt = util::iso8601Now();
    result.exitCode = exitCode;
    result.rules = rules.take();
    return Result<protocol::OscapScanResult>::ok(std::move(result));
}

}  // namespace

CliOscapEngine::CliOscapEngine(std::filesystem::path binary) : binary_(std::move(binary)) {}

bool CliOscapEngine::available() const {
    std::error_code ec;
    return std::filesystem::is_regular_file(binary_, ec) && ::access(binary_.c_str(), X_OK) == 0;
}

Result<protocol::OscapScanResult> CliOscapEngine::scan(const OscapRequest& request) {
    if (!available()) {
        return Result<protocol::OscapScanResult>::fail(ErrorCode::NotFound,
                                                       "oscap binary not found: " + binary_.string());
    }
    if (request.datastream.empty()) {
        return Result<protocol::OscapScanResult>::fail(ErrorCode::InvalidArgument, "datastream is required");
    }
    std::error_code ec;
    if (!std::filesystem::is_regular_file(request.datastream, ec)) {
        return Result<protocol::OscapScanResult>::fail(ErrorCode::NotFound,
                                                       "scap datastream not found: " +
                                                           request.datastream.string());
    }
    auto dirStatus = util::ensureDir(request.outputDir);
    if (dirStatus.isError()) return Result<protocol::OscapScanResult>::fail(dirStatus);

    const std::string stamp = util::iso8601Now();
    const std::string suffix = std::to_string(::getpid());
    const auto resultsPath = request.outputDir / ("oscap-results-" + suffix + ".xml");
    const auto reportPath = request.outputDir / ("oscap-report-" + suffix + ".html");

    // argv собирается без оболочки: никакой интерпретации метасимволов.
    std::vector<std::string> args = {
        binary_.string(),
        "xccdf", "eval",
        "--profile", request.profile,
        "--results", resultsPath.string(),
        "--report", reportPath.string(),
        request.datastream.string(),
    };

    std::vector<char*> argv;
    argv.reserve(args.size() + 1);
    for (auto& arg : args) argv.push_back(const_cast<char*>(arg.c_str()));
    argv.push_back(nullptr);

    const pid_t pid = ::fork();
    if (pid < 0) {
        return Result<protocol::OscapScanResult>::fail(ErrorCode::Internal, "fork failed");
    }
    if (pid == 0) {
        // Дочерний процесс: stderr уходит в /dev/null, чтобы не засорять
        // журнал агента; результаты читаются из файла.
        ::execv(argv[0], argv.data());
        ::_exit(127);
    }

    int status = 0;
    while (::waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            return Result<protocol::OscapScanResult>::fail(ErrorCode::Internal, "waitpid failed");
        }
    }

    if (!WIFEXITED(status)) {
        return Result<protocol::OscapScanResult>::fail(ErrorCode::Internal, "oscap terminated by signal");
    }
    const int exitCode = WEXITSTATUS(status);
    if (exitCode == 127) {
        return Result<protocol::OscapScanResult>::fail(ErrorCode::NotFound, "oscap exec failed");
    }
    if (exitCode != 0 && exitCode != 2) {
        return Result<protocol::OscapScanResult>::fail(
            ErrorCode::Internal, "oscap returned " + std::to_string(exitCode) + " (scan failed)");
    }

    auto result = buildResultFromFile(resultsPath, request, exitCode);
    if (!result.isOk()) return result;
    result.value().reportPath = reportPath.string();
    log::info("oscap scan completed: profile=" + request.profile + ", rules=" +
              std::to_string(result.value().rules.size()) + ", failed=" +
              std::to_string(result.value().failCount()));
    return result;
}

StubOscapEngine::StubOscapEngine(std::filesystem::path fixture) : fixture_(std::move(fixture)) {}

Result<protocol::OscapScanResult> StubOscapEngine::scan(const OscapRequest& request) {
    auto xml = util::readFile(fixture_);
    if (xml.isError()) {
        return Result<protocol::OscapScanResult>::fail(ErrorCode::IoError,
                                                       "stub fixture not readable: " + fixture_.string());
    }
    auto rules = protocol::parseXccdfRuleResults(xml.value());
    if (rules.isError()) return Result<protocol::OscapScanResult>::fail(rules.error().code, rules.error().message);

    protocol::OscapScanResult result;
    result.profile = request.profile;
    result.datastream = request.datastream.string();
    result.resultsPath = fixture_.string();
    result.scannedAt = util::iso8601Now();
    result.rules = rules.take();
    result.exitCode = result.failCount() > 0 ? 2 : 0;
    return Result<protocol::OscapScanResult>::ok(std::move(result));
}

}  // namespace contour::agent
