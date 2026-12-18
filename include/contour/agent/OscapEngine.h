// SPDX-License-Identifier: Apache-2.0
//
// Движок OpenSCAP внутри агента.
//
// Агент запускает штатный `oscap` (xccdf eval) как дочерний процесс и
// разбирает результаты. Никакой линковки с libopenscap: это снимает вопросы
// LGPL при поставке и позволяет обновлять SCAP-контент отдельно от агента.
#pragma once

#include <filesystem>
#include <string>

#include "contour/core/Result.h"
#include "contour/protocol/Oscap.h"

namespace contour::agent {

struct OscapRequest {
    std::string profile;
    std::filesystem::path datastream;
    std::filesystem::path outputDir;
};

class IOscapEngine {
  public:
    virtual ~IOscapEngine() = default;
    virtual std::string name() const = 0;
    virtual Result<protocol::OscapScanResult> scan(const OscapRequest& request) = 0;
};

class CliOscapEngine final : public IOscapEngine {
  public:
    explicit CliOscapEngine(std::filesystem::path binary = "/usr/bin/oscap");
    std::string name() const override { return "oscap-cli"; }
    Result<protocol::OscapScanResult> scan(const OscapRequest& request) override;
    bool available() const;

  private:
    std::filesystem::path binary_;
};

// Заглушка для тестов и демонстраций. В релизной сборке отключается на этапе
// компиляции (CONTOUR_DEV_STUB_OSCAP=OFF) и не может быть включена конфигом.
class StubOscapEngine final : public IOscapEngine {
  public:
    explicit StubOscapEngine(std::filesystem::path fixture);
    std::string name() const override { return "stub"; }
    Result<protocol::OscapScanResult> scan(const OscapRequest& request) override;

  private:
    std::filesystem::path fixture_;
};

}  // namespace contour::agent
