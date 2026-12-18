// SPDX-License-Identifier: Apache-2.0
//
// Результаты OpenSCAP: модель + разбор XCCDF/ARF.
//
// Мы не линкуемся с libopenscap, а запускаем штатный `oscap` как отдельный
// процесс и разбираем его вывод. Причины:
//   1) нулевая связанность с LGPL-кодом (нет вопросов при поставке);
//   2) обновление контента SCAP и самого сканера без пересборки агента;
//   3) агент остаётся единственным бинарником — oscap поставляется в его
//      пакете как зависимость (см. docs/10-implementation.md).
#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "contour/core/Json.h"
#include "contour/core/Result.h"

namespace contour::protocol {

struct OscapRuleResult {
    std::string ruleId;
    std::string title;
    std::string severity;  // low | medium | high | unknown
    std::string result;    // pass | fail | error | notapplicable | ...
};

struct OscapScanResult {
    std::string profile;
    std::string datastream;
    std::string resultsPath;
    std::string reportPath;
    std::string scannedAt;
    int exitCode = 0;
    std::vector<OscapRuleResult> rules;

    size_t failCount() const;
    size_t passCount() const;

    json::Value toJson() const;
};

// Разбор XCCDF (в том числе встроенного в ARF). Устойчив к пространствам имён:
// теги ищутся по локальному имени (`xccdf:rule-result` == `rule-result`).
// Ограничен по размеру входных данных и не выполняет внешних сущностей.
Result<std::vector<OscapRuleResult>> parseXccdfRuleResults(std::string_view xml);

}  // namespace contour::protocol
