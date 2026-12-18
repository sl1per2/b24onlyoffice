// SPDX-License-Identifier: Apache-2.0
#include "contour/protocol/Oscap.h"

#include <algorithm>
#include <cctype>
#include <map>

#include "contour/core/Util.h"

namespace contour::protocol {
namespace {

constexpr size_t kMaxXmlBytes = 64u * 1024u * 1024u;

struct Element {
    std::string attributes;
    std::string inner;
};

std::string localName(std::string_view qualified) {
    const auto pos = qualified.find(':');
    return std::string(pos == std::string_view::npos ? qualified : qualified.substr(pos + 1));
}

bool isNameChar(char c) {
    return std::isalnum(static_cast<unsigned char>(c)) != 0 || c == ':' || c == '_' || c == '-' || c == '.';
}

// Находит все элементы с заданным локальным именем. Поддерживает префиксы
// пространств имён, атрибуты в одинарных и двойных кавычках, самозакрывающиеся
// теги. Не является полноценным XML-парсером и не должен им быть: вход —
// вывод доверенного локального инструмента, а не пользовательский документ.
std::vector<Element> findElements(std::string_view xml, std::string_view wantedLocalName) {
    std::vector<Element> out;
    size_t pos = 0;
    while (pos < xml.size()) {
        pos = xml.find('<', pos);
        if (pos == std::string_view::npos) break;
        if (pos + 1 < xml.size() && (xml[pos + 1] == '?' || xml[pos + 1] == '!')) {
            pos = xml.find('>', pos);
            if (pos == std::string_view::npos) break;
            ++pos;
            continue;
        }
        size_t nameEnd = pos + 1;
        while (nameEnd < xml.size() && isNameChar(xml[nameEnd])) ++nameEnd;
        const std::string name = localName(xml.substr(pos + 1, nameEnd - pos - 1));
        if (name != wantedLocalName) {
            pos = nameEnd;
            continue;
        }
        const size_t tagEnd = xml.find('>', nameEnd);
        if (tagEnd == std::string_view::npos) break;

        Element element;
        element.attributes = std::string(xml.substr(nameEnd, tagEnd - nameEnd));
        const bool selfClosing = tagEnd > pos && xml[tagEnd - 1] == '/';

        if (selfClosing) {
            out.push_back(std::move(element));
            pos = tagEnd + 1;
            continue;
        }

        // Ищем закрывающий тег с тем же локальным именем.
        size_t innerBegin = tagEnd + 1;
        size_t innerEnd = std::string_view::npos;
        size_t scan = innerBegin;
        while (scan < xml.size()) {
            scan = xml.find("</", scan);
            if (scan == std::string_view::npos) break;
            size_t closeNameEnd = scan + 2;
            while (closeNameEnd < xml.size() && isNameChar(xml[closeNameEnd])) ++closeNameEnd;
            const std::string closeName = localName(xml.substr(scan + 2, closeNameEnd - scan - 2));
            const size_t closeTagEnd = xml.find('>', closeNameEnd);
            if (closeTagEnd == std::string_view::npos) break;
            if (closeName == wantedLocalName) {
                innerEnd = scan;
                pos = closeTagEnd + 1;
                break;
            }
            scan = closeTagEnd;
        }
        if (innerEnd == std::string_view::npos) break;
        element.inner = std::string(xml.substr(innerBegin, innerEnd - innerBegin));
        out.push_back(std::move(element));
    }
    return out;
}

std::string attribute(const std::string& attributes, std::string_view name) {
    size_t pos = 0;
    while (pos < attributes.size()) {
        while (pos < attributes.size() && std::isspace(static_cast<unsigned char>(attributes[pos]))) ++pos;
        const size_t nameBegin = pos;
        while (pos < attributes.size() && isNameChar(attributes[pos])) ++pos;
        if (nameBegin == pos) break;
        const std::string attrName = localName(std::string_view(attributes).substr(nameBegin, pos - nameBegin));
        while (pos < attributes.size() && std::isspace(static_cast<unsigned char>(attributes[pos]))) ++pos;
        if (pos >= attributes.size() || attributes[pos] != '=') break;
        ++pos;
        while (pos < attributes.size() && std::isspace(static_cast<unsigned char>(attributes[pos]))) ++pos;
        if (pos >= attributes.size()) break;
        const char quote = attributes[pos];
        if (quote != '"' && quote != '\'') break;
        ++pos;
        const size_t valueBegin = pos;
        const size_t valueEnd = attributes.find(quote, pos);
        if (valueEnd == std::string::npos) break;
        if (attrName == name) return attributes.substr(valueBegin, valueEnd - valueBegin);
        pos = valueEnd + 1;
    }
    return std::string();
}

void decodeEntities(std::string& text) {
    struct Entity {
        const char* from;
        const char* to;
    };
    static const Entity kEntities[] = {{"&amp;", "&"}, {"&lt;", "<"}, {"&gt;", ">"},
                                       {"&quot;", "\""}, {"&apos;", "'"}};
    for (const auto& e : kEntities) {
        size_t pos = 0;
        while ((pos = text.find(e.from, pos)) != std::string::npos) {
            text.replace(pos, std::char_traits<char>::length(e.from), e.to);
            pos += std::char_traits<char>::length(e.to);
        }
    }
}

std::string textContent(const std::string& inner) {
    std::string out;
    out.reserve(inner.size());
    bool inTag = false;
    for (char c : inner) {
        if (c == '<') {
            inTag = true;
            continue;
        }
        if (c == '>') {
            inTag = false;
            continue;
        }
        if (!inTag) out.push_back(c);
    }
    // Сжимаем пробелы и обрезаем.
    std::string compact;
    compact.reserve(out.size());
    bool lastSpace = true;
    for (char c : out) {
        const bool isSpace = std::isspace(static_cast<unsigned char>(c)) != 0;
        if (isSpace) {
            if (!lastSpace) compact.push_back(' ');
        } else {
            compact.push_back(c);
        }
        lastSpace = isSpace;
    }
    while (!compact.empty() && compact.back() == ' ') compact.pop_back();
    decodeEntities(compact);
    return compact;
}

}  // namespace

size_t OscapScanResult::failCount() const {
    return static_cast<size_t>(std::count_if(rules.begin(), rules.end(),
                                             [](const OscapRuleResult& r) { return r.result == "fail"; }));
}

size_t OscapScanResult::passCount() const {
    return static_cast<size_t>(std::count_if(rules.begin(), rules.end(),
                                             [](const OscapRuleResult& r) { return r.result == "pass"; }));
}

json::Value OscapScanResult::toJson() const {
    json::Value root = json::Value::object();
    root.set("profile", json::Value(profile));
    root.set("datastream", json::Value(datastream));
    root.set("results_path", json::Value(resultsPath));
    root.set("report_path", json::Value(reportPath));
    root.set("scanned_at", json::Value(scannedAt));
    root.set("exit_code", json::Value(static_cast<int64_t>(exitCode)));
    json::Value arr = json::Value::array();
    for (const auto& rule : rules) {
        json::Value item = json::Value::object();
        item.set("rule_id", json::Value(rule.ruleId));
        item.set("title", json::Value(rule.title));
        item.set("severity", json::Value(rule.severity));
        item.set("result", json::Value(rule.result));
        arr.push(std::move(item));
    }
    root.set("rules", arr);
    return root;
}

Result<std::vector<OscapRuleResult>> parseXccdfRuleResults(std::string_view xml) {
    if (xml.size() > kMaxXmlBytes) {
        return Result<std::vector<OscapRuleResult>>::fail(ErrorCode::ParseError, "scap results too large");
    }

    // Заголовки правил: <Rule id="..."><title>...</title></Rule>
    std::map<std::string, std::string> titles;
    for (const auto& rule : findElements(xml, "Rule")) {
        const std::string id = attribute(rule.attributes, "id");
        if (id.empty()) continue;
        const auto titleElements = findElements(rule.inner, "title");
        if (!titleElements.empty()) titles[id] = textContent(titleElements.front().inner);
    }

    std::vector<OscapRuleResult> results;
    for (const auto& element : findElements(xml, "rule-result")) {
        OscapRuleResult rule;
        rule.ruleId = attribute(element.attributes, "idref");
        rule.severity = attribute(element.attributes, "severity");
        if (rule.ruleId.empty()) continue;

        const auto resultElements = findElements(element.inner, "result");
        if (!resultElements.empty()) {
            rule.result = textContent(resultElements.front().inner);
        }
        const auto titleIt = titles.find(rule.ruleId);
        if (titleIt != titles.end()) rule.title = titleIt->second;
        if (rule.severity.empty()) rule.severity = "unknown";
        if (rule.result.empty()) rule.result = "unknown";
        results.push_back(std::move(rule));
    }

    if (results.empty()) {
        return Result<std::vector<OscapRuleResult>>::fail(ErrorCode::ParseError,
                                                          "no rule-result elements found");
    }
    return Result<std::vector<OscapRuleResult>>::ok(std::move(results));
}

}  // namespace contour::protocol
