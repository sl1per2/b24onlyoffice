// SPDX-License-Identifier: Apache-2.0
#include <algorithm>

#include "TestHarness.h"
#include "contour/agent/OscapEngine.h"
#include "contour/core/Util.h"
#include "contour/protocol/Oscap.h"

namespace {

std::filesystem::path fixture(const std::string& name) {
    return std::filesystem::path(CONTOUR_TEST_FIXTURES) / name;
}

const contour::protocol::OscapRuleResult* findRule(
    const std::vector<contour::protocol::OscapRuleResult>& rules, const std::string& id) {
    const auto it = std::find_if(rules.begin(), rules.end(),
                                 [&](const contour::protocol::OscapRuleResult& r) { return r.ruleId == id; });
    return it == rules.end() ? nullptr : &*it;
}

}  // namespace

TEST(oscap_parser_extracts_rules_with_namespaces) {
    auto xml = contour::util::readFile(fixture("arf_sample.xml"));
    CHECK_OK(xml);
    auto rules = contour::protocol::parseXccdfRuleResults(xml.value());
    CHECK_OK(rules);
    CHECK_EQ(rules.value().size(), 3u);

    const auto* pass = findRule(
        rules.value(), "xccdf_org.ssgproject.content_rule_package_audit_installed");
    CHECK(pass != nullptr);
    CHECK_EQ(pass->result, std::string("pass"));
    CHECK_EQ(pass->severity, std::string("medium"));

    const auto* fail = findRule(rules.value(), "xccdf_org.ssgproject.content_rule_sshd_disable_root_login");
    CHECK(fail != nullptr);
    CHECK_EQ(fail->result, std::string("fail"));
    CHECK_EQ(fail->severity, std::string("high"));
    CHECK_EQ(fail->title, std::string("Disable SSH Root Login"));
}

TEST(oscap_scan_result_counts) {
    auto xml = contour::util::readFile(fixture("arf_sample.xml"));
    CHECK_OK(xml);
    auto rules = contour::protocol::parseXccdfRuleResults(xml.value());
    CHECK_OK(rules);

    contour::protocol::OscapScanResult result;
    result.rules = rules.take();
    result.profile = "test";
    CHECK_EQ(result.rules.size(), 3u);
    CHECK_EQ(result.passCount(), 1u);
    CHECK_EQ(result.failCount(), 2u);

    auto json = result.toJson();
    CHECK_EQ(json.find("rules")->items().size(), 3u);
}

TEST(oscap_parser_rejects_garbage) {
    CHECK_ERR(contour::protocol::parseXccdfRuleResults("<html><body>no scap here</body></html>"),
              contour::ErrorCode::ParseError);
    CHECK_ERR(contour::protocol::parseXccdfRuleResults(""), contour::ErrorCode::ParseError);
}

TEST(stub_engine_returns_fixture_results) {
    contour::agent::StubOscapEngine engine(fixture("arf_sample.xml"));
    contour::agent::OscapRequest request;
    request.profile = "xccdf_org.ssgproject.content_profile_standard";
    request.datastream = fixture("arf_sample.xml");
    request.outputDir = std::filesystem::temp_directory_path();
    auto result = engine.scan(request);
    CHECK_OK(result);
    CHECK_EQ(result.value().rules.size(), 3u);
    CHECK_EQ(result.value().exitCode, 2);  // есть провалы — как у настоящего oscap
}

TEST(cli_engine_reports_missing_binary) {
    contour::agent::CliOscapEngine engine("/nonexistent/oscap");
    CHECK(!engine.available());
    contour::agent::OscapRequest request;
    request.profile = "p";
    request.datastream = fixture("arf_sample.xml");
    request.outputDir = std::filesystem::temp_directory_path();
    CHECK_ERR(engine.scan(request), contour::ErrorCode::NotFound);
}
