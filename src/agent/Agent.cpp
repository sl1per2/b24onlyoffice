// SPDX-License-Identifier: Apache-2.0
#include "contour/agent/Agent.h"

#include <algorithm>

#include "contour/core/Util.h"

namespace contour::agent {
namespace {

std::filesystem::path identityPath(const std::filesystem::path& stateDir) {
    return stateDir / "identity.json";
}

}  // namespace

Agent::Agent(AgentConfig config, std::shared_ptr<const crypto::OpenSslCrypto> crypto)
    : config_(std::move(config)),
      crypto_(std::move(crypto)),
      journal_(config_.stateDir / "journal.jsonl", *crypto_),
      transport_(config_.spoolRoot),
      policy_(config_.policy) {
    collectors_.add(std::make_unique<OsReleaseCollector>());
    collectors_.add(std::make_unique<HardwareCollector>());
    collectors_.add(std::make_unique<NetworkCollector>());
    collectors_.add(std::make_unique<DpkgCollector>());
    collectors_.add(std::make_unique<SystemdCollector>());
}

Status Agent::loadState() {
    util::ensureDir(config_.stateDir);
    auto st = journal_.open();
    if (st.isError()) return st;

    const auto path = identityPath(config_.stateDir);
    std::error_code ec;
    if (!std::filesystem::exists(path, ec)) {
        return Status::ok();  // ещё не enroll'нут
    }
    auto content = util::readFile(path);
    if (content.isError()) return Status::fail(ErrorCode::IoError, "cannot read identity");

    auto parsed = json::Value::parse(content.value());
    if (parsed.isError()) return Status::fail(ErrorCode::ParseError, "invalid identity file");
    const auto& root = parsed.value();

    const auto* hostId = root.find("host_id");
    const auto* fingerprint = root.find("fingerprint");
    if (hostId == nullptr || !hostId->isString()) {
        return Status::fail(ErrorCode::ParseError, "identity requires host_id");
    }
    identity_.hostId = hostId->asString();
    identity_.fingerprint = fingerprint != nullptr ? fingerprint->asString() : std::string();

    if (const auto* keys = root.find("keys"); keys != nullptr) {
        auto store = TrustStore::fromJson(*keys);
        if (store.isError()) return Status::fail(store.error().code, store.error().message);
        trustStore_ = store.take();
    }
    return Status::ok();
}

Status Agent::saveIdentity() const {
    json::Value keys = json::Value::array();
    for (const auto& key : trustStore_.keys()) {
        json::Value item = json::Value::object();
        item.set("key_id", json::Value(key.keyId));
        item.set("public_key_hex",
                 json::Value(util::hexEncode(std::span<const uint8_t>(key.publicKey.data(),
                                                                      key.publicKey.size()))));
        keys.push(std::move(item));
    }
    json::Value root = json::Value::object();
    root.set("host_id", json::Value(identity_.hostId));
    root.set("fingerprint", json::Value(identity_.fingerprint));
    root.set("enrolled_at", json::Value(util::iso8601Now()));
    root.set("keys", keys);
    return util::writeFileAtomic(identityPath(config_.stateDir), root.dumpPretty());
}

Status Agent::enroll(const std::string& token) {
    auto record = transport_.fetch(token);
    if (record.isError()) return Status::fail(record.error().code, record.error().message);
    if (record.value().keys.empty()) {
        return Status::fail(ErrorCode::PolicyViolation, "enrollment record contains no trusted keys");
    }
    trustStore_ = TrustStore{};
    for (const auto& key : record.value().keys) {
        auto st = trustStore_.add(key);
        if (st.isError()) return st;
    }
    identity_.hostId = record.value().hostId;

    // Отпечаток считается по реальному железу: именно он будет внутри подписи
    // задания, поэтому подделка требует совпадения железа, а не только имени.
    auto inventory = collectInventory();
    if (inventory.isError()) {
        return Status::fail(inventory.error().code, inventory.error().message);
    }
    identity_.fingerprint = inventory.value().fingerprint(*crypto_);

    auto st = saveIdentity();
    if (st.isError()) return st;

    json::Value payload = json::Value::object();
    payload.set("host_id", json::Value(identity_.hostId));
    payload.set("fingerprint", json::Value(identity_.fingerprint));
    payload.set("keys", json::Value(static_cast<int64_t>(trustStore_.keys().size())));
    return journal_.append("enrolled", payload);
}

Result<protocol::InventoryReport> Agent::collectInventory() {
    protocol::InventoryReport report;
    report.hostId = identity_.hostId;
    report.collectedAt = util::iso8601Now();
    auto st = collectors_.runAll(report);
    if (report.packages.empty() && report.os.name.empty()) {
        return Result<protocol::InventoryReport>::fail(
            ErrorCode::Internal, st.isError() ? st.error().message : "inventory is empty");
    }
    return Result<protocol::InventoryReport>::ok(std::move(report));
}

Status Agent::publishInventory() {
    auto inventory = collectInventory();
    if (inventory.isError()) return Status::fail(inventory.error().code, inventory.error().message);
    auto st = transport_.pushInventory(inventory.value());
    if (st.isError()) return st;
    return journal_.append("inventory_published", json::Value::object());
}

std::unique_ptr<IOscapEngine> Agent::makeOscapEngine() const {
#ifdef CONTOUR_HAVE_OSCAP
    if (!config_.devStubOscapFixture.empty()) {
#ifdef CONTOUR_DEV_STUB_OSCAP
        log::warn("using stub OpenSCAP engine (development build only)");
        return std::make_unique<StubOscapEngine>(config_.devStubOscapFixture);
#else
        log::error("stub OpenSCAP engine is disabled in this build");
#endif
    }
    return std::make_unique<CliOscapEngine>(config_.oscapBinary);
#else
    return nullptr;
#endif
}

Result<protocol::OscapScanResult> Agent::runOscap() {
    auto engine = makeOscapEngine();
    if (!engine) {
        return Result<protocol::OscapScanResult>::fail(ErrorCode::NotImplemented,
                                                       "OpenSCAP support is disabled in this build");
    }
    OscapRequest request;
    request.profile = config_.oscapProfile;
    request.datastream = config_.scapDatastream;
    request.outputDir = config_.oscapOutputDir;
    return engine->scan(request);
}

Status Agent::rejectAndReport(const protocol::JobEnvelope& job, const Status& reason) {
    log::warn("job rejected: " + job.jobId + " — " + reason.error().toString());

    json::Value payload = json::Value::object();
    payload.set("job_id", json::Value(job.jobId));
    payload.set("job_seq", json::Value(static_cast<int64_t>(job.seq)));
    payload.set("action", json::Value(job.action));
    payload.set("reason", json::Value(reason.error().toString()));
    auto st = journal_.append("job_rejected", payload);
    if (st.isError()) return st;

    protocol::JobResult result;
    result.jobId = job.jobId;
    result.hostId = identity_.hostId;
    result.status = "rejected";
    result.startedAt = util::iso8601Now();
    result.finishedAt = result.startedAt;
    result.message = reason.error().toString();
    result.detail = json::Value::object();

    auto ackStatus = transport_.ack(identity_.hostId, job.jobId);
    if (ackStatus.isError()) log::warn("ack failed: " + ackStatus.error().message);
    return transport_.pushResult(result);
}

Result<protocol::JobResult> Agent::executeCollectInventory(const protocol::JobEnvelope& job) {
    auto inventory = collectInventory();
    if (inventory.isError()) {
        return Result<protocol::JobResult>::fail(inventory.error().code, inventory.error().message);
    }
    auto push = transport_.pushInventory(inventory.value());
    if (push.isError()) return Result<protocol::JobResult>::fail(push);
    journal_.append("inventory_collected", json::Value::object());

    protocol::JobResult result;
    result.jobId = job.jobId;
    result.hostId = identity_.hostId;
    result.status = "ok";
    result.finishedAt = util::iso8601Now();
    result.message = "inventory collected";
    json::Value detail = json::Value::object();
    detail.set("packages", json::Value(static_cast<int64_t>(inventory.value().packages.size())));
    detail.set("services", json::Value(static_cast<int64_t>(inventory.value().services.size())));
    detail.set("network", json::Value(static_cast<int64_t>(inventory.value().network.size())));
    detail.set("fingerprint", json::Value(inventory.value().fingerprint(*crypto_)));
    result.detail = detail;
    return Result<protocol::JobResult>::ok(std::move(result));
}

Result<protocol::JobResult> Agent::executeRunOscap(const protocol::JobEnvelope& job) {
    auto scan = runOscap();
    if (scan.isError()) {
        return Result<protocol::JobResult>::fail(scan.error().code, scan.error().message);
    }
    auto inventory = collectInventory();
    if (inventory.isOk()) {
        auto push = transport_.pushInventory(inventory.value());
        if (push.isError()) log::warn("inventory push failed: " + push.error().message);
    }

    json::Value payload = json::Value::object();
    payload.set("job_id", json::Value(job.jobId));
    payload.set("job_seq", json::Value(static_cast<int64_t>(job.seq)));
    payload.set("profile", json::Value(scan.value().profile));
    payload.set("rules", json::Value(static_cast<int64_t>(scan.value().rules.size())));
    payload.set("failed", json::Value(static_cast<int64_t>(scan.value().failCount())));
    journal_.append("oscap_completed", payload);

    protocol::JobResult result;
    result.jobId = job.jobId;
    result.hostId = identity_.hostId;
    result.status = "ok";
    result.finishedAt = util::iso8601Now();
    result.message = "oscap scan completed";
    json::Value detail = json::Value::object();
    detail.set("oscap", scan.value().toJson());
    result.detail = detail;
    return Result<protocol::JobResult>::ok(std::move(result));
}

Result<protocol::JobResult> Agent::executeVerifyVersion(const protocol::JobEnvelope& job) {
    const auto* name = job.params.find("name");
    const auto* expected = job.params.find("expected_version");
    if (name == nullptr || !name->isString() || expected == nullptr || !expected->isString()) {
        return Result<protocol::JobResult>::fail(ErrorCode::InvalidArgument,
                                                 "verify_version requires name and expected_version");
    }
    auto inventory = collectInventory();
    if (inventory.isError()) {
        return Result<protocol::JobResult>::fail(inventory.error().code, inventory.error().message);
    }
    std::string actual;
    for (const auto& pkg : inventory.value().packages) {
        if (pkg.name == name->asString()) {
            actual = pkg.version;
            break;
        }
    }

    protocol::JobResult result;
    result.jobId = job.jobId;
    result.hostId = identity_.hostId;
    result.status = (actual == expected->asString()) ? "ok" : "failed";
    result.finishedAt = util::iso8601Now();
    result.message = (result.status == "ok") ? "version confirmed" : "version mismatch";
    json::Value detail = json::Value::object();
    detail.set("package", *name);
    detail.set("expected", *expected);
    detail.set("actual", json::Value(actual));
    result.detail = detail;
    return Result<protocol::JobResult>::ok(std::move(result));
}

Result<protocol::JobResult> Agent::execute(const protocol::JobEnvelope& job) {
    if (job.action == "collect_inventory") return executeCollectInventory(job);
    if (job.action == "run_oscap") return executeRunOscap(job);
    if (job.action == "verify_version") return executeVerifyVersion(job);
    if (job.action == "reboot") {
        return Result<protocol::JobResult>::fail(
            ErrorCode::NotImplemented,
            "reboot requires the privileged helper and is not available in this build");
    }
    return Result<protocol::JobResult>::fail(ErrorCode::NotImplemented,
                                             "unsupported action: " + job.action);
}

Status Agent::runOnce(bool& didWork) {
    didWork = false;
    if (!isEnrolled()) {
        return Status::fail(ErrorCode::PolicyViolation, "agent is not enrolled");
    }
    auto next = transport_.next(identity_.hostId);
    if (next.isError()) return Status::fail(next.error().code, next.error().message);
    if (!next.value().has_value()) return Status::ok();

    const auto job = next.value().value();
    JobVerifier verifier(*crypto_, trustStore_, journal_, policy_, identity_);
    const auto verdict = verifier.verify(job, std::chrono::system_clock::now());

    if (verdict.isError()) {
        if (verdict.error().code == ErrorCode::Duplicate) {
            // Задание уже применено: подтверждаем получение, но не исполняем.
            log::info("duplicate job ignored: " + job.jobId);
            auto st = journal_.append("job_duplicate", json::Value::object());
            if (st.isError()) return st;
            auto ackStatus = transport_.ack(identity_.hostId, job.jobId);
            didWork = true;
            return ackStatus;
        }
        auto st = rejectAndReport(job, verdict);
        didWork = true;
        return st;
    }

    json::Value accepted = json::Value::object();
    accepted.set("job_id", json::Value(job.jobId));
    accepted.set("job_seq", json::Value(static_cast<int64_t>(job.seq)));
    accepted.set("action", json::Value(job.action));
    accepted.set("plan_id", json::Value(job.planId));
    auto st = journal_.append("job_accepted", accepted);
    if (st.isError()) return st;

    protocol::JobResult result;
    auto execution = execute(job);
    if (execution.isOk()) {
        result = execution.take();
    } else {
        result.jobId = job.jobId;
        result.hostId = identity_.hostId;
        result.status = "failed";
        result.finishedAt = util::iso8601Now();
        result.message = execution.error().toString();
        result.detail = json::Value::object();
    }
    if (result.startedAt.empty()) result.startedAt = util::iso8601Now();
    if (result.finishedAt.empty()) result.finishedAt = result.startedAt;

    json::Value completed = json::Value::object();
    completed.set("job_id", json::Value(job.jobId));
    completed.set("job_seq", json::Value(static_cast<int64_t>(job.seq)));
    completed.set("status", json::Value(result.status));
    st = journal_.append("job_completed", completed);
    if (st.isError()) return st;

    auto ackStatus = transport_.ack(identity_.hostId, job.jobId);
    if (ackStatus.isError()) log::warn("ack failed: " + ackStatus.error().message);

    auto push = transport_.pushResult(result);
    if (push.isError()) return push;
    didWork = true;
    return Status::ok();
}

}  // namespace contour::agent
