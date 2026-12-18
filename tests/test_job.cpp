// SPDX-License-Identifier: Apache-2.0
#include <array>
#include <chrono>

#include "TestHarness.h"
#include "contour/agent/JobVerifier.h"
#include "contour/agent/Journal.h"
#include "contour/core/Util.h"
#include "contour/protocol/Job.h"

namespace {

using contour::ErrorCode;

struct Fixture {
    std::array<uint8_t, 32> seed{};
    std::array<uint8_t, 32> publicKey{};
    std::filesystem::path dir;
    std::unique_ptr<contour::agent::Journal> journal;
    std::unique_ptr<contour::agent::TrustStore> trust;
    std::unique_ptr<contour::agent::PolicyEngine> policy;
    contour::agent::HostIdentity identity;

    Fixture() {
        auto crypto = contour::crypto::crypto();
        if (!crypto->fill(std::span<uint8_t>(seed.data(), seed.size())).isOk()) {
            throw contour_test::Failure("cannot generate key");
        }
        auto pub = crypto->publicKeyFromPrivate(std::span<const uint8_t>(seed.data(), seed.size()));
        if (!pub.isOk()) throw contour_test::Failure("cannot derive public key");
        publicKey = pub.value();

        dir = std::filesystem::temp_directory_path() /
              ("contour-job-" + contour::util::uuidV4());
        std::filesystem::create_directories(dir);

        journal = std::make_unique<contour::agent::Journal>(dir / "journal.jsonl", *crypto);
        if (!journal->open().isOk()) throw contour_test::Failure("cannot open journal");

        trust = std::make_unique<contour::agent::TrustStore>();
        contour::agent::TrustedKey key;
        key.keyId = "test-key";
        key.publicKey = publicKey;
        if (!trust->add(key).isOk()) throw contour_test::Failure("cannot add trust key");

        contour::agent::PolicyConfig policyConfig;
        policyConfig.allowedActions = {"collect_inventory", "run_oscap"};
        policy = std::make_unique<contour::agent::PolicyEngine>(policyConfig);

        identity.hostId = "host-1";
        identity.fingerprint = "deadbeef";
    }

    ~Fixture() {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }

    contour::agent::JobVerifier verifier() const {
        return contour::agent::JobVerifier(*contour::crypto::crypto(), *trust, *journal, *policy, identity);
    }

    contour::protocol::JobEnvelope makeJob(uint64_t seq = 1, const std::string& action = "collect_inventory",
                                           int ttlHours = 1) {
        contour::protocol::JobEnvelope job;
        job.jobId = contour::util::uuidV4();
        job.planId = "CHG-1";
        job.hostId = identity.hostId;
        job.hostFingerprint = identity.fingerprint;
        job.issuer = "contour-server";
        job.keyId = "test-key";
        job.seq = seq;
        job.issuedAt = contour::util::iso8601Now();
        job.expiresAt = contour::util::iso8601(std::chrono::system_clock::now() +
                                               std::chrono::hours(ttlHours));
        job.action = action;
        sign(job);
        return job;
    }

    void sign(contour::protocol::JobEnvelope& job) {
        job.signature.assign(64, 0);
        const auto canonical = job.canonicalPayload();
        auto st = contour::crypto::crypto()->sign(
            std::span<const uint8_t>(seed.data(), seed.size()),
            std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(canonical.data()), canonical.size()),
            std::span<uint8_t>(job.signature.data(), job.signature.size()));
        if (!st.isOk()) throw contour_test::Failure("cannot sign job: " + st.error().toString());
    }
};

}  // namespace

TEST(job_valid_is_accepted) {
    Fixture f;
    auto job = f.makeJob();
    auto verdict = f.verifier().verify(job, std::chrono::system_clock::now());
    CHECK_OK(verdict);
}

TEST(job_signature_protects_params) {
    Fixture f;
    auto job = f.makeJob();
    job.params.set("injected", contour::json::Value(std::string("rm -rf /")));
    auto verdict = f.verifier().verify(job, std::chrono::system_clock::now());
    CHECK_ERR(verdict, ErrorCode::SignatureInvalid);
}

TEST(job_unknown_key_rejected) {
    Fixture f;
    auto job = f.makeJob();
    job.keyId = "unknown-key";
    CHECK_ERR(f.verifier().verify(job, std::chrono::system_clock::now()), ErrorCode::SignatureInvalid);
}

TEST(job_for_another_host_rejected) {
    Fixture f;
    auto job = f.makeJob();
    job.hostId = "host-2";  // пересобираем подпись: подпись валидна, но хост чужой
    f.sign(job);
    CHECK_ERR(f.verifier().verify(job, std::chrono::system_clock::now()), ErrorCode::HostMismatch);
}

TEST(job_fingerprint_mismatch_rejected) {
    Fixture f;
    auto job = f.makeJob();
    job.hostFingerprint = "0123456789abcdef";
    f.sign(job);
    CHECK_ERR(f.verifier().verify(job, std::chrono::system_clock::now()), ErrorCode::HostMismatch);
}

TEST(job_expired_rejected) {
    Fixture f;
    auto job = f.makeJob(1, "collect_inventory", 1);
    auto inFuture = std::chrono::system_clock::now() + std::chrono::hours(2);
    CHECK_ERR(f.verifier().verify(job, inFuture), ErrorCode::Expired);
}

TEST(job_from_future_rejected) {
    Fixture f;
    auto job = f.makeJob();
    auto inPast = std::chrono::system_clock::now() - std::chrono::hours(1);
    CHECK_ERR(f.verifier().verify(job, inPast), ErrorCode::PolicyViolation);
}

TEST(job_replay_and_duplicate_rejected) {
    Fixture f;
    auto job = f.makeJob(5);
    CHECK_OK(f.verifier().verify(job, std::chrono::system_clock::now()));

    // Регистрируем применение задания (как это делает Agent::runOnce).
    contour::json::Value payload = contour::json::Value::object();
    payload.set("job_id", contour::json::Value(job.jobId));
    payload.set("job_seq", contour::json::Value(static_cast<int64_t>(job.seq)));
    CHECK_OK(f.journal->append("job_accepted", payload));

    // Тот же seq, но новое задание — replay.
    auto replay = f.makeJob(5);
    CHECK_ERR(f.verifier().verify(replay, std::chrono::system_clock::now()), ErrorCode::ReplayDetected);

    // Более новый seq, но тот же job_id — duplicate.
    auto duplicate = job;
    duplicate.seq = 6;
    f.sign(duplicate);
    CHECK_ERR(f.verifier().verify(duplicate, std::chrono::system_clock::now()), ErrorCode::Duplicate);
}

TEST(job_action_not_allowed_rejected) {
    Fixture f;
    auto job = f.makeJob(1, "install_packages");
    CHECK_ERR(f.verifier().verify(job, std::chrono::system_clock::now()), ErrorCode::PolicyViolation);
}

TEST(job_json_roundtrip_keeps_signature) {
    Fixture f;
    auto job = f.makeJob();
    auto serialized = job.toJson();
    auto reparsed = contour::protocol::JobEnvelope::fromJson(serialized);
    CHECK_OK(reparsed);
    CHECK_EQ(reparsed.value().jobId, job.jobId);
    CHECK_EQ(reparsed.value().canonicalPayload(), job.canonicalPayload());
    CHECK(reparsed.value().signature == job.signature);
    CHECK_OK(f.verifier().verify(reparsed.value(), std::chrono::system_clock::now()));
}

TEST(job_missing_signature_is_parse_error) {
    auto job = contour::json::Value::object();
    job.set("schema", contour::json::Value(std::string("contour.job/v1")));
    auto parsed = contour::protocol::JobEnvelope::fromJson(job);
    CHECK_ERR(parsed, ErrorCode::ParseError);
}
