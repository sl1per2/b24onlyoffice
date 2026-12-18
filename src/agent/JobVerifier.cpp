// SPDX-License-Identifier: Apache-2.0
#include "contour/agent/JobVerifier.h"

#include <algorithm>

#include "contour/core/Util.h"

namespace contour::agent {

Status TrustStore::add(const TrustedKey& key) {
    if (key.keyId.empty()) {
        return Status::fail(ErrorCode::InvalidArgument, "key id must not be empty");
    }
    auto it = std::find_if(keys_.begin(), keys_.end(),
                           [&](const TrustedKey& item) { return item.keyId == key.keyId; });
    if (it != keys_.end()) {
        *it = key;
    } else {
        keys_.push_back(key);
    }
    return Status::ok();
}

const TrustedKey* TrustStore::find(const std::string& keyId) const {
    for (const auto& key : keys_) {
        if (key.keyId == keyId) return &key;
    }
    return nullptr;
}

Result<TrustStore> TrustStore::fromJson(const json::Value& value) {
    TrustStore store;
    const auto* keys = value.isArray() ? &value.items() : nullptr;
    if (keys == nullptr) {
        return Result<TrustStore>::fail(ErrorCode::ParseError, "trust store must be an array of keys");
    }
    for (const auto& item : *keys) {
        if (!item.isObject()) continue;
        const auto* keyId = item.find("key_id");
        const auto* publicKey = item.find("public_key_hex");
        if (keyId == nullptr || !keyId->isString() || publicKey == nullptr || !publicKey->isString()) {
            return Result<TrustStore>::fail(ErrorCode::ParseError, "key entry requires key_id/public_key_hex");
        }
        auto raw = util::hexDecode(publicKey->asString());
        if (!raw.isOk() || raw.value().size() != crypto::kEd25519PublicKeySize) {
            return Result<TrustStore>::fail(ErrorCode::ParseError, "public key must be 32 bytes (hex)");
        }
        TrustedKey key;
        key.keyId = keyId->asString();
        std::copy(raw.value().begin(), raw.value().end(), key.publicKey.begin());
        auto st = store.add(key);
        if (st.isError()) return Result<TrustStore>::fail(st);
    }
    return Result<TrustStore>::ok(std::move(store));
}

JobVerifier::JobVerifier(const crypto::IEd25519& verifier, const TrustStore& trustStore,
                         const Journal& journal, const PolicyEngine& policy, HostIdentity identity,
                         int maxClockSkewSeconds)
    : verifier_(verifier),
      trustStore_(trustStore),
      journal_(journal),
      policy_(policy),
      identity_(std::move(identity)),
      maxClockSkewSeconds_(maxClockSkewSeconds) {}

Status JobVerifier::verify(const protocol::JobEnvelope& job, std::chrono::system_clock::time_point now) const {
    // 1. Ключ известен?
    const TrustedKey* key = trustStore_.find(job.keyId);
    if (key == nullptr) {
        return Status::fail(ErrorCode::SignatureInvalid, "unknown signing key: " + job.keyId);
    }

    // 2. Подпись.
    const std::string canonical = job.canonicalPayload();
    const auto message = std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(canonical.data()),
                                                  canonical.size());
    auto st = verifier_.verify(key->publicKey, message, job.signature);
    if (st.isError()) {
        return Status::fail(ErrorCode::SignatureInvalid, "signature check failed: " + st.error().message);
    }

    // 3. Хост (внутри подписи — иначе задание можно переслать другому).
    if (job.hostId != identity_.hostId) {
        return Status::fail(ErrorCode::HostMismatch, "job addressed to another host");
    }
    if (!identity_.fingerprint.empty() && job.hostFingerprint != identity_.fingerprint) {
        return Status::fail(ErrorCode::HostMismatch, "job fingerprint does not match this host");
    }

    // 4. Срок и часы.
    auto issued = util::parseIso8601(job.issuedAt);
    auto expires = util::parseIso8601(job.expiresAt);
    if (!issued.isOk() || !expires.isOk()) {
        return Status::fail(ErrorCode::ParseError, "invalid job timestamps");
    }
    if (issued.value() > now + std::chrono::seconds(maxClockSkewSeconds_)) {
        return Status::fail(ErrorCode::PolicyViolation, "job issued in the future (clock skew too large)");
    }
    if (now > expires.value()) {
        return Status::fail(ErrorCode::Expired, "job expired at " + job.expiresAt);
    }

    // 5. Повтор.
    if (job.seq <= journal_.lastJobSeq()) {
        return Status::fail(ErrorCode::ReplayDetected,
                            "seq " + std::to_string(job.seq) + " is not newer than last applied " +
                                std::to_string(journal_.lastJobSeq()));
    }
    if (journal_.hasJob(job.jobId)) {
        return Status::fail(ErrorCode::Duplicate, "job already applied: " + job.jobId);
    }

    // 6. Политика хоста.
    return policy_.check(job, now);
}

}  // namespace contour::agent
