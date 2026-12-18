// SPDX-License-Identifier: Apache-2.0
//
// Проверка подписанного задания на агенте — шесть независимых проверок
// (docs/06-agent-trust.md §6.5). Любая ошибка = отказ, а не «попробуем всё равно».
#pragma once

#include <array>
#include <chrono>
#include <string>
#include <vector>

#include "contour/agent/Journal.h"
#include "contour/agent/Policy.h"
#include "contour/core/Json.h"
#include "contour/core/Result.h"
#include "contour/crypto/Crypto.h"
#include "contour/protocol/Job.h"

namespace contour::agent {

struct TrustedKey {
    std::string keyId;
    std::array<uint8_t, crypto::kEd25519PublicKeySize> publicKey{};
};

class TrustStore {
  public:
    Status add(const TrustedKey& key);
    const TrustedKey* find(const std::string& keyId) const;
    bool empty() const { return keys_.empty(); }
    const std::vector<TrustedKey>& keys() const { return keys_; }
    static Result<TrustStore> fromJson(const json::Value& value);

  private:
    std::vector<TrustedKey> keys_;
};

struct HostIdentity {
    std::string hostId;
    std::string fingerprint;
};

class JobVerifier {
  public:
    JobVerifier(const crypto::IEd25519& verifier, const TrustStore& trustStore, const Journal& journal,
                const PolicyEngine& policy, HostIdentity identity, int maxClockSkewSeconds = 120);

    // Порядок проверок фиксирован — он же отражён в журнале и в отчёте об отказе.
    // Duplicate возвращается как отдельный код: задание принято, но не исполняется.
    Status verify(const protocol::JobEnvelope& job, std::chrono::system_clock::time_point now) const;

  private:
    const crypto::IEd25519& verifier_;
    const TrustStore& trustStore_;
    const Journal& journal_;
    const PolicyEngine& policy_;
    HostIdentity identity_;
    int maxClockSkewSeconds_;
};

}  // namespace contour::agent
