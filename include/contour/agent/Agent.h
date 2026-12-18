// SPDX-License-Identifier: Apache-2.0
//
// Агент: единственный исполняемый компонент на хосте.
// Объединяет инвентаризацию (аналог GLPI-агента) и OpenSCAP-сканирование,
// принимает только подписанные задания и пишет неизменяемый журнал.
#pragma once

#include <filesystem>
#include <memory>
#include <optional>
#include <string>

#include "contour/agent/Collectors.h"
#include "contour/agent/JobVerifier.h"
#include "contour/agent/Journal.h"
#include "contour/agent/OscapEngine.h"
#include "contour/agent/Policy.h"
#include "contour/agent/Transport.h"
#include "contour/core/Result.h"
#include "contour/crypto/Crypto.h"
#include "contour/protocol/Inventory.h"
#include "contour/protocol/Job.h"
#include "contour/protocol/Oscap.h"

namespace contour::agent {

struct AgentConfig {
    std::filesystem::path spoolRoot = "/var/lib/contour/spool";
    std::filesystem::path stateDir = "/var/lib/contour/agent";
    std::filesystem::path oscapBinary = "/usr/bin/oscap";
    std::filesystem::path scapDatastream = "/usr/share/xml/scap/ssg/content/ssg-debian12-ds.xml";
    std::filesystem::path oscapOutputDir = "/var/lib/contour/agent/scap";
    std::string oscapProfile = "xccdf_org.ssgproject.content_profile_standard";
    PolicyConfig policy;
    // Только для разработки и демонстраций. CMake-опция CONTOUR_DEV_STUB_OSCAP
    // по умолчанию выключена в релизной сборке.
    std::filesystem::path devStubOscapFixture;
};

class Agent {
  public:
    Agent(AgentConfig config, std::shared_ptr<const crypto::OpenSslCrypto> crypto);

    Status loadState();
    Status enroll(const std::string& token);
    bool isEnrolled() const { return !identity_.hostId.empty(); }
    const HostIdentity& identity() const { return identity_; }
    const Journal& journal() const { return journal_; }
    const TrustStore& trustStore() const { return trustStore_; }

    // Для тестов и для сценариев, где идентичность выдаётся внешним MDM.
    void setIdentity(HostIdentity identity) { identity_ = std::move(identity); }

    Result<protocol::InventoryReport> collectInventory();
    // Собрать и отправить инвентарь без задания (первичная инвентаризация).
    Status publishInventory();
    Result<protocol::OscapScanResult> runOscap();

    // Обрабатывает не более одного задания. didWork=false — очередь пуста.
    Status runOnce(bool& didWork);

  private:
    Result<protocol::JobResult> execute(const protocol::JobEnvelope& job);
    Result<protocol::JobResult> executeCollectInventory(const protocol::JobEnvelope& job);
    Result<protocol::JobResult> executeRunOscap(const protocol::JobEnvelope& job);
    Result<protocol::JobResult> executeVerifyVersion(const protocol::JobEnvelope& job);

    std::unique_ptr<IOscapEngine> makeOscapEngine() const;
    Status saveIdentity() const;
    Status rejectAndReport(const protocol::JobEnvelope& job, const Status& reason);

    AgentConfig config_;
    std::shared_ptr<const crypto::OpenSslCrypto> crypto_;
    Journal journal_;
    TrustStore trustStore_;
    HostIdentity identity_;
    CollectorRegistry collectors_;
    SpoolTransport transport_;
    PolicyEngine policy_;
};

}  // namespace contour::agent
