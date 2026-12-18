// SPDX-License-Identifier: Apache-2.0
#include "contour/server/Repository.h"

#include <cstdlib>
#include <string>
#include <vector>

#include "contour/core/Util.h"

#if defined(CONTOUR_HAVE_LIBPQ)
#include <libpq-fe.h>
#endif

namespace contour::server {

#if defined(CONTOUR_HAVE_LIBPQ)
namespace {

std::string errorOf(PGconn* conn) {
    const char* message = PQerrorMessage(conn);
    return message == nullptr ? std::string("unknown libpq error") : std::string(message);
}

Status execCommand(PGconn* conn, const std::string& sql) {
    PGresult* result = PQexec(conn, sql.c_str());
    if (result == nullptr) return Status::fail(ErrorCode::DbError, errorOf(conn));
    const auto status = PQresultStatus(result);
    const bool ok = status == PGRES_COMMAND_OK || status == PGRES_TUPLES_OK;
    std::string message;
    if (!ok) message = PQresultErrorMessage(result);
    PQclear(result);
    if (!ok) return Status::fail(ErrorCode::DbError, message);
    return Status::ok();
}

// Параметризованный запрос: значения передаются отдельно от SQL, поэтому
// данные инвентаря (имена пакетов, пути) не могут повлиять на текст запроса.
class Params {
  public:
    Params& add(const std::string& value) {
        values_.push_back(value);
        return *this;
    }

    Status exec(PGconn* conn, const std::string& sql) const {
        std::vector<const char*> args;
        args.reserve(values_.size());
        for (const auto& value : values_) args.push_back(value.c_str());
        PGresult* result = PQexecParams(conn, sql.c_str(), static_cast<int>(args.size()), nullptr,
                                        args.empty() ? nullptr : args.data(), nullptr, nullptr, 0);
        if (result == nullptr) return Status::fail(ErrorCode::DbError, errorOf(conn));
        const auto status = PQresultStatus(result);
        const bool ok = status == PGRES_COMMAND_OK || status == PGRES_TUPLES_OK;
        std::string message;
        if (!ok) message = PQresultErrorMessage(result);
        PQclear(result);
        if (!ok) return Status::fail(ErrorCode::DbError, message);
        return Status::ok();
    }

  private:
    std::vector<std::string> values_;
};

}  // namespace
#endif

PgRepository::PgRepository(std::string dsn) : dsn_(std::move(dsn)) {}

PgRepository::~PgRepository() {
#if defined(CONTOUR_HAVE_LIBPQ)
    if (conn_ != nullptr) {
        PQfinish(static_cast<PGconn*>(conn_));
        conn_ = nullptr;
    }
#endif
}

Status PgRepository::connect() {
#if defined(CONTOUR_HAVE_LIBPQ)
    if (conn_ != nullptr) return Status::ok();
    PGconn* conn = PQconnectdb(dsn_.c_str());
    if (conn == nullptr) return Status::fail(ErrorCode::DbError, "cannot allocate PGconn");
    if (PQstatus(conn) != CONNECTION_OK) {
        const std::string message = errorOf(conn);
        PQfinish(conn);
        return Status::fail(ErrorCode::DbError, "connect failed: " + message);
    }
    conn_ = conn;
    return Status::ok();
#else
    return Status::fail(ErrorCode::NotImplemented, "сборка без libpq: PostgreSQL недоступен");
#endif
}

Status PgRepository::migrate(const std::filesystem::path& schemaPath) {
#if defined(CONTOUR_HAVE_LIBPQ)
    auto st = connect();
    if (st.isError()) return st;
    auto content = util::readFile(schemaPath);
    if (content.isError()) {
        return Status::fail(ErrorCode::IoError, "cannot read schema: " + schemaPath.string());
    }
    return execCommand(static_cast<PGconn*>(conn_), content.value());
#else
    (void)schemaPath;
    return Status::fail(ErrorCode::NotImplemented, "сборка без libpq");
#endif
}

Status PgRepository::storeInventory(const protocol::InventoryReport& report) {
#if defined(CONTOUR_HAVE_LIBPQ)
    auto st = connect();
    if (st.isError()) return st;
    auto* conn = static_cast<PGconn*>(conn_);

    if (auto begin = execCommand(conn, "BEGIN"); begin.isError()) return begin;

    auto rollback = [&](const Status& reason) {
        execCommand(conn, "ROLLBACK");
        return reason;
    };

    Params hostParams;
    hostParams.add(report.hostId)
        .add(report.os.hostname)
        .add(report.os.id)
        .add(report.os.versionId)
        .add(report.os.versionCodename)
        .add(report.os.kernel)
        .add(report.os.arch)
        .add(report.fingerprint(*crypto::crypto()));
    if (auto r = hostParams.exec(conn,
            "INSERT INTO hosts (host_id, hostname, os_id, os_version, os_codename, kernel, arch, fingerprint) "
            "VALUES ($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT (host_id) DO UPDATE SET "
            "hostname=EXCLUDED.hostname, os_id=EXCLUDED.os_id, os_version=EXCLUDED.os_version, "
            "os_codename=EXCLUDED.os_codename, kernel=EXCLUDED.kernel, arch=EXCLUDED.arch, "
            "fingerprint=EXCLUDED.fingerprint, last_seen=now()");
        r.isError()) {
        return rollback(r);
    }

    Params inventoryParams;
    inventoryParams.add(report.hostId).add(report.collectedAt).add(report.toJson().dump());
    if (auto r = inventoryParams.exec(conn,
            "INSERT INTO inventories (host_id, collected_at, report) "
            "VALUES ($1, $2::timestamptz, $3::jsonb)");
        r.isError()) {
        return rollback(r);
    }

    Params deleteParams;
    deleteParams.add(report.hostId);
    if (auto r = deleteParams.exec(conn, "DELETE FROM packages WHERE host_id = $1"); r.isError()) {
        return rollback(r);
    }
    for (const auto& pkg : report.packages) {
        Params p;
        p.add(report.hostId).add(pkg.name).add(pkg.version).add(pkg.arch).add(pkg.purl).add(pkg.source);
        if (auto r = p.exec(conn,
                "INSERT INTO packages (host_id, name, version, arch, purl, source) "
                "VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (host_id, name, arch) DO UPDATE SET "
                "version=EXCLUDED.version, purl=EXCLUDED.purl, source=EXCLUDED.source, updated_at=now()");
            r.isError()) {
            return rollback(r);
        }
    }

    Params deleteServices;
    deleteServices.add(report.hostId);
    if (auto r = deleteServices.exec(conn, "DELETE FROM services WHERE host_id = $1"); r.isError()) {
        return rollback(r);
    }
    for (const auto& svc : report.services) {
        Params p;
        p.add(report.hostId).add(svc.name).add(svc.state).add(svc.enabled);
        if (auto r = p.exec(conn,
                "INSERT INTO services (host_id, name, state, enabled) VALUES ($1,$2,$3,$4) "
                "ON CONFLICT (host_id, name) DO UPDATE SET state=EXCLUDED.state, "
                "enabled=EXCLUDED.enabled, updated_at=now()");
            r.isError()) {
            return rollback(r);
        }
    }

    Params audit;
    audit.add("agent").add("inventory_ingested").add(report.hostId).add(report.toJson().dump());
    (void)audit.exec(conn, "INSERT INTO audit_log (actor, action, subject, detail) VALUES ($1,$2,$3,$4::jsonb)");

    return execCommand(conn, "COMMIT");
#else
    (void)report;
    return Status::fail(ErrorCode::NotImplemented, "сборка без libpq");
#endif
}

Status PgRepository::storeJobResult(const protocol::JobResult& result) {
#if defined(CONTOUR_HAVE_LIBPQ)
    auto st = connect();
    if (st.isError()) return st;
    auto* conn = static_cast<PGconn*>(conn_);

    if (auto begin = execCommand(conn, "BEGIN"); begin.isError()) return begin;
    auto rollback = [&](const Status& reason) {
        execCommand(conn, "ROLLBACK");
        return reason;
    };

    Params jobParams;
    jobParams.add(result.jobId).add(result.hostId).add("").add("unknown").add("0").add(result.toJson().dump());
    if (auto r = jobParams.exec(conn,
            "INSERT INTO jobs (job_id, host_id, plan_id, action, seq, envelope) "
            "VALUES ($1,$2,$3,$4,$5::bigint,$6::jsonb) ON CONFLICT (job_id) DO NOTHING");
        r.isError()) {
        return rollback(r);
    }

    Params resultParams;
    resultParams.add(result.jobId)
        .add(result.hostId)
        .add(result.status)
        .add(result.message)
        .add(result.detail.dump())
        .add(result.startedAt)
        .add(result.finishedAt);
    if (auto r = resultParams.exec(conn,
            "INSERT INTO job_results (job_id, host_id, status, message, detail, started_at, finished_at) "
            "VALUES ($1,$2,$3,$4,$5::jsonb, NULLIF($6,'')::timestamptz, NULLIF($7,'')::timestamptz) "
            "ON CONFLICT (job_id) DO UPDATE SET status=EXCLUDED.status, message=EXCLUDED.message, "
            "detail=EXCLUDED.detail, finished_at=EXCLUDED.finished_at, received_at=now()");
        r.isError()) {
        return rollback(r);
    }

    if (const auto* oscap = result.detail.find("oscap"); oscap != nullptr && oscap->isObject()) {
        const auto* profile = oscap->find("profile");
        const auto* scannedAt = oscap->find("scanned_at");
        const auto* rules = oscap->find("rules");
        const std::string profileName = profile != nullptr ? profile->asString() : std::string();
        const std::string scanTime = scannedAt != nullptr ? scannedAt->asString() : result.finishedAt;
        if (rules != nullptr && rules->isArray()) {
            for (const auto& rule : rules->items()) {
                const auto* ruleId = rule.find("rule_id");
                if (ruleId == nullptr || !ruleId->isString()) continue;
                const auto* title = rule.find("title");
                const auto* severity = rule.find("severity");
                const auto* value = rule.find("result");
                Params p;
                p.add(result.hostId)
                    .add(profileName)
                    .add(ruleId->asString())
                    .add(title != nullptr ? title->asString() : std::string())
                    .add(severity != nullptr ? severity->asString() : std::string())
                    .add(value != nullptr ? value->asString() : std::string())
                    .add(scanTime);
                if (auto r = p.exec(conn,
                        "INSERT INTO oscap_findings (host_id, profile, rule_id, title, severity, result, scanned_at) "
                        "VALUES ($1,$2,$3,$4,$5,$6, NULLIF($7,'')::timestamptz) "
                        "ON CONFLICT (host_id, rule_id, scanned_at) DO NOTHING");
                    r.isError()) {
                    return rollback(r);
                }
            }
        }
    }

    Params audit;
    audit.add("agent").add("job_result_received").add(result.jobId).add(result.toJson().dump());
    (void)audit.exec(conn, "INSERT INTO audit_log (actor, action, subject, detail) VALUES ($1,$2,$3,$4::jsonb)");

    return execCommand(conn, "COMMIT");
#else
    (void)result;
    return Status::fail(ErrorCode::NotImplemented, "сборка без libpq");
#endif
}

Result<Summary> PgRepository::summary() {
#if defined(CONTOUR_HAVE_LIBPQ)
    auto st = connect();
    if (st.isError()) return Result<Summary>::fail(st);
    auto* conn = static_cast<PGconn*>(conn_);

    auto scalar = [&](const char* sql, int64_t& target) -> Status {
        PGresult* result = PQexec(conn, sql);
        if (result == nullptr) return Status::fail(ErrorCode::DbError, errorOf(conn));
        if (PQresultStatus(result) != PGRES_TUPLES_OK || PQntuples(result) != 1) {
            const std::string message = PQresultErrorMessage(result);
            PQclear(result);
            return Status::fail(ErrorCode::DbError, message);
        }
        target = std::strtoll(PQgetvalue(result, 0, 0), nullptr, 10);
        PQclear(result);
        return Status::ok();
    };

    Summary summary;
    if (auto r = scalar("SELECT count(*) FROM hosts", summary.hosts); r.isError()) return Result<Summary>::fail(r);
    if (auto r = scalar("SELECT count(*) FROM packages", summary.packages); r.isError()) {
        return Result<Summary>::fail(r);
    }
    if (auto r = scalar("SELECT count(*) FROM inventories", summary.inventories); r.isError()) {
        return Result<Summary>::fail(r);
    }
    if (auto r = scalar("SELECT count(*) FROM oscap_findings WHERE result = 'fail'", summary.oscapFindings);
        r.isError()) {
        return Result<Summary>::fail(r);
    }
    if (auto r = scalar("SELECT count(*) FROM job_results", summary.jobResults); r.isError()) {
        return Result<Summary>::fail(r);
    }

    PGresult* bySeverity = PQexec(conn,
        "SELECT severity, count(*) FROM oscap_findings WHERE result = 'fail' GROUP BY severity ORDER BY 2 DESC");
    if (bySeverity != nullptr && PQresultStatus(bySeverity) == PGRES_TUPLES_OK) {
        for (int row = 0; row < PQntuples(bySeverity); ++row) {
            summary.findingsBySeverity.emplace_back(PQgetvalue(bySeverity, row, 0),
                                                    std::strtoll(PQgetvalue(bySeverity, row, 1), nullptr, 10));
        }
    }
    if (bySeverity != nullptr) PQclear(bySeverity);

    return Result<Summary>::ok(std::move(summary));
#else
    return Result<Summary>::fail(ErrorCode::NotImplemented, "сборка без libpq");
#endif
}

Result<std::vector<HostRow>> PgRepository::hosts() {
#if defined(CONTOUR_HAVE_LIBPQ)
    auto st = connect();
    if (st.isError()) return Result<std::vector<HostRow>>::fail(st);
    auto* conn = static_cast<PGconn*>(conn_);
    PGresult* result = PQexec(conn,
        "SELECT h.host_id, h.hostname, h.os_id, h.os_version, h.fingerprint, "
        "to_char(h.last_seen, 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'), "
        "(SELECT count(*) FROM packages p WHERE p.host_id = h.host_id) "
        "FROM hosts h ORDER BY h.host_id");
    if (result == nullptr) return Result<std::vector<HostRow>>::fail(ErrorCode::DbError, errorOf(conn));
    if (PQresultStatus(result) != PGRES_TUPLES_OK) {
        const std::string message = PQresultErrorMessage(result);
        PQclear(result);
        return Result<std::vector<HostRow>>::fail(ErrorCode::DbError, message);
    }
    std::vector<HostRow> rows;
    for (int i = 0; i < PQntuples(result); ++i) {
        HostRow row;
        row.hostId = PQgetvalue(result, i, 0);
        row.hostname = PQgetvalue(result, i, 1);
        row.osId = PQgetvalue(result, i, 2);
        row.osVersion = PQgetvalue(result, i, 3);
        row.fingerprint = PQgetvalue(result, i, 4);
        row.lastSeen = PQgetvalue(result, i, 5);
        row.packages = std::strtoll(PQgetvalue(result, i, 6), nullptr, 10);
        rows.push_back(std::move(row));
    }
    PQclear(result);
    return Result<std::vector<HostRow>>::ok(std::move(rows));
#else
    return Result<std::vector<HostRow>>::fail(ErrorCode::NotImplemented, "сборка без libpq");
#endif
}

Result<std::string> PgRepository::fingerprintOf(const std::string& hostId) {
#if defined(CONTOUR_HAVE_LIBPQ)
    auto st = connect();
    if (st.isError()) return Result<std::string>::fail(st);
    auto* conn = static_cast<PGconn*>(conn_);
    const char* values[1] = {hostId.c_str()};
    PGresult* result = PQexecParams(conn, "SELECT fingerprint FROM hosts WHERE host_id = $1", 1, nullptr,
                                    values, nullptr, nullptr, 0);
    if (result == nullptr) return Result<std::string>::fail(ErrorCode::DbError, errorOf(conn));
    if (PQresultStatus(result) != PGRES_TUPLES_OK) {
        const std::string message = PQresultErrorMessage(result);
        PQclear(result);
        return Result<std::string>::fail(ErrorCode::DbError, message);
    }
    if (PQntuples(result) != 1) {
        PQclear(result);
        return Result<std::string>::fail(ErrorCode::NotFound, "host not found: " + hostId);
    }
    const std::string fingerprint = PQgetvalue(result, 0, 0);
    PQclear(result);
    return Result<std::string>::ok(fingerprint);
#else
    (void)hostId;
    return Result<std::string>::fail(ErrorCode::NotImplemented, "сборка без libpq");
#endif
}

}  // namespace contour::server
