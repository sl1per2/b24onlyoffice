-- SPDX-License-Identifier: Apache-2.0
-- Контур: схема базы данных (PostgreSQL 14+).
--
-- Принципы:
--  * сырые отчёты хранятся в jsonb (аудит и воспроизводимость),
--  * нормализованные таблицы — для отчётов и сопоставления с фидами,
--  * все операции идемпотентны (ON CONFLICT), потому что агент может
--    повторить отправку после сбоя связи.

BEGIN;

CREATE TABLE IF NOT EXISTS schema_version (
    version     integer PRIMARY KEY,
    applied_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS hosts (
    host_id      text PRIMARY KEY,
    hostname     text NOT NULL DEFAULT '',
    os_id        text NOT NULL DEFAULT '',
    os_version   text NOT NULL DEFAULT '',
    os_codename  text NOT NULL DEFAULT '',
    kernel       text NOT NULL DEFAULT '',
    arch         text NOT NULL DEFAULT '',
    fingerprint  text NOT NULL DEFAULT '',
    first_seen   timestamptz NOT NULL DEFAULT now(),
    last_seen    timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS hosts_os_idx ON hosts (os_id, os_version);
CREATE INDEX IF NOT EXISTS hosts_fingerprint_idx ON hosts (fingerprint);

-- Доверие: выданные ключи/сертификаты и статус (enrolled/revoked).
CREATE TABLE IF NOT EXISTS host_trust (
    host_id     text NOT NULL REFERENCES hosts (host_id) ON DELETE CASCADE,
    key_id      text NOT NULL,
    public_key  text NOT NULL,
    status      text NOT NULL DEFAULT 'active',
    issued_at   timestamptz NOT NULL DEFAULT now(),
    revoked_at  timestamptz,
    PRIMARY KEY (host_id, key_id)
);

-- Снимки инвентаря: полный отчёт в jsonb + время сбора.
CREATE TABLE IF NOT EXISTS inventories (
    id            bigserial PRIMARY KEY,
    host_id       text NOT NULL REFERENCES hosts (host_id) ON DELETE CASCADE,
    collected_at  timestamptz NOT NULL,
    report        jsonb NOT NULL,
    received_at   timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS inventories_host_idx ON inventories (host_id, collected_at DESC);

-- Текущее состояние пакетов (нормализовано для сопоставления с фидами).
CREATE TABLE IF NOT EXISTS packages (
    host_id     text NOT NULL REFERENCES hosts (host_id) ON DELETE CASCADE,
    name        text NOT NULL,
    version     text NOT NULL,
    arch        text NOT NULL DEFAULT '',
    purl        text NOT NULL DEFAULT '',
    source      text NOT NULL DEFAULT '',
    updated_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (host_id, name, arch)
);

CREATE INDEX IF NOT EXISTS packages_name_version_idx ON packages (name, version);
CREATE INDEX IF NOT EXISTS packages_purl_idx ON packages (purl);

CREATE TABLE IF NOT EXISTS services (
    host_id   text NOT NULL REFERENCES hosts (host_id) ON DELETE CASCADE,
    name      text NOT NULL,
    state     text NOT NULL DEFAULT '',
    enabled   text NOT NULL DEFAULT '',
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (host_id, name)
);

-- Результаты OpenSCAP: по одному правилу на строку — так удобнее строить отчёты.
CREATE TABLE IF NOT EXISTS oscap_findings (
    host_id     text NOT NULL REFERENCES hosts (host_id) ON DELETE CASCADE,
    profile     text NOT NULL DEFAULT '',
    rule_id     text NOT NULL,
    title       text NOT NULL DEFAULT '',
    severity    text NOT NULL DEFAULT '',
    result      text NOT NULL DEFAULT '',
    scanned_at  timestamptz NOT NULL,
    PRIMARY KEY (host_id, rule_id, scanned_at)
);

CREATE INDEX IF NOT EXISTS oscap_findings_fail_idx ON oscap_findings (severity) WHERE result = 'fail';

-- Задания и результаты: связка «что просили — что получили».
CREATE TABLE IF NOT EXISTS jobs (
    job_id      text PRIMARY KEY,
    host_id     text NOT NULL,
    plan_id     text NOT NULL DEFAULT '',
    action      text NOT NULL,
    seq         bigint NOT NULL,
    envelope    jsonb NOT NULL,
    issued_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS job_results (
    job_id      text PRIMARY KEY REFERENCES jobs (job_id) ON DELETE CASCADE,
    host_id     text NOT NULL,
    status      text NOT NULL,
    message     text NOT NULL DEFAULT '',
    detail      jsonb NOT NULL DEFAULT '{}'::jsonb,
    started_at  timestamptz,
    finished_at timestamptz,
    received_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS job_results_status_idx ON job_results (status);

-- Журнал действий сервера (кто, что, когда) — доказательная база для аудита.
CREATE TABLE IF NOT EXISTS audit_log (
    id          bigserial PRIMARY KEY,
    actor       text NOT NULL DEFAULT 'system',
    action      text NOT NULL,
    subject     text NOT NULL DEFAULT '',
    detail      jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at  timestamptz NOT NULL DEFAULT now()
);

INSERT INTO schema_version (version) VALUES (1) ON CONFLICT DO NOTHING;

COMMIT;
