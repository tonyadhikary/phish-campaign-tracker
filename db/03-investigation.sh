#!/bin/sh
# Tables for evidence, alerts and blocklist timing. Runs on first setup and at every start,
# so an older database gains them without losing data.
set -eu
psql -q -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  -v password="$INVESTIGATOR_DB_PASSWORD" <<'SQL'
SET client_min_messages = warning;
SET lock_timeout = '30s';
BEGIN;
ALTER TABLE sites
    ADD COLUMN IF NOT EXISTS extra_points smallint NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS extra_reasons jsonb NOT NULL DEFAULT '[]',
    ADD COLUMN IF NOT EXISTS standing text CHECK (standing IN ('unregistered'));
ALTER TABLE sites
    ADD COLUMN IF NOT EXISTS total smallint GENERATED ALWAYS AS (least(100, score + extra_points)) STORED;

-- One row per site and kind of evidence. The same rows are the list of work still to do.
CREATE TABLE IF NOT EXISTS evidence (
    site_id bigint NOT NULL REFERENCES sites ON DELETE CASCADE,
    kind text NOT NULL CHECK (kind IN ('dns', 'registration', 'urlscan')),
    status text NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'waiting', 'done', 'none', 'unavailable', 'failed')),
    attempts smallint NOT NULL DEFAULT 0,
    next_try_at timestamptz DEFAULT now(),
    checked_at timestamptz,
    data jsonb NOT NULL DEFAULT '{}',
    PRIMARY KEY (site_id, kind)
);
CREATE INDEX IF NOT EXISTS evidence_due ON evidence (next_try_at) WHERE next_try_at IS NOT NULL;

CREATE TABLE IF NOT EXISTS alerts (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    kind text NOT NULL CHECK (kind IN ('site', 'summary', 'quiet', 'recovered')),
    site_id bigint REFERENCES sites ON DELETE CASCADE,
    subject text NOT NULL DEFAULT '',
    sent_at timestamptz NOT NULL DEFAULT now(),
    skipped boolean NOT NULL DEFAULT false,
    UNIQUE (kind, site_id)
);

CREATE TABLE IF NOT EXISTS blocklist_checks (
    site_id bigint NOT NULL REFERENCES sites ON DELETE CASCADE,
    source text NOT NULL,
    first_checked_at timestamptz NOT NULL,
    last_checked_at timestamptz NOT NULL,
    next_check_at timestamptz NOT NULL,
    first_listed_at timestamptz,
    PRIMARY KEY (site_id, source)
);
CREATE TABLE IF NOT EXISTS blocklist_runs (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    source text NOT NULL,
    ran_at timestamptz NOT NULL,
    ok boolean NOT NULL
);
CREATE TABLE IF NOT EXISTS openphish_hosts (
    host text PRIMARY KEY,
    first_seen_at timestamptz NOT NULL,
    mentions_brand boolean NOT NULL
);
CREATE TABLE IF NOT EXISTS investigator_state (
    only_row boolean PRIMARY KEY DEFAULT true CHECK (only_row),
    mode text NOT NULL DEFAULT 'off',
    message text NOT NULL DEFAULT '',
    services jsonb NOT NULL DEFAULT '{}',
    updated_at timestamptz
);
INSERT INTO investigator_state DEFAULT VALUES ON CONFLICT DO NOTHING;

SELECT NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'tracker_investigator') AS missing \gset
\if :missing
CREATE ROLE tracker_investigator LOGIN;
\endif
ALTER ROLE tracker_investigator PASSWORD :'password';
GRANT SELECT ON ALL TABLES IN SCHEMA public TO tracker_web, tracker_investigator;
GRANT INSERT, UPDATE ON evidence, alerts, blocklist_checks, blocklist_runs, openphish_hosts
    TO tracker_investigator;
GRANT UPDATE ON investigator_state TO tracker_investigator;
-- The score itself belongs to the collector.
GRANT UPDATE (extra_points, extra_reasons, standing) ON sites TO tracker_investigator;
COMMIT;
SQL
