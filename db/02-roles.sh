#!/bin/sh
# The collector can write. The web page can only read.
set -eu
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  -v collector_password="$COLLECTOR_DB_PASSWORD" -v web_password="$WEB_DB_PASSWORD" <<'SQL'
CREATE ROLE tracker_collector LOGIN PASSWORD :'collector_password';
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO tracker_collector;
GRANT MAINTAIN ON sites TO tracker_collector;
CREATE ROLE tracker_web LOGIN PASSWORD :'web_password';
GRANT SELECT ON ALL TABLES IN SCHEMA public TO tracker_web;
SQL
