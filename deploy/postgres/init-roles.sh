#!/bin/sh
# Creates the two Harbor database roles. The postgres image runs this once, on an empty
# data volume. For a non-Docker install, run it with POSTGRES_USER (a superuser),
# POSTGRES_DB and the two password variables set, and psql able to reach the server.
#
#   harbor_owner  owns the database and schema; used only by `harbor-control migrate`.
#   harbor_app    what the server connects as; owns nothing. Table privileges are granted
#                 by `harbor-control migrate`.
#
# No `set -u` here: the postgres entrypoint may source this file into its own shell.
set -e
: "${HARBOR_DB_OWNER_PASSWORD:?HARBOR_DB_OWNER_PASSWORD is required}"
: "${HARBOR_DB_APP_PASSWORD:?HARBOR_DB_APP_PASSWORD is required}"

# \getenv keeps the passwords out of the process argument list.
psql -v ON_ERROR_STOP=1 --no-psqlrc --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
\getenv owner_password HARBOR_DB_OWNER_PASSWORD
\getenv app_password HARBOR_DB_APP_PASSWORD
CREATE ROLE harbor_owner LOGIN PASSWORD :'owner_password';
CREATE ROLE harbor_app LOGIN PASSWORD :'app_password';
SELECT current_database() AS db \gset
ALTER DATABASE :"db" OWNER TO harbor_owner;
SQL
