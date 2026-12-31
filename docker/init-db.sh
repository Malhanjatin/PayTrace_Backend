#!/bin/bash
# PostgreSQL runs this file by itself when the container starts for the first time.
# Creates the two database users and the two databases. Runs once, when the volume is new.
#   paytrace_owner  owns the tables. Used by migrations and the admin script.
#   paytrace_app    used by the API. Owns nothing and cannot bypass Row-Level Security.
set -euo pipefail

psql -v ON_ERROR_STOP=1 --username postgres \
  -v owner_password="$PAYTRACE_OWNER_PASSWORD" -v app_password="$PAYTRACE_APP_PASSWORD" <<'SQL'
CREATE ROLE paytrace_owner LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE PASSWORD :'owner_password'; -- gitleaks:allow
CREATE ROLE paytrace_app LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE PASSWORD :'app_password'; -- gitleaks:allow
CREATE DATABASE paytrace OWNER paytrace_owner;
CREATE DATABASE paytrace_test OWNER paytrace_owner;
REVOKE ALL ON DATABASE paytrace, paytrace_test FROM PUBLIC;
GRANT CONNECT ON DATABASE paytrace, paytrace_test TO paytrace_app;
SQL
