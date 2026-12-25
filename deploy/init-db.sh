#!/bin/sh
# Gives each server its own role and database, so that a compromised MCP server
# cannot reach the authorization server's data.
set -eu
for name in auth notes; do
	psql -v ON_ERROR_STOP=1 -v name="$name" -v password="$(cat "/run/secrets-db/${name}_password")" <<'SQL'
CREATE ROLE :"name" LOGIN PASSWORD :'password';
CREATE DATABASE :"name" OWNER :"name";
REVOKE CONNECT ON DATABASE :"name" FROM PUBLIC;
SQL
done
