#!/bin/sh
set -e

# Ensure the data directory exists (it is a mounted volume at runtime).
mkdir -p "$(dirname "${CSPT_DB:-/data/cspt.db}")"

# Initialize schema + seed the admin account. This is idempotent: the schema
# uses CREATE TABLE IF NOT EXISTS and the seeder only creates admin when absent,
# so it is safe to run on every container start, including against a persisted volume.
echo "[entrypoint] initializing database at ${CSPT_DB:-/data/cspt.db}"
node server/initdb.js

echo "[entrypoint] starting application"
exec "$@"
