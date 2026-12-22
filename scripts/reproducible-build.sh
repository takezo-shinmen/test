#!/usr/bin/env sh
# Reproducible frontend build: fixed toolchain versions (lockfile), deterministic
# output paths, and a published SHA-256 over every built file. Run from repo root.
# The release hash is written to frontend/dist/BUILD_HASH (and SHA256SUMS).
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT/frontend"
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1766361600}"
npm ci --no-audit --no-fund
npm run build
node "$ROOT/scripts/release-hash.mjs" "$ROOT/frontend/dist"
