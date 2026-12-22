#!/usr/bin/env sh
# Encrypted PostgreSQL + IPFS pin manifest backup. Schedule with cron/systemd timer.
# Usage: scripts/backup.sh /secure/backups/qmail-$(date +%F).qmb
# Reads QMAIL_BACKUP_PASSPHRASE, QMAIL_DATABASE_URL, QMAIL_IPFS_PROVIDER, QMAIL_KUBO_API,
# QMAIL_CLUSTER_API, QMAIL_PINATA_JWT from the environment or backend/.env.
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${1:?usage: backup.sh OUTPUT_FILE}"
cd "$ROOT/backend"
if [ -f .env ]; then set -a; . ./.env; set +a; fi
: "${QMAIL_BACKUP_PASSPHRASE:?set QMAIL_BACKUP_PASSPHRASE}"
PYTHON="${PYTHON:-python}"
"$PYTHON" -m app.backup create --out "$OUT" --passphrase "$QMAIL_BACKUP_PASSPHRASE"
