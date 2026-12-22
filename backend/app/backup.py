"""Encrypted, restorable backups for PostgreSQL (or SQLite in tests) and IPFS pins.

Usage (script): python -m app.backup create --out backup.qmb --passphrase-file key.txt
                 python -m app.backup restore --in backup.qmb --passphrase-file key.txt

Format: b"QMBK1" + salt(16) + nonce(12) + AES-256-GCM ciphertext of a JSON
document {"database": base64, "pins": manifest}.  The key is derived from the
passphrase with scrypt.  Keep the passphrase somewhere other than the backup.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import subprocess
import sys
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from . import ipfs
from .config import load_settings

MAGIC = b"QMBK1"


def derive_key(passphrase: str, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=32, n=2 ** 15, r=8, p=1).derive(passphrase.encode())


def encrypt_backup(payload: dict, passphrase: str) -> bytes:
    salt, nonce = os.urandom(16), os.urandom(12)
    key = derive_key(passphrase, salt)
    ct = AESGCM(key).encrypt(nonce, json.dumps(payload, sort_keys=True).encode(), MAGIC)
    return MAGIC + salt + nonce + ct


def decrypt_backup(blob: bytes, passphrase: str) -> dict:
    if not blob.startswith(MAGIC) or len(blob) < len(MAGIC) + 28 + 16:
        raise ValueError("not a Q-Mail backup")
    body = blob[len(MAGIC):]
    salt, nonce, ct = body[:16], body[16:28], body[28:]
    key = derive_key(passphrase, salt)
    raw = AESGCM(key).decrypt(nonce, ct, MAGIC)
    return json.loads(raw)


def dump_database(database_url: str = "", db_path: str = "") -> bytes:
    if database_url.startswith("postgresql"):
        url = database_url.replace("postgresql+asyncpg://", "postgresql://")
        p = subprocess.run(["pg_dump", "--no-owner", "--format=custom", url],
                           check=True, capture_output=True)
        return p.stdout
    path = Path(db_path)
    if not path.exists():
        raise FileNotFoundError(path)
    return path.read_bytes()


def restore_database(data: bytes, database_url: str = "", db_path: str = "") -> None:
    if database_url.startswith("postgresql"):
        url = database_url.replace("postgresql+asyncpg://", "postgresql://")
        subprocess.run(["pg_restore", "--clean", "--if-exists", "--no-owner", "--dbname", url],
                       input=data, check=True)
        return
    if not db_path:
        raise ValueError("db_path or database_url required")
    Path(db_path).write_bytes(data)


def export_pin_manifest(client: ipfs.IPFSClient) -> dict:
    if client.s.ipfs_provider == "mock":
        return {"cids": sorted(client._mock), "mock": {
            cid: base64.b64encode(data).decode() for cid, data in client._mock.items()}}
    cids: list[str] = []
    if client.s.cluster_api:
        import httpx
        r = httpx.get(f"{client.s.cluster_api.rstrip('/')}/pins", timeout=client.s.ipfs_timeout)
        r.raise_for_status()
        cids = sorted({p.get("cid", p.get("pin", {}).get("cid")) for p in r.json()} - {None})
    elif client.s.ipfs_provider == "kubo":
        import httpx
        r = httpx.post(f"{client.s.kubo_api}/api/v0/pin/ls", params={"type": "recursive"},
                       timeout=client.s.ipfs_timeout)
        r.raise_for_status()
        cids = sorted(r.json().get("Keys", {}).keys())
    return {"cids": cids}


def restore_pin_manifest(client: ipfs.IPFSClient, manifest: dict) -> list[str]:
    restored = []
    if client.s.ipfs_provider == "mock":
        for cid, b64 in (manifest.get("mock") or {}).items():
            client.add(base64.b64decode(b64))
            restored.append(cid)
        return restored
    for cid in manifest.get("cids", []):
        try:
            data = client.cat(cid)
            client.add(data)
            restored.append(cid)
        except Exception:
            pass
    return restored


def create_backup(out_path: str, passphrase: str, database_url: str = "",
                  db_path: str = "", settings=None, client: ipfs.IPFSClient | None = None) -> dict:
    settings = settings or load_settings()
    settings = type(settings)(**{**settings.__dict__, "db_path": db_path or settings.db_path,
                                 "database_url": database_url or settings.database_url})
    if client is None:
        ipfs.configure(settings)
        client = ipfs._client
    payload = {
        "database": base64.b64encode(dump_database(database_url, db_path or settings.db_path)).decode(),
        "pins": export_pin_manifest(client),
    }
    blob = encrypt_backup(payload, passphrase)
    Path(out_path).write_bytes(blob)
    return {"out": out_path, "bytes": len(blob), "pins": len(payload["pins"]["cids"])}


def restore_backup(in_path: str, passphrase: str, database_url: str = "",
                   db_path: str = "", settings=None, client: ipfs.IPFSClient | None = None) -> dict:
    settings = settings or load_settings()
    settings = type(settings)(**{**settings.__dict__, "db_path": db_path or settings.db_path,
                                 "database_url": database_url or settings.database_url})
    if client is None:
        ipfs.configure(settings)
        client = ipfs._client
    payload = decrypt_backup(Path(in_path).read_bytes(), passphrase)
    restore_database(base64.b64decode(payload["database"]), database_url, db_path or settings.db_path)
    restored = restore_pin_manifest(client, payload["pins"])
    return {"database": "restored", "pins_restored": len(restored)}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Q-Mail encrypted backup/restore")
    ap.add_argument("command", choices=["create", "restore"])
    ap.add_argument("--in", dest="inp", default="")
    ap.add_argument("--out", default="")
    ap.add_argument("--passphrase", default="", help="prefer --passphrase-file or QMAIL_BACKUP_PASSPHRASE")
    ap.add_argument("--passphrase-file", default="")
    args = ap.parse_args(argv)
    if args.passphrase_file:
        passphrase = Path(args.passphrase_file).read_text().strip()
    else:
        passphrase = args.passphrase or os.environ.get("QMAIL_BACKUP_PASSPHRASE", "")
    if not passphrase:
        ap.error("provide --passphrase-file, --passphrase or QMAIL_BACKUP_PASSPHRASE")
    s = load_settings()
    if args.command == "create":
        print(json.dumps(create_backup(args.out, passphrase, s.database_url, s.db_path, s)))
    else:
        print(json.dumps(restore_backup(args.inp, passphrase, s.database_url, s.db_path, s)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
