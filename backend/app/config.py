"""Settings, read from environment variables (see .env.example)."""
import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    db_path: str
    session_ttl: int = 43200             # seconds from login, not extended by use
    domain: str = "localhost:8000"       # the part after @ in addresses on this server
    web_dir: str = ""                    # built frontend to serve
    mailbox_quota: int = 50_000_000      # bytes of ciphertext per user
    # --- IPFS ---
    ipfs_provider: str = "local"         # local | pinata | kubo | mock
    pinata_jwt: str = ""
    kubo_api: str = "http://127.0.0.1:5001"
    ipfs_gateways: tuple[str, ...] = ("https://ipfs.io/ipfs", "https://dweb.link/ipfs")
    ipfs_timeout: float = 15.0
    ipfs_cache: str = ""                 # on-disk copy of pinned content; "" = next to the DB


def load_settings() -> Settings:
    here = os.path.dirname(os.path.dirname(__file__))
    return Settings(
        db_path=os.environ.get("QMAIL_DB_PATH", os.path.join(here, "qmail.db")),
        session_ttl=int(os.environ.get("QMAIL_SESSION_TTL", "43200")),
        domain=os.environ.get("QMAIL_DOMAIN", "localhost:8000").strip().lower(),
        web_dir=os.environ.get("QMAIL_WEB_DIR", os.path.join(os.path.dirname(here), "frontend", "dist")),
        mailbox_quota=int(os.environ.get("QMAIL_MAILBOX_QUOTA", "50000000")),
        ipfs_provider=os.environ.get("QMAIL_IPFS_PROVIDER", "local").lower(),
        pinata_jwt=os.environ.get("QMAIL_PINATA_JWT", ""),
        kubo_api=os.environ.get("QMAIL_KUBO_API", "http://127.0.0.1:5001"),
        ipfs_gateways=tuple(g.strip() for g in os.environ.get(
            "QMAIL_IPFS_GATEWAYS", "https://ipfs.io/ipfs,https://dweb.link/ipfs"
        ).split(",") if g.strip()),
        ipfs_timeout=float(os.environ.get("QMAIL_IPFS_TIMEOUT", "15")),
    )