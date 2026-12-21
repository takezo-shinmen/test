"""Settings, read from environment variables (see .env.example)."""
import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    db_path: str
    allowed_origins: list[str]
    session_ttl: int  # seconds, sliding
    # --- IPFS ---
    ipfs_provider: str = "kubo"          # kubo (real IPFS node) | pinata | local (non-decentralised dev) | mock
    pinata_jwt: str = ""
    kubo_api: str = "http://127.0.0.1:5001"
    ipfs_gateways: tuple[str, ...] = ("https://ipfs.io/ipfs", "https://dweb.link/ipfs")
    ipfs_timeout: float = 15.0
    ipfs_cache: str = ""                 # on-disk copy of pinned content; "" = next to the DB


def load_settings() -> Settings:
    here = os.path.dirname(os.path.dirname(__file__))
    return Settings(
        db_path=os.environ.get("QMAIL_DB_PATH", os.path.join(here, "qmail.db")),
        allowed_origins=[
            o.strip()
            for o in os.environ.get("QMAIL_ALLOWED_ORIGINS", "http://localhost:5173").split(",")
            if o.strip()
        ],
        session_ttl=int(os.environ.get("QMAIL_SESSION_TTL", "1800")),
        ipfs_provider=os.environ.get("QMAIL_IPFS_PROVIDER", "kubo").lower(),
        pinata_jwt=os.environ.get("QMAIL_PINATA_JWT", ""),
        kubo_api=os.environ.get("QMAIL_KUBO_API", "http://127.0.0.1:5001"),
        ipfs_gateways=tuple(g.strip() for g in os.environ.get(
            "QMAIL_IPFS_GATEWAYS", "https://ipfs.io/ipfs,https://dweb.link/ipfs"
        ).split(",") if g.strip()),
        ipfs_timeout=float(os.environ.get("QMAIL_IPFS_TIMEOUT", "15")),
    )