"""Settings, read from environment variables (see .env.example)."""
from __future__ import annotations

import os
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit


class ConfigError(RuntimeError):
    """Raised when the server is started with unsafe production settings."""


DEFAULT_SERVER_SECRET = "dev-insecure-secret-change-me"
DEFAULT_CLUSTER_SECRET = "0" * 64
INSECURE_SECRETS = {
    "",
    DEFAULT_SERVER_SECRET,
    DEFAULT_CLUSTER_SECRET,
    "change-me-to-a-long-random-string",
    "change-me",
    "changeme",
    "secret",
    "test-secret",
    "e2e-secret",
}
INSECURE_DB_PASSWORDS = {
    "",
    "qmail",
    "postgres",
    "password",
    "change-me",
    "changeme",
    "change-me-to-a-long-random-string",
}


@dataclass(frozen=True)
class Settings:
    # Kept as the first positional field for backwards compatibility with tests.
    # When database_url is empty an async SQLite database is opened at db_path
    # (convenient for tests); production sets QMAIL_DATABASE_URL to PostgreSQL.
    db_path: str = "qmail.db"
    database_url: str = ""
    redis_url: str = ""                  # empty = in-process limiter (tests/dev only)
    session_ttl: int = 43200             # seconds from login, not extended by use
    domain: str = "localhost:8000"       # the part after @ in addresses on this server
    web_dir: str = ""                    # built frontend to serve
    mailbox_quota: int = 50_000_000      # bytes of ciphertext per user (inbox)
    requests_quota: int = 10_000_000     # bytes for the Requests folder
    sent_quota: int = 20_000_000         # bytes for the Sent folder
    server_secret: str = DEFAULT_SERVER_SECRET
    environment: str = "development"     # explicit "development" or "production"
    cluster_secret: str = ""             # shared IPFS Cluster secret (production: required)
    # --- IPFS (required; there is no local-disk provider) ---
    ipfs_provider: str = "kubo"          # kubo | pinata | mock (tests only)
    pinata_jwt: str = ""
    kubo_api: str = "http://127.0.0.1:5001"  # comma-separated Kubo APIs for failover
    cluster_api: str = ""                # IPFS Cluster REST API, e.g. http://cluster:9094
    ipfs_replicas: int = 3               # replication factor requested from IPFS Cluster
    ipfs_gateways: tuple[str, ...] = ("https://ipfs.io/ipfs", "https://dweb.link/ipfs")
    ipfs_timeout: float = 15.0
    ipfs_cache: str = ""                 # on-disk cache; removed on unpin
    # --- abuse protection ---
    pow_difficulty: int = 16             # leading zero bits required on deliver/upload PoW
    pow_ttl: int = 900                   # seconds a PoW solution stays valid
    max_envelope_bytes: int = 180_000    # one chunk; larger messages use chunks
    max_chunks: int = 256                # message body + attachment chunk references
    max_blob_bytes: int = 200_000        # per encrypted upload chunk
    max_message_bytes: int = 5_000_000   # clear client/server message limit
    max_attachment_bytes: int = 10_000_000
    # --- anonymous upload controls ---
    upload_ticket_ttl: int = 300         # seconds a signed upload ticket stays valid
    max_upload_bytes_per_ip: int = 25_000_000  # bytes per IP per upload window
    upload_ip_window: int = 86_400       # seconds
    max_total_blob_bytes: int = 1_000_000_000  # total stored blob bytes
    blob_gc_interval: int = 3600         # seconds between unreferenced-blob sweeps
    blob_ttl: int = 86_400               # minimum age before an unreferenced blob is swept
    # --- delivery and lookup rate limits ---
    deliver_ip_limit: int = 60
    deliver_ip_window: int = 600
    deliver_sender_limit: int = 30
    deliver_sender_window: int = 600
    deliver_to_limit: int = 120
    deliver_to_window: int = 600
    lookup_limit: int = 20
    lookup_window: int = 900
    # --- proxy ---
    proxy_max_bytes: int = 65_536
    proxy_allow_private: bool = False    # tests only
    # --- Web3 registry / server authorisation ---
    registry_contract: str = ""
    registry_chain_id: int = 11155111
    registry_signer_key: str = ""        # Ethereum private key of this server
    # --- startup ---
    auto_create_schema: bool = True      # production uses `alembic upgrade head`
    allow_legacy_tests: bool = True

    def validate(self) -> None:
        env = (self.environment or "").strip().lower()
        if env not in ("development", "production"):
            raise ConfigError(
                f"QMAIL_ENV must be 'development' or 'production', got {self.environment!r}")
        if env != "production":
            return

        secret = (self.server_secret or "").strip()
        if (secret.lower() in INSECURE_SECRETS or "replace" in secret.lower()
                or len(secret) < 32):
            raise ConfigError(
                "Refusing to start in production with a missing or default "
                "QMAIL_SERVER_SECRET (use at least 32 random characters)")

        database_url = (self.database_url or "").strip()
        if not database_url:
            raise ConfigError(
                "Refusing to start in production without QMAIL_DATABASE_URL "
                "and a non-default database password")
        parsed = None
        try:
            parsed = urlsplit(database_url)
            password = unquote(parsed.password or "")
        except Exception:
            password = ""
        if (parsed is None or not parsed.scheme.startswith("postgresql")
                or parsed.username is None
                or password.lower() in INSECURE_DB_PASSWORDS
                or "change-me" in password.lower() or "replace" in password.lower()):
            raise ConfigError(
                "Refusing to start in production with a missing or default "
                "database password in QMAIL_DATABASE_URL")

        cluster_secret = (self.cluster_secret or "").strip()
        if (cluster_secret.lower() in INSECURE_SECRETS
                or "replace" in cluster_secret.lower()
                or set(cluster_secret) == {"0"} or len(cluster_secret) < 32):
            raise ConfigError(
                "Refusing to start in production with a missing or default "
                "QMAIL_CLUSTER_SECRET / CLUSTER_SECRET (use at least 32 random characters)")


def load_settings() -> Settings:
    here = os.path.dirname(os.path.dirname(__file__))
    db_path = os.environ.get("QMAIL_DB_PATH", os.path.join(here, "qmail.db"))
    settings = Settings(
        db_path=db_path,
        database_url=os.environ.get("QMAIL_DATABASE_URL", ""),
        redis_url=os.environ.get("QMAIL_REDIS_URL", ""),
        session_ttl=int(os.environ.get("QMAIL_SESSION_TTL", "43200")),
        domain=os.environ.get("QMAIL_DOMAIN", "localhost:8000").strip().lower(),
        web_dir=os.environ.get("QMAIL_WEB_DIR", os.path.join(os.path.dirname(here), "frontend", "dist")),
        mailbox_quota=int(os.environ.get("QMAIL_MAILBOX_QUOTA", "50000000")),
        requests_quota=int(os.environ.get("QMAIL_REQUESTS_QUOTA", "10000000")),
        sent_quota=int(os.environ.get("QMAIL_SENT_QUOTA", "20000000")),
        server_secret=os.environ.get("QMAIL_SERVER_SECRET", DEFAULT_SERVER_SECRET),
        # Secure default: production unless development is explicitly selected.
        environment=os.environ.get("QMAIL_ENV", "production").strip().lower(),
        cluster_secret=os.environ.get(
            "QMAIL_CLUSTER_SECRET", os.environ.get("CLUSTER_SECRET", "")),
        ipfs_provider=os.environ.get("QMAIL_IPFS_PROVIDER", "kubo").lower(),
        pinata_jwt=os.environ.get("QMAIL_PINATA_JWT", ""),
        kubo_api=os.environ.get("QMAIL_KUBO_API", "http://127.0.0.1:5001"),
        cluster_api=os.environ.get("QMAIL_CLUSTER_API", ""),
        ipfs_replicas=int(os.environ.get("QMAIL_IPFS_REPLICAS", "3")),
        ipfs_gateways=tuple(g.strip() for g in os.environ.get(
            "QMAIL_IPFS_GATEWAYS", "https://ipfs.io/ipfs,https://dweb.link/ipfs"
        ).split(",") if g.strip()),
        ipfs_timeout=float(os.environ.get("QMAIL_IPFS_TIMEOUT", "15")),
        ipfs_cache=os.environ.get("QMAIL_IPFS_CACHE", ""),
        pow_difficulty=int(os.environ.get("QMAIL_POW_DIFFICULTY", "16")),
        pow_ttl=int(os.environ.get("QMAIL_POW_TTL", "900")),
        max_envelope_bytes=int(os.environ.get("QMAIL_MAX_ENVELOPE_BYTES", "180000")),
        max_chunks=int(os.environ.get("QMAIL_MAX_CHUNKS", "256")),
        max_blob_bytes=int(os.environ.get("QMAIL_MAX_BLOB_BYTES", "200000")),
        max_message_bytes=int(os.environ.get("QMAIL_MAX_MESSAGE_BYTES", "5000000")),
        max_attachment_bytes=int(os.environ.get("QMAIL_MAX_ATTACHMENT_BYTES", "10000000")),
        upload_ticket_ttl=int(os.environ.get("QMAIL_UPLOAD_TICKET_TTL", "300")),
        max_upload_bytes_per_ip=int(os.environ.get("QMAIL_MAX_UPLOAD_BYTES_PER_IP", "25000000")),
        upload_ip_window=int(os.environ.get("QMAIL_UPLOAD_IP_WINDOW", "86400")),
        max_total_blob_bytes=int(os.environ.get("QMAIL_MAX_TOTAL_BLOB_BYTES", "1000000000")),
        blob_gc_interval=int(os.environ.get("QMAIL_BLOB_GC_INTERVAL", "3600")),
        blob_ttl=int(os.environ.get("QMAIL_BLOB_TTL", "86400")),
        deliver_ip_limit=int(os.environ.get("QMAIL_DELIVER_IP_LIMIT", "60")),
        deliver_ip_window=int(os.environ.get("QMAIL_DELIVER_IP_WINDOW", "600")),
        deliver_sender_limit=int(os.environ.get("QMAIL_DELIVER_SENDER_LIMIT", "30")),
        deliver_sender_window=int(os.environ.get("QMAIL_DELIVER_SENDER_WINDOW", "600")),
        deliver_to_limit=int(os.environ.get("QMAIL_DELIVER_TO_LIMIT", "120")),
        deliver_to_window=int(os.environ.get("QMAIL_DELIVER_TO_WINDOW", "600")),
        lookup_limit=int(os.environ.get("QMAIL_LOOKUP_LIMIT", "20")),
        lookup_window=int(os.environ.get("QMAIL_LOOKUP_WINDOW", "900")),
        proxy_max_bytes=int(os.environ.get("QMAIL_PROXY_MAX_BYTES", "65536")),
        proxy_allow_private=os.environ.get("QMAIL_PROXY_ALLOW_PRIVATE", "0") == "1",
        registry_contract=os.environ.get("QMAIL_REGISTRY_CONTRACT", ""),
        registry_chain_id=int(os.environ.get("QMAIL_REGISTRY_CHAIN_ID", "11155111")),
        registry_signer_key=os.environ.get("QMAIL_REGISTRY_SIGNER_KEY", ""),
        auto_create_schema=os.environ.get("QMAIL_AUTO_CREATE_SCHEMA", "1") == "1",
    )
    settings.validate()
    return settings
