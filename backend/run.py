"""One-command local start for Q-Mail.

Starts local Kubo (IPFS) if it isn't already running, then starts the backend
using the settings from backend/.env.

Usage (from the backend folder):
    .\\.venv\\Scripts\\python.exe run.py
or double-click start-qmail.bat.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request

BACKEND_DIR = os.path.dirname(os.path.abspath(__file__))
os.chdir(BACKEND_DIR)

# When launched with pythonw.exe (no console window), stdout/stderr are None.
# Redirect them to a log file so uvicorn's logging works and crashes are visible.
if sys.stdout is None or sys.stderr is None:
    _log = open(os.path.join(BACKEND_DIR, "qmail.log"), "a", buffering=1, encoding="utf-8")
    if sys.stdout is None:
        sys.stdout = _log
    if sys.stderr is None:
        sys.stderr = _log

HOST = os.environ.get("QMAIL_HOST", "127.0.0.1")
PORT = int(os.environ.get("QMAIL_PORT", "8000"))
KUBO_API = os.environ.get("QMAIL_KUBO_API", "http://127.0.0.1:5001").split(",")[0].strip()
KUBO_CANDIDATES = (
    os.environ.get("KUBO_EXE", ""),
    r"C:\Users\dhili\kubo\ipfs.exe",
    shutil.which("ipfs") or "",
)


def kubo_up() -> bool:
    """Kubo answers even a 403 to /api/v0/id when the daemon is running."""
    req = urllib.request.Request(KUBO_API.rstrip("/") + "/api/v0/id", method="POST")
    try:
        with urllib.request.urlopen(req, timeout=1.5):
            return True
    except urllib.error.HTTPError:
        return True
    except Exception:
        return False


def start_kubo() -> None:
    if kubo_up():
        print(f"Kubo/IPFS already running at {KUBO_API}")
        return
    exe = next((c for c in KUBO_CANDIDATES if c and os.path.isfile(c)), None)
    if not exe:
        print("WARNING: Kubo (ipfs.exe) not found; start it manually.", file=sys.stderr)
        return
    print(f"Starting Kubo/IPFS: {exe}")
    if os.name == "nt":
        flags = (getattr(subprocess, "DETACHED_PROCESS", 0)
                 | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))
        subprocess.Popen([exe, "daemon", "--offline"], stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, creationflags=flags)
    else:
        subprocess.Popen([exe, "daemon", "--offline"], stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True)
    for _ in range(40):
        time.sleep(0.5)
        if kubo_up():
            print("Kubo/IPFS ready.")
            return
    print("WARNING: Kubo did not respond yet; Q-Mail may fail until it is ready.", file=sys.stderr)


def open_when_ready(url: str) -> None:
    """Open the browser once the backend is accepting connections."""
    import threading
    import webbrowser

    def wait_and_open() -> None:
        probe = f"http://127.0.0.1:{PORT}/api/info"
        for _ in range(60):
            try:
                with urllib.request.urlopen(probe, timeout=1.5):
                    break
            except Exception:
                time.sleep(0.5)
        webbrowser.open(url)

    threading.Thread(target=wait_and_open, daemon=True).start()


if __name__ == "__main__":
    start_kubo()
    import uvicorn

    env_file = os.path.join(BACKEND_DIR, ".env")
    print(f"Starting Q-Mail at http://{HOST}:{PORT}")
    if "--open" in sys.argv:
        # Read QMAIL_DOMAIN from .env if present, otherwise use localhost:PORT.
        domain = ""
        if os.path.isfile(env_file):
            with open(env_file, encoding="utf-8") as f:
                for line in f:
                    if line.strip().startswith("QMAIL_DOMAIN="):
                        domain = line.split("=", 1)[1].strip()
        open_when_ready(f"https://{domain}" if domain else f"http://{HOST}:{PORT}")
    uvicorn.run(
        "app.main:app",
        host=HOST,
        port=PORT,
        env_file=env_file if os.path.isfile(env_file) else None,
    )
