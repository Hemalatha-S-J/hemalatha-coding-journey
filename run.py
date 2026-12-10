"""Unified launcher for IntraSocial REST API and Streamlit LAN interface."""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import httpx

from intrasocial.config import API_HOST, API_PORT, UI_HOST, UI_PORT, get_lan_ip
from intrasocial.database import init_db


def _wait_for_api(url: str, timeout: float = 15.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            resp = httpx.get(url, timeout=1.0)
            if resp.status_code == 200:
                return True
        except Exception:
            pass
        time.sleep(0.3)
    return False


def main() -> int:
    root_dir = Path(__file__).resolve().parent
    init_db()

    lan_ip = get_lan_ip()
    env = os.environ.copy()
    env.setdefault("INTRASOCIAL_API_URL", f"http://127.0.0.1:{API_PORT}")

    api_cmd = [
        sys.executable,
        "-m",
        "uvicorn",
        "intrasocial.api.main:app",
        "--host",
        API_HOST,
        "--port",
        str(API_PORT),
    ]
    ui_cmd = [
        sys.executable,
        "-m",
        "streamlit",
        "run",
        str(root_dir / "intrasocial" / "ui" / "app.py"),
        "--server.address",
        UI_HOST,
        "--server.port",
        str(UI_PORT),
        "--server.headless",
        "true",
        "--browser.gatherUsageStats",
        "false",
    ]

    print("Starting IntraSocial REST API...")
    api_proc = subprocess.Popen(api_cmd, cwd=str(root_dir), env=env)

    if not _wait_for_api(f"http://127.0.0.1:{API_PORT}/api/health", timeout=20.0):
        print("ERROR: IntraSocial REST API failed to start in time.")
        api_proc.terminate()
        return 1

    print("Starting IntraSocial Streamlit Web UI...")
    ui_proc = subprocess.Popen(ui_cmd, cwd=str(root_dir), env=env)

    print("\n" + "=" * 64)
    print("IntraSocial LAN Platform is running")
    print(f"  Local Web UI   : http://localhost:{UI_PORT}")
    print(f"  LAN Web UI     : http://{lan_ip}:{UI_PORT}")
    print(f"  REST API Docs  : http://{lan_ip}:{API_PORT}/docs")
    print("Press Ctrl+C to stop both services.")
    print("=" * 64 + "\n")

    def _shutdown(*_args: object) -> None:
        print("\nShutting down IntraSocial...")
        for proc in (ui_proc, api_proc):
            if proc.poll() is None:
                proc.terminate()

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    try:
        while True:
            if api_proc.poll() is not None:
                print("REST API process exited unexpectedly.")
                _shutdown()
                return api_proc.returncode or 1
            if ui_proc.poll() is not None:
                print("Streamlit UI process exited.")
                _shutdown()
                return ui_proc.returncode or 0
            time.sleep(0.5)
    except KeyboardInterrupt:
        _shutdown()
        for proc in (ui_proc, api_proc):
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
