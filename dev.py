#!/usr/bin/env python
"""Run the FIG backend and the Next.js frontend together.

    python dev.py            # dev mode, hot reload
    python dev.py --prod     # serve the production build
    python dev.py --db data/intel.db

The frontend proxies /api to the backend (see web/next.config.ts), so the
browser sees a single origin and the client needs no knowledge of where the
API lives.
"""
from __future__ import annotations

import argparse
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).parent
WEB = ROOT / "web"


def main() -> int:
    ap = argparse.ArgumentParser(description="run FIG backend and frontend")
    ap.add_argument("--db", default=str(ROOT / "data" / "fig.db"))
    ap.add_argument("--api-port", type=int, default=8642)
    ap.add_argument("--web-port", type=int, default=3000)
    ap.add_argument("--prod", action="store_true",
                    help="serve the production build instead of dev mode")
    args = ap.parse_args()

    npm = shutil.which("npm") or shutil.which("npm.cmd")
    if npm is None:
        print("npm not found on PATH", file=sys.stderr)
        return 2
    if not (WEB / "node_modules").exists():
        print("frontend dependencies missing; run:  cd web && npm install",
              file=sys.stderr)
        return 2
    if args.prod and not (WEB / ".next").exists():
        print("no production build; run:  cd web && npm run build", file=sys.stderr)
        return 2

    env = os.environ.copy()
    env["FIG_API_URL"] = f"http://127.0.0.1:{args.api_port}"

    procs: list[subprocess.Popen] = []
    try:
        procs.append(
            subprocess.Popen(
                [sys.executable, "-m", "fig.cli", "--db", args.db,
                 "serve", "--port", str(args.api_port)],
                cwd=ROOT,
            )
        )
        time.sleep(2)
        procs.append(
            subprocess.Popen(
                [npm, "run", "start" if args.prod else "dev",
                 "--", "--port", str(args.web_port)],
                cwd=WEB, env=env, shell=False,
            )
        )
        print(f"\n  backend   http://127.0.0.1:{args.api_port}")
        print(f"  workbench http://127.0.0.1:{args.web_port}")
        print("\n  Ctrl+C to stop both.\n")

        while True:
            for p in procs:
                if p.poll() is not None:
                    print(f"\nprocess exited with {p.returncode}; shutting down")
                    return p.returncode or 0
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("\nstopping")
        return 0
    finally:
        for p in procs:
            if p.poll() is None:
                try:
                    p.send_signal(signal.SIGTERM)
                    p.wait(timeout=6)
                except Exception:
                    p.kill()


if __name__ == "__main__":
    raise SystemExit(main())
