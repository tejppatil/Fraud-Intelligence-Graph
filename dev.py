#!/usr/bin/env python
"""Run the FIG backend and the Next.js workbench together.

    python dev.py                 # dev mode, hot reload
    python dev.py --prod          # serve the production build
    python dev.py --db data/live.db
    python dev.py --lan           # bind every interface, for phones
    python dev.py --lan --demo    # ... and honour the simulated-origin header
    python dev.py --tunnel        # publish FigPay on the internet via Cloudflare

The workbench proxies /api to the backend (see web/next.config.ts), so the
browser sees a single origin and the client needs no knowledge of where the
API lives.

The companion payment app needs no process of its own: it is static and is
served by the backend at /app, on the same origin as the API it calls. That is
what lets a phone on the same network use it with no CORS exception and no
second port.

`--tunnel` publishes the backend -- and so FigPay at /app -- through a
Cloudflare quick tunnel, so phones on mobile data can reach it from anywhere.
The workbench is never published; it stays on this machine. In tunnel mode the
backend trusts Cloudflare's client-address and country headers, but only on
connections from cloudflared itself, which runs here and connects over
loopback (see fig/api/origin.py).
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).parent
WEB = ROOT / "web"


def lan_address() -> str:
    """This machine's address on the local network.

    Opening a UDP socket to a routable address makes the OS choose the
    interface it would actually route through, which is the address a phone on
    the same network has to be given. No packet is sent.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("10.255.255.255", 1))
            return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"


_TUNNEL_URL = re.compile(r"https://[a-z0-9-]+\.trycloudflare\.com")

INSTALL_CLOUDFLARED = (
    "cloudflared is not installed, so the tunnel cannot start.\n"
    "  install it:  winget install --id Cloudflare.cloudflared\n"
    "  (or download it from https://developers.cloudflare.com/cloudflare-one/"
    "connections/connect-networks/downloads/)\n"
    "then open a new terminal and run  python dev.py --tunnel  again."
)


def tunnel_url(line: str) -> str | None:
    """The public https address in one line of cloudflared's log, if any."""
    m = _TUNNEL_URL.search(line)
    return m.group(0) if m else None


def find_cloudflared() -> str | None:
    """cloudflared on PATH, or where winget and the MSI put it."""
    found = shutil.which("cloudflared") or shutil.which("cloudflared.exe")
    if found:
        return found
    local = os.environ.get("LOCALAPPDATA", "")
    for candidate in (
        Path(local) / "Microsoft" / "WinGet" / "Links" / "cloudflared.exe",
        Path("C:/Program Files (x86)/cloudflared/cloudflared.exe"),
        Path("C:/Program Files/cloudflared/cloudflared.exe"),
    ):
        if candidate.exists():
            return str(candidate)
    return None


def _env_file_value(key: str) -> str:
    env_file = ROOT / ".env"
    if not env_file.exists():
        return ""
    for line in env_file.read_text(encoding="utf-8").splitlines():
        name, _, value = line.partition("=")
        if name.strip() == key:
            return value.strip()
    return ""


def vpn_warning() -> str | None:
    """Said at start-up when VPN detection is running on the bundled list only.

    The access policy blocks VPNs it can recognise. Without an IPQualityScore
    key that is a fixed list of known ranges, and a person starting the
    platform should hear that before a phone on an unlisted VPN pays through.
    """
    key = os.environ.get("IPQUALITYSCORE_API_KEY")
    if key is None:
        key = _env_file_value("IPQUALITYSCORE_API_KEY")
    if key.strip():
        return None
    return ("VPN detection is LIMITED: no IPQUALITYSCORE_API_KEY is set, so VPNs "
            "are recognised only from a bundled list of known ranges. Add a free "
            "key to .env for full detection.")


def _follow_tunnel(proc: subprocess.Popen) -> None:
    """Print the public FigPay address as soon as cloudflared announces it."""
    announced = False
    for raw in iter(proc.stdout.readline, ""):      # type: ignore[union-attr]
        url = tunnel_url(raw)
        if url and not announced:
            announced = True
            print(f"\n  FigPay on the internet:  {url}/app")
            print("  open that on each phone; the workbench stays on this machine\n")


def main() -> int:
    ap = argparse.ArgumentParser(description="run FIG backend and frontend")
    ap.add_argument("--db", default=str(ROOT / "data" / "fig.db"))
    ap.add_argument("--api-port", type=int, default=8642)
    ap.add_argument("--web-port", type=int, default=3000)
    ap.add_argument("--prod", action="store_true",
                    help="serve the production build instead of dev mode")
    ap.add_argument("--lan", action="store_true",
                    help="bind every interface so phones on this network can "
                         "reach the payment app")
    ap.add_argument("--demo", action="store_true",
                    help="honour the X-Demo-Origin-IP header; every assessment "
                         "built from one is stamped SIMULATED")
    ap.add_argument("--tunnel", action="store_true",
                    help="publish FigPay on the internet through a Cloudflare "
                         "quick tunnel")
    args = ap.parse_args()

    cloudflared = None
    if args.tunnel:
        cloudflared = find_cloudflared()
        if cloudflared is None:
            print(INSTALL_CLOUDFLARED, file=sys.stderr)
            return 2
    host = "0.0.0.0" if args.lan else "127.0.0.1"
    shown = lan_address() if args.lan else "127.0.0.1"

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
    if args.lan:
        env["FIG_LAN_HOST"] = shown
    if args.demo:
        env["FIG_DEMO_MODE"] = "1"
    if args.tunnel:
        env["FIG_TRUSTED_PROXY"] = "cloudflare"

    # The workbench requires a signed-in investigator, so a fresh database has
    # to be given one before anybody can open it. In demo mode that happens
    # here and the generated password is printed once.
    #
    # Generated, never fixed. A well-known username and password shipped "for
    # the demo" is how a demonstration system becomes a real incident, and it
    # would be a strange thing for this platform in particular to leave lying
    # around. The account is created once: a second run prints nothing and
    # changes nothing.
    demo_account = None
    try:
        from fig.api import investigators
        from fig.db.store import Store

        store = Store(args.db)
        store.init_schema()
        if args.demo:
            # The roster the sign-in page offers to fill in, plus the
            # single generated account for anyone who would rather not
            # use a documented demonstration credential.
            investigators.ensure_demo_roster(store)
            demo_account = investigators.ensure_demo_investigator(store)
        needs_account = investigators.bootstrap_needed(store)
        store.close()
    except Exception as exc:                      # pragma: no cover - startup aid
        print(f"could not check workbench accounts: {exc}", file=sys.stderr)
        needs_account = False

    procs: list[subprocess.Popen] = []
    try:
        procs.append(
            subprocess.Popen(
                [sys.executable, "-m", "fig.cli", "--db", args.db,
                 "serve", "--host", host, "--port", str(args.api_port)],
                cwd=ROOT, env=env,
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
        print(f"\n  backend   http://{shown}:{args.api_port}")
        print(f"  workbench http://{shown}:{args.web_port}")
        print(f"  payments  http://{shown}:{args.api_port}/app")
        if demo_account is not None:
            print(f"\n  demo sign-in  {demo_account['username']} / "
                  f"{demo_account['password']}   (shown once)")
        warning = vpn_warning()
        if warning:
            print(f"\n  ! {warning}")
        if cloudflared is not None:
            tunnel = subprocess.Popen(
                [cloudflared, "tunnel", "--no-autoupdate",
                 "--url", f"http://127.0.0.1:{args.api_port}"],
                cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, encoding="utf-8", errors="replace",
            )
            procs.append(tunnel)
            threading.Thread(target=_follow_tunnel, args=(tunnel,),
                             daemon=True).start()
            print("\n  starting the Cloudflare tunnel...")
        print("\n  Ctrl+C to stop.\n")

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
