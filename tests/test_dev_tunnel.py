"""`dev.py --tunnel`: publishing FigPay through a Cloudflare quick tunnel.

Two pieces of the launcher are logic rather than plumbing, and are pinned here:
reading the public address out of cloudflared's log, and refusing to start --
rather than silently starting without the tunnel -- when cloudflared is not
installed.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("dev", ROOT / "dev.py")
dev = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dev)                      # type: ignore[union-attr]


def test_public_url_is_read_from_cloudflared_output():
    line = ("2026-09-30T10:00:00Z INF |  https://quiet-river-lamp-owl.trycloudflare.com"
            "                     |")
    assert dev.tunnel_url(line) == "https://quiet-river-lamp-owl.trycloudflare.com"


def test_other_log_lines_are_not_mistaken_for_the_url():
    assert dev.tunnel_url("INF Requesting new quick Tunnel on trycloudflare.com...") is None
    assert dev.tunnel_url("INF +----------------------------+") is None


def test_missing_cloudflared_refuses_to_start(monkeypatch, capsys):
    monkeypatch.setattr(dev, "find_cloudflared", lambda: None)
    monkeypatch.setattr(dev.sys, "argv", ["dev.py", "--tunnel"])
    assert dev.main() == 2
    err = capsys.readouterr().err
    assert "cloudflared" in err and "winget install" in err


@pytest.mark.parametrize("key,expected", [("", True), ("abc123", False)])
def test_vpn_detection_warning_depends_on_the_ipqs_key(monkeypatch, key, expected):
    monkeypatch.setenv("IPQUALITYSCORE_API_KEY", key)
    assert (dev.vpn_warning() is not None) is expected
