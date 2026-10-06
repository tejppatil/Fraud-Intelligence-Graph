"""Where a request came from, and which headers are allowed to say so.

Once FigPay is reachable from the internet, the client address is the input
the access policy blocks on. A header any caller can set is therefore a way
round the policy: a phone on a VPN sends `X-Forwarded-For: <an Indian
address>` and is judged as if it were at home. These tests pin which sources
are believed, and from whom.
"""
from __future__ import annotations

import pytest

pytest.importorskip("fastapi")
from fastapi import FastAPI, Request  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from fig.api import origin  # noqa: E402

PUBLIC_PEER = ("203.0.113.9", 50000)
LOOPBACK_PEER = ("127.0.0.1", 50000)

app = FastAPI()


@app.get("/who")
def who(request: Request):
    seen = origin.resolve(
        request,
        demo_ip=request.headers.get("x-demo-origin-ip"),
        demo_country=request.headers.get("x-demo-origin-country"),
    )
    return seen.as_dict()


def ask(peer, headers, monkeypatch, proxy="none", demo=False):
    monkeypatch.setenv("FIG_TRUSTED_PROXY", proxy)
    monkeypatch.setenv("FIG_DEMO_MODE", "1" if demo else "0")
    with TestClient(app, client=peer) as c:
        return c.get("/who", headers=headers).json()


def test_forwarded_for_is_never_believed(monkeypatch):
    got = ask(PUBLIC_PEER, {"X-Forwarded-For": "49.36.0.1"}, monkeypatch)
    assert got["address"] == "203.0.113.9"


def test_cloudflare_headers_ignored_when_no_proxy_is_trusted(monkeypatch):
    got = ask(LOOPBACK_PEER, {"CF-Connecting-IP": "49.36.0.1",
                              "CF-IPCountry": "IN"}, monkeypatch)
    assert got["address"] == "127.0.0.1"
    assert got["country"] is None


def test_cloudflare_headers_ignored_from_a_public_peer(monkeypatch):
    # Somebody reaching the port directly, not through the local tunnel.
    got = ask(PUBLIC_PEER, {"CF-Connecting-IP": "49.36.0.1",
                            "CF-IPCountry": "IN"}, monkeypatch,
              proxy="cloudflare")
    assert got["address"] == "203.0.113.9"
    assert got["country"] is None


def test_cloudflare_headers_believed_from_the_local_tunnel(monkeypatch):
    got = ask(LOOPBACK_PEER, {"CF-Connecting-IP": "49.36.0.1",
                              "CF-IPCountry": "in"}, monkeypatch,
              proxy="cloudflare")
    assert got["address"] == "49.36.0.1"
    assert got["country"] == "IN"
    assert got["country_source"] == "cloudflare"
    assert got["origin"] == "OBSERVED"


def test_cloudflare_tor_marker(monkeypatch):
    got = ask(LOOPBACK_PEER, {"CF-Connecting-IP": "185.220.101.1",
                              "CF-IPCountry": "T1"}, monkeypatch,
              proxy="cloudflare")
    assert got["tor"] is True
    assert got["country"] is None


def test_cloudflare_unknown_country_marker(monkeypatch):
    got = ask(LOOPBACK_PEER, {"CF-Connecting-IP": "49.36.0.1",
                              "CF-IPCountry": "XX"}, monkeypatch,
              proxy="cloudflare")
    assert got["country"] is None
    assert got["tor"] is False


def test_demo_headers_ignored_outside_demo_mode(monkeypatch):
    got = ask(PUBLIC_PEER, {"X-Demo-Origin-IP": "8.8.8.8",
                            "X-Demo-Origin-Country": "US"}, monkeypatch)
    assert got["address"] == "203.0.113.9"
    assert got["country"] is None
    assert got["origin"] == "OBSERVED"


def test_demo_headers_honoured_and_stamped_in_demo_mode(monkeypatch):
    got = ask(PUBLIC_PEER, {"X-Demo-Origin-IP": "8.8.8.8",
                            "X-Demo-Origin-Country": "us"}, monkeypatch,
              demo=True)
    assert got["address"] == "8.8.8.8"
    assert got["country"] == "US"
    assert got["country_source"] == "simulated"
    assert got["origin"] == "SIMULATED"


# ------------------------------------------------------------ integration
DEVICE = {"fingerprint": "fp-origin-test-handset", "os": "Android 14",
          "model_class": "handset", "app_version": "1.0.0"}


@pytest.fixture()
def live_db(tmp_path):
    from fig.api import server
    from fig.db.store import Store

    db = tmp_path / "origin.db"
    store = Store(db)
    store.reset()
    store.close()
    server.configure(str(db))
    return str(db)


def _register(peer, headers, phone):
    from fig.api import server

    with TestClient(server.app, client=peer) as c:
        r = c.post("/api/live/register", headers=headers, json={
            "phone": phone, "display_name": "Origin", "pin": "1234",
            "device": DEVICE,
        })
        assert r.status_code == 200, r.text
        return r.json()


def _ip_row(db, account_id):
    from fig.db.store import Store

    s = Store(db)
    row = s.one(
        "SELECT i.ip_address, i.geo_country, i.network_type FROM sessions x "
        "JOIN ip_addresses i ON i.ip_id = x.ip_id WHERE x.account_id=? "
        "ORDER BY x.started_epoch DESC LIMIT 1", (account_id,))
    s.close()
    return dict(row)


def test_registration_through_tunnel_records_cloudflare_country(live_db, monkeypatch):
    monkeypatch.setenv("FIG_TRUSTED_PROXY", "cloudflare")
    monkeypatch.setenv("FIG_DEMO_MODE", "0")
    who = _register(LOOPBACK_PEER, {"CF-Connecting-IP": "49.36.10.20",
                                    "CF-IPCountry": "IN"}, "9811100001")
    row = _ip_row(live_db, who["account_id"])
    assert row["ip_address"] == "49.36.10.20"
    assert row["geo_country"] == "IN"


def test_forged_forwarding_header_never_reaches_the_record(live_db, monkeypatch):
    monkeypatch.setenv("FIG_TRUSTED_PROXY", "none")
    monkeypatch.setenv("FIG_DEMO_MODE", "0")
    who = _register(PUBLIC_PEER, {"X-Forwarded-For": "49.36.10.20"}, "9811100002")
    assert _ip_row(live_db, who["account_id"])["ip_address"] == "203.0.113.9"


def test_tor_through_tunnel_is_recorded_as_tor(live_db, monkeypatch):
    monkeypatch.setenv("FIG_TRUSTED_PROXY", "cloudflare")
    monkeypatch.setenv("FIG_DEMO_MODE", "0")
    who = _register(LOOPBACK_PEER, {"CF-Connecting-IP": "185.220.101.7",
                                    "CF-IPCountry": "T1"}, "9811100003")
    assert _ip_row(live_db, who["account_id"])["network_type"] == "tor"
