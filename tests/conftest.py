"""Shared test configuration.

Rate limiting is switched off for the suite as a whole. The limits are counted
per address, and every request a test makes appears to come from the same one,
so a suite that registers forty wallets would exhaust a credential allowance
sized for a human being and start failing for a reason unrelated to what it was
checking.

Switching it off here rather than in each test keeps that decision in one
visible place. The limiter is exercised deliberately in `test_security.py`,
which turns it back on for the assertions that need it -- so the protection is
still tested, just not by accident in every other file.
"""
from __future__ import annotations

import os

import pytest

os.environ.setdefault("FIG_RATE_LIMIT_ENABLED", "0")


@pytest.fixture(autouse=True)
def _no_rate_limits(monkeypatch):
    monkeypatch.setenv("FIG_RATE_LIMIT_ENABLED", "0")
    from fig.api import security

    security.reset_limiters()
    yield
    security.reset_limiters()
