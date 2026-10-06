"""Storage layer.

All relational access goes through :class:`Store`. The reference architecture
names PostgreSQL here; this build uses SQLite with the same DDL shape and the
same authoritative role, so swapping the driver is a change to this module only.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator, Sequence

from ..config import SETTINGS

SCHEMA_PATH = Path(__file__).with_name("schema.sql")
# The live acquisition layer is a separate file so that the canonical schema
# stays readable as one document. It is applied unconditionally: the tables are
# empty and harmless on a batch-only database, and their absence would make the
# API fail at request time rather than at init time.
LIVE_SCHEMA_PATH = Path(__file__).with_name("schema_live.sql")


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def epoch_to_iso(epoch: int) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def content_hash(payload: Any) -> str:
    """SHA-256 over a canonical JSON serialisation, for evidence integrity."""
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class Store:
    def __init__(self, path: Path | str | None = None) -> None:
        self.path = Path(path) if path else SETTINGS.db_path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._conn: sqlite3.Connection | None = None

    # ------------------------------------------------------------ connection
    @property
    def conn(self) -> sqlite3.Connection:
        if self._conn is None:
            conn = sqlite3.connect(self.path, timeout=30.0)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute("PRAGMA synchronous = NORMAL")
            conn.execute("PRAGMA cache_size = -64000")
            self._conn = conn
        return self._conn

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    def __enter__(self) -> "Store":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    @contextmanager
    def tx(self) -> Iterator[sqlite3.Connection]:
        """Transaction scope. Commits on success, rolls back on exception."""
        conn = self.conn
        try:
            yield conn
        except Exception:
            conn.rollback()
            raise
        else:
            conn.commit()

    # ---------------------------------------------------------------- schema
    def init_schema(self) -> None:
        with self.tx() as conn:
            conn.executescript(SCHEMA_PATH.read_text(encoding="utf-8"))
            conn.executescript(LIVE_SCHEMA_PATH.read_text(encoding="utf-8"))

    def reset(self) -> None:
        """Drop everything and recreate. Used by tests and by `cli init --force`."""
        self.close()
        for suffix in ("", "-wal", "-shm"):
            p = Path(str(self.path) + suffix)
            if p.exists():
                p.unlink()
        self.init_schema()

    # ----------------------------------------------------------------- query
    def query(self, sql: str, params: Sequence[Any] = ()) -> list[sqlite3.Row]:
        return self.conn.execute(sql, params).fetchall()

    def one(self, sql: str, params: Sequence[Any] = ()) -> sqlite3.Row | None:
        return self.conn.execute(sql, params).fetchone()

    def scalar(self, sql: str, params: Sequence[Any] = ()) -> Any:
        row = self.one(sql, params)
        return None if row is None else row[0]

    def execute(self, sql: str, params: Sequence[Any] = ()) -> sqlite3.Cursor:
        return self.conn.execute(sql, params)

    def executemany(self, sql: str, rows: Iterable[Sequence[Any]]) -> None:
        self.conn.executemany(sql, rows)

    def count(self, table: str) -> int:
        return int(self.scalar(f"SELECT COUNT(*) FROM {table}") or 0)

    # -------------------------------------------------------------- evidence
    def record_evidence(
        self,
        evidence_id: str,
        evidence_type: str,
        source_system: str,
        source_tier: int,
        reliability: float,
        observed_at: str,
        collector: str,
        content: Any,
        derivation: dict[str, Any] | None = None,
    ) -> str:
        """Append an evidence record. Evidence is never updated in place."""
        self.conn.execute(
            """INSERT OR IGNORE INTO evidence
               (evidence_id, evidence_type, source_system, source_tier,
                source_reliability, observed_at, collected_at, collector,
                content_hash, content_inline, derivation)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            (
                evidence_id,
                evidence_type,
                source_system,
                source_tier,
                reliability,
                observed_at,
                utc_now(),
                collector,
                content_hash(content),
                json.dumps(content, default=str)[:20000],
                json.dumps(derivation, default=str) if derivation else None,
            ),
        )
        return evidence_id

    # ----------------------------------------------------------------- audit
    def audit(
        self,
        actor_id: str,
        actor_role: str,
        action: str,
        subject_type: str | None = None,
        subject_id: str | None = None,
        reason_code: str | None = None,
        result: str = "ALLOWED",
        detail: dict[str, Any] | None = None,
    ) -> None:
        self.conn.execute(
            """INSERT INTO audit_log
               (ts, actor_id, actor_role, action, subject_type, subject_id,
                reason_code, result, detail)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            (
                utc_now(),
                actor_id,
                actor_role,
                action,
                subject_type,
                subject_id,
                reason_code,
                result,
                json.dumps(detail, default=str) if detail else None,
            ),
        )

    # ------------------------------------------------------------- summaries
    def summary(self) -> dict[str, int]:
        tables = [
            "accounts",
            "transactions",
            "sessions",
            "devices",
            "ip_addresses",
            "account_profiles",
            "rule_hits",
            "risk_scores",
            "alerts",
            "evidence",
            "ground_truth",
            "app_users",
            "txn_assessments",
        ]
        out: dict[str, int] = {}
        for t in tables:
            try:
                out[t] = self.count(t)
            except sqlite3.Error:
                out[t] = 0
        return out
