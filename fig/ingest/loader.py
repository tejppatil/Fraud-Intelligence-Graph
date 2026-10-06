"""Ingestion: validation, normalisation, idempotent loading, batch lineage.

Every row that enters the platform is validated against a canonical schema.
Rows that fail are quarantined with a reason rather than silently dropped, and
every loaded row records the batch that produced it, so any downstream
conclusion can be traced back to the file and moment it entered the system.

Ingestion is idempotent on the natural key: re-running the same file changes
nothing.
"""
from __future__ import annotations

import csv
import hashlib
import json
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterator

from ..db.store import Store, epoch_to_iso, utc_now

VALID_CHANNELS = {"UPI", "IMPS", "NEFT", "RTGS", "CARD", "WALLET", "CASHOUT"}
VALID_TYPES = {"P2P", "P2M", "REFUND", "REVERSAL", "CASHOUT", "SALARY"}
VALID_STATUS = {"SUCCESS", "FAILED", "PENDING", "REVERSED"}


class RowError(ValueError):
    """A single row failed validation; it is quarantined, not fatal."""


@dataclass
class BatchResult:
    batch_id: str
    source: str
    rows_seen: int = 0
    rows_loaded: int = 0
    rows_rejected: int = 0
    rows_duplicate: int = 0
    rejects: list[tuple[int, str]] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "batch_id": self.batch_id,
            "source": self.source,
            "seen": self.rows_seen,
            "loaded": self.rows_loaded,
            "rejected": self.rows_rejected,
            "duplicate": self.rows_duplicate,
        }


def file_checksum(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# --------------------------------------------------------------- validators
def _req(row: dict, key: str) -> str:
    v = (row.get(key) or "").strip()
    if not v:
        raise RowError(f"missing required field '{key}'")
    return v


def _int(row: dict, key: str, required: bool = True, default: int = 0) -> int:
    raw = (row.get(key) or "").strip()
    if not raw:
        if required:
            raise RowError(f"missing required field '{key}'")
        return default
    try:
        return int(float(raw))
    except ValueError as exc:
        raise RowError(f"field '{key}' is not an integer: {raw!r}") from exc


def _float(row: dict, key: str, default: float = 0.0) -> float:
    raw = (row.get(key) or "").strip()
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError as exc:
        raise RowError(f"field '{key}' is not a number: {raw!r}") from exc


def validate_account(row: dict) -> tuple:
    aid = _req(row, "account_id")
    opened = _int(row, "opened_epoch")
    return (
        aid,
        _req(row, "institution_id"),
        _req(row, "account_type").upper(),
        (row.get("segment") or "").strip().upper() or None,
        epoch_to_iso(opened),
        opened,
        (row.get("status") or "ACTIVE").strip().upper(),
        _int(row, "kyc_tier", required=False, default=1),
        _int(row, "merchant_registered", required=False, default=0),
        None,
        (row.get("vpa") or "").strip() or None,
        utc_now(),
    )


def validate_transaction(row: dict, batch_id: str) -> tuple:
    tid = _req(row, "transaction_id")
    ts = _int(row, "ts_epoch")
    src = _req(row, "src_account_id")
    dst = _req(row, "dst_account_id")
    if src == dst:
        raise RowError("self-transfer: source equals destination")
    amount = _int(row, "amount_paise")
    if amount <= 0:
        raise RowError(f"non-positive amount {amount}")
    channel = _req(row, "channel").upper()
    if channel not in VALID_CHANNELS:
        raise RowError(f"unknown channel {channel!r}")
    txn_type = (row.get("txn_type") or "P2P").strip().upper()
    if txn_type not in VALID_TYPES:
        raise RowError(f"unknown txn_type {txn_type!r}")
    status = (row.get("status") or "SUCCESS").strip().upper()
    if status not in VALID_STATUS:
        raise RowError(f"unknown status {status!r}")
    return (
        tid,
        (row.get("external_ref") or "").strip() or None,
        epoch_to_iso(ts),
        ts,
        src,
        dst,
        amount,
        (row.get("currency") or "INR").strip().upper(),
        channel,
        txn_type,
        status,
        (row.get("narration") or "").strip() or None,
        batch_id,
        None,
    )


def validate_device(row: dict) -> tuple:
    return (
        _req(row, "device_id"),
        _req(row, "fingerprint_hash"),
        (row.get("os") or "").strip() or None,
        (row.get("model_class") or "").strip() or None,
        (row.get("app_version") or "").strip() or None,
        _float(row, "population_share"),
        None,
        None,
    )


def validate_ip(row: dict) -> tuple:
    return (
        _req(row, "ip_id"),
        _req(row, "ip_address"),
        (row.get("asn") or "").strip() or None,
        (row.get("isp") or "").strip() or None,
        (row.get("network_type") or "unknown").strip(),
        _float(row, "proxy_p"),
        _float(row, "vpn_p"),
        _float(row, "hosting_p"),
        _int(row, "cgnat_suspected", required=False, default=0),
        (row.get("geo_region") or "").strip() or None,
        _int(row, "account_count", required=False, default=0),
        None,
        None,
    )


def validate_session(row: dict, batch_id: str) -> tuple:
    started = _int(row, "started_epoch")
    return (
        _req(row, "session_id"),
        _req(row, "account_id"),
        (row.get("device_id") or "").strip() or None,
        (row.get("ip_id") or "").strip() or None,
        epoch_to_iso(started),
        started,
        _int(row, "ended_epoch", required=False, default=started),
        (row.get("auth_method") or "").strip() or None,
        (row.get("auth_result") or "SUCCESS").strip().upper(),
        _int(row, "txn_count", required=False, default=0),
        batch_id,
    )


# ------------------------------------------------------------------ loader
class Ingestor:
    def __init__(self, store: Store, actor: str = "ingest-service") -> None:
        self.store = store
        self.actor = actor

    # -------------------------------------------------------------- batches
    def _open_batch(self, source: str, checksum: str | None) -> str:
        batch_id = str(uuid.uuid4())
        self.store.execute(
            """INSERT INTO ingest_batches
               (batch_id, source, source_checksum, started_at, status)
               VALUES (?,?,?,?, 'RUNNING')""",
            (batch_id, source, checksum, utc_now()),
        )
        self.store.conn.commit()
        return batch_id

    def _close_batch(self, result: BatchResult, status: str = "COMPLETE") -> None:
        self.store.execute(
            """UPDATE ingest_batches
               SET finished_at=?, rows_seen=?, rows_loaded=?, rows_rejected=?,
                   rows_duplicate=?, status=?
               WHERE batch_id=?""",
            (
                utc_now(),
                result.rows_seen,
                result.rows_loaded,
                result.rows_rejected,
                result.rows_duplicate,
                status,
                result.batch_id,
            ),
        )
        if result.rejects:
            self.store.executemany(
                "INSERT INTO ingest_rejects (batch_id, row_number, reason, raw) VALUES (?,?,?,?)",
                [(result.batch_id, n, reason, None) for n, reason in result.rejects[:5000]],
            )
        self.store.conn.commit()

    # ---------------------------------------------------------------- rows
    @staticmethod
    def _rows(path: Path) -> Iterator[dict]:
        with path.open("r", newline="", encoding="utf-8") as fh:
            yield from csv.DictReader(fh)

    def _load(
        self,
        path: Path,
        sql: str,
        validator: Callable[[dict], tuple],
        result: BatchResult,
        chunk: int = 5000,
    ) -> None:
        buf: list[tuple] = []
        cur = self.store.conn
        for i, row in enumerate(self._rows(path), start=2):   # row 1 is the header
            result.rows_seen += 1
            try:
                buf.append(validator(row))
            except RowError as exc:
                result.rows_rejected += 1
                result.rejects.append((i, str(exc)))
                continue
            if len(buf) >= chunk:
                self._flush(cur, sql, buf, result)
                buf.clear()
        if buf:
            self._flush(cur, sql, buf, result)
        cur.commit()

    @staticmethod
    def _flush(cur, sql: str, buf: list[tuple], result: BatchResult) -> None:
        before = cur.total_changes
        cur.executemany(sql, buf)
        loaded = cur.total_changes - before
        result.rows_loaded += loaded
        # INSERT OR IGNORE: anything not inserted was already present
        result.rows_duplicate += len(buf) - loaded

    # ------------------------------------------------------------- entry pts
    def ingest_accounts(self, path: Path) -> BatchResult:
        batch = self._open_batch(str(path), file_checksum(path))
        res = BatchResult(batch, str(path))
        self._load(
            path,
            """INSERT OR IGNORE INTO accounts
               (account_id, institution_id, account_type, segment, opened_at,
                opened_epoch, status, kyc_tier, merchant_registered, entity_id,
                vpa, created_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
            validate_account,
            res,
        )
        self._close_batch(res)
        return res

    def ingest_transactions(self, path: Path) -> BatchResult:
        batch = self._open_batch(str(path), file_checksum(path))
        res = BatchResult(batch, str(path))
        known = {r[0] for r in self.store.query("SELECT account_id FROM accounts")}

        def validator(row: dict, _b=batch, _k=known) -> tuple:
            rec = validate_transaction(row, _b)
            if rec[4] not in _k or rec[5] not in _k:
                raise RowError("references an unknown account")
            return rec

        self._load(
            path,
            """INSERT OR IGNORE INTO transactions
               (transaction_id, external_ref, ts_utc, ts_epoch, src_account_id,
                dst_account_id, amount_paise, currency, channel, txn_type,
                status, narration, batch_id, evidence_id)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            validator,
            res,
        )
        self._close_batch(res)
        return res

    def ingest_devices(self, path: Path) -> BatchResult:
        batch = self._open_batch(str(path), file_checksum(path))
        res = BatchResult(batch, str(path))
        self._load(
            path,
            """INSERT OR IGNORE INTO devices
               (device_id, fingerprint_hash, os, model_class, app_version,
                population_share, first_seen, last_seen)
               VALUES (?,?,?,?,?,?,?,?)""",
            validate_device,
            res,
        )
        self._close_batch(res)
        return res

    def ingest_ips(self, path: Path) -> BatchResult:
        batch = self._open_batch(str(path), file_checksum(path))
        res = BatchResult(batch, str(path))
        self._load(
            path,
            """INSERT OR IGNORE INTO ip_addresses
               (ip_id, ip_address, asn, isp, network_type, proxy_p, vpn_p,
                hosting_p, cgnat_suspected, geo_region, account_count,
                first_seen, last_seen)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            validate_ip,
            res,
        )
        self._close_batch(res)
        return res

    def ingest_sessions(self, path: Path) -> BatchResult:
        batch = self._open_batch(str(path), file_checksum(path))
        res = BatchResult(batch, str(path))
        known = {r[0] for r in self.store.query("SELECT account_id FROM accounts")}

        def validator(row: dict, _b=batch, _k=known) -> tuple:
            rec = validate_session(row, _b)
            if rec[1] not in _k:
                raise RowError("session references an unknown account")
            return rec

        self._load(
            path,
            """INSERT OR IGNORE INTO sessions
               (session_id, account_id, device_id, ip_id, started_at,
                started_epoch, ended_epoch, auth_method, auth_result,
                txn_count, batch_id)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            validator,
            res,
        )
        self._close_batch(res)
        return res

    def ingest_ground_truth(self, path: Path) -> BatchResult:
        """Evaluation labels. Loaded into a separate table that detectors,
        rules and models never read."""
        batch = self._open_batch(str(path), file_checksum(path))
        res = BatchResult(batch, str(path))
        self._load(
            path,
            """INSERT OR IGNORE INTO ground_truth
               (account_id, role, network_id, template, sophistication)
               VALUES (?,?,?,?,?)""",
            lambda r: (
                _req(r, "account_id"),
                _req(r, "role"),
                (r.get("network_id") or "").strip() or None,
                (r.get("template") or "").strip() or None,
                (r.get("sophistication") or "").strip() or None,
            ),
            res,
        )
        self._close_batch(res)
        return res

    def ingest_ground_truth_transactions(self, path: Path) -> BatchResult:
        """Per-payment evaluation labels, for scoring the authorisation layer.

        Separate from `ingest_ground_truth` because it answers a different
        question -- which payments were fraud, rather than which accounts were
        members -- and because the platform's decision layer had no ground
        truth of its own until this existed.
        """
        batch = self._open_batch(str(path), file_checksum(path))
        res = BatchResult(batch, str(path))
        self._load(
            path,
            """INSERT OR IGNORE INTO ground_truth_transactions
               (transaction_id, leg, network_id, template, sophistication)
               VALUES (?,?,?,?,?)""",
            lambda r: (
                _req(r, "transaction_id"),
                _req(r, "leg"),
                (r.get("network_id") or "").strip() or None,
                (r.get("template") or "").strip() or None,
                (r.get("sophistication") or "").strip() or None,
            ),
            res,
        )
        self._close_batch(res)
        return res

    # ----------------------------------------------------------------- live
    # The companion payment application submits events one at a time rather
    # than as a file. Lineage still applies: every live row belongs to a batch,
    # so a transaction observed through the app is traceable to its origin in
    # exactly the way a transaction loaded from a file is. The difference is
    # that the live batch stays open for the lifetime of the deployment instead
    # of closing when a file ends.
    LIVE_SOURCE = "live://payapp"

    def live_batch(self) -> str:
        """The open live batch, opened on first use.

        One batch per database rather than one per event: a batch per payment
        would make `ingest_batches` a second, worse copy of the transaction
        table and would say nothing useful about provenance.
        """
        row = self.store.one(
            "SELECT batch_id FROM ingest_batches WHERE source=? AND status='RUNNING'"
            " ORDER BY started_at DESC LIMIT 1",
            (self.LIVE_SOURCE,),
        )
        if row is not None:
            return row["batch_id"]
        return self._open_batch(self.LIVE_SOURCE, None)

    def _bump_live_batch(self, loaded: int = 1, rejected: int = 0) -> None:
        self.store.execute(
            """UPDATE ingest_batches
               SET rows_seen = rows_seen + ?, rows_loaded = rows_loaded + ?,
                   rows_rejected = rows_rejected + ?
               WHERE batch_id = ?""",
            (loaded + rejected, loaded, rejected, self.live_batch()),
        )

    def ingest_live_device(self, row: dict) -> str:
        """Upsert a device seen by the app. Returns the device_id.

        `first_seen` is set once and `last_seen` moves, because "this device
        appeared for the first time four minutes ago" is a signal the
        assessment layer reads directly, and it is destroyed by overwriting.
        """
        rec = validate_device(row)
        now = utc_now()
        self.store.execute(
            """INSERT INTO devices
               (device_id, fingerprint_hash, os, model_class, app_version,
                population_share, first_seen, last_seen)
               VALUES (?,?,?,?,?,?,?,?)
               ON CONFLICT(device_id) DO UPDATE SET
                 app_version = excluded.app_version,
                 last_seen   = excluded.last_seen""",
            rec[:6] + (now, now),
        )
        return rec[0]

    def ingest_live_ip(self, row: dict) -> str:
        """Upsert an address observed by the app. Returns the ip_id.

        Enrichment fields are only overwritten when the incoming row actually
        carries them: a later observation from a provider that could not answer
        must not erase what an earlier one established.
        """
        rec = validate_ip(row)
        now = utc_now()
        self.store.execute(
            """INSERT INTO ip_addresses
               (ip_id, ip_address, asn, isp, network_type, proxy_p, vpn_p,
                hosting_p, cgnat_suspected, geo_region, account_count,
                first_seen, last_seen)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(ip_id) DO UPDATE SET
                 asn          = COALESCE(excluded.asn, ip_addresses.asn),
                 isp          = COALESCE(excluded.isp, ip_addresses.isp),
                 network_type = CASE WHEN excluded.network_type = 'unknown'
                                     THEN ip_addresses.network_type
                                     ELSE excluded.network_type END,
                 proxy_p      = MAX(excluded.proxy_p,   ip_addresses.proxy_p),
                 vpn_p        = MAX(excluded.vpn_p,     ip_addresses.vpn_p),
                 hosting_p    = MAX(excluded.hosting_p, ip_addresses.hosting_p),
                 cgnat_suspected = MAX(excluded.cgnat_suspected,
                                       ip_addresses.cgnat_suspected),
                 geo_region   = COALESCE(excluded.geo_region, ip_addresses.geo_region),
                 last_seen    = excluded.last_seen""",
            rec[:11] + (now, now),
        )
        return rec[0]

    def ingest_live_session(self, row: dict) -> str:
        """Record an authenticated session. Returns the session_id."""
        rec = validate_session(row, self.live_batch())
        if self.store.one("SELECT 1 FROM accounts WHERE account_id=?", (rec[1],)) is None:
            raise RowError("session references an unknown account")
        self.store.execute(
            """INSERT OR IGNORE INTO sessions
               (session_id, account_id, device_id, ip_id, started_at,
                started_epoch, ended_epoch, auth_method, auth_result,
                txn_count, batch_id)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            rec,
        )
        return rec[0]

    def ingest_live_transaction(self, row: dict) -> tuple:
        """Validate and persist one live payment. Returns the stored tuple.

        Raises :class:`RowError` on anything the batch path would have
        quarantined. A live caller gets the rejection as an error rather than a
        quarantine row, because unlike a file there is someone waiting on the
        answer -- but the reject is still recorded, so the quarantine rate of
        the live channel remains measurable alongside the file channels.
        """
        try:
            rec = validate_transaction(row, self.live_batch())
            known = self.store.query(
                "SELECT account_id FROM accounts WHERE account_id IN (?,?)",
                (rec[4], rec[5]),
            )
            if len(known) < 2:
                raise RowError("references an unknown account")
        except RowError as exc:
            self.store.execute(
                "INSERT INTO ingest_rejects (batch_id, row_number, reason, raw)"
                " VALUES (?,?,?,?)",
                (self.live_batch(), None, str(exc),
                 json.dumps(row, default=str)[:4000]),
            )
            self._bump_live_batch(loaded=0, rejected=1)
            self.store.conn.commit()
            raise

        cur = self.store.execute(
            """INSERT OR IGNORE INTO transactions
               (transaction_id, external_ref, ts_utc, ts_epoch, src_account_id,
                dst_account_id, amount_paise, currency, channel, txn_type,
                status, narration, batch_id, evidence_id)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            rec,
        )
        if cur.rowcount == 0:
            raise RowError(f"duplicate transaction_id {rec[0]!r}")
        self._bump_live_batch(loaded=1)
        return rec

    # ------------------------------------------------------------------ all
    def ingest_dataset(self, directory: Path) -> list[BatchResult]:
        """Load a generated dataset in dependency order."""
        order = [
            ("accounts.csv", self.ingest_accounts),
            ("devices.csv", self.ingest_devices),
            ("ips.csv", self.ingest_ips),
            ("transactions.csv", self.ingest_transactions),
            ("sessions.csv", self.ingest_sessions),
            ("ground_truth.csv", self.ingest_ground_truth),
            ("ground_truth_transactions.csv",
             self.ingest_ground_truth_transactions),
        ]
        results: list[BatchResult] = []
        for name, fn in order:
            path = directory / name
            if not path.exists():
                continue
            res = fn(path)
            results.append(res)
            self.store.audit(
                self.actor, "ADMIN", "INGEST", "file", name,
                reason_code=res.batch_id, detail=res.as_dict(),
            )
        self.store.conn.commit()
        return results
