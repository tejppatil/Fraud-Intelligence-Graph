-- =====================================================================
-- Fraud Intelligence Graph: relational schema (authoritative store)
--
-- Design notes carried over from the system design:
--   * money is stored as INTEGER paise, never floating point
--   * timestamps are stored twice: ISO-8601 UTC text (human/audit) and
--     integer epoch seconds (range scans)
--   * risk_scores is append-only and carries a mandatory signal breakdown
--   * there is deliberately NO is_fraud column anywhere in this schema
--   * evidence and audit_log are append-only
-- =====================================================================

PRAGMA foreign_keys = ON;

-- ---------------------------------------------------------------- lineage
CREATE TABLE IF NOT EXISTS ingest_batches (
    batch_id        TEXT PRIMARY KEY,
    source          TEXT    NOT NULL,
    source_checksum TEXT,
    started_at      TEXT    NOT NULL,
    finished_at     TEXT,
    rows_seen       INTEGER NOT NULL DEFAULT 0,
    rows_loaded     INTEGER NOT NULL DEFAULT 0,
    rows_rejected   INTEGER NOT NULL DEFAULT 0,
    rows_duplicate  INTEGER NOT NULL DEFAULT 0,
    projected_at    TEXT,
    status          TEXT    NOT NULL DEFAULT 'RUNNING'
);

CREATE TABLE IF NOT EXISTS ingest_rejects (
    reject_id   INTEGER PRIMARY KEY AUTOINCREMENT,
    batch_id    TEXT NOT NULL REFERENCES ingest_batches(batch_id),
    row_number  INTEGER,
    reason      TEXT NOT NULL,
    raw         TEXT
);

-- ---------------------------------------------------------------- entities
CREATE TABLE IF NOT EXISTS entities (
    entity_id    TEXT PRIMARY KEY,
    kind         TEXT NOT NULL,            -- PERSON | COMPANY | MERCHANT
    display_name TEXT,
    confidence   REAL DEFAULT 1.0,
    created_at   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS accounts (
    account_id     TEXT PRIMARY KEY,
    institution_id TEXT NOT NULL,
    account_type   TEXT NOT NULL,          -- SAVINGS|CURRENT|WALLET|MERCHANT|ESCROW
    segment        TEXT,                   -- benign behavioural segment (generator label)
    opened_at      TEXT NOT NULL,
    opened_epoch   INTEGER NOT NULL,
    status         TEXT NOT NULL DEFAULT 'ACTIVE',
    kyc_tier       INTEGER,
    merchant_registered INTEGER NOT NULL DEFAULT 0,
    entity_id      TEXT REFERENCES entities(entity_id),
    vpa            TEXT,
    created_at     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_accounts_opened ON accounts(opened_epoch);
CREATE INDEX IF NOT EXISTS idx_accounts_type   ON accounts(account_type);

-- ---------------------------------------------------------------- money
CREATE TABLE IF NOT EXISTS transactions (
    transaction_id TEXT PRIMARY KEY,
    external_ref   TEXT,
    ts_utc         TEXT    NOT NULL,
    ts_epoch       INTEGER NOT NULL,
    src_account_id TEXT    NOT NULL REFERENCES accounts(account_id),
    dst_account_id TEXT    NOT NULL REFERENCES accounts(account_id),
    amount_paise   INTEGER NOT NULL CHECK (amount_paise > 0),
    currency       TEXT    NOT NULL DEFAULT 'INR',
    channel        TEXT    NOT NULL,       -- UPI|IMPS|NEFT|RTGS|CARD|WALLET|CASHOUT
    txn_type       TEXT    NOT NULL,       -- P2P|P2M|REFUND|REVERSAL|CASHOUT|SALARY
    status         TEXT    NOT NULL,       -- SUCCESS|FAILED|PENDING|REVERSED
    narration      TEXT,
    batch_id       TEXT    NOT NULL REFERENCES ingest_batches(batch_id),
    evidence_id    TEXT
);
CREATE INDEX IF NOT EXISTS idx_txn_src_ts ON transactions(src_account_id, ts_epoch);
CREATE INDEX IF NOT EXISTS idx_txn_dst_ts ON transactions(dst_account_id, ts_epoch);
CREATE INDEX IF NOT EXISTS idx_txn_ts     ON transactions(ts_epoch);
CREATE INDEX IF NOT EXISTS idx_txn_amount ON transactions(amount_paise);

-- ---------------------------------------------------------------- digital
CREATE TABLE IF NOT EXISTS devices (
    device_id        TEXT PRIMARY KEY,
    fingerprint_hash TEXT NOT NULL,
    os               TEXT,
    model_class      TEXT,
    app_version      TEXT,
    population_share REAL NOT NULL DEFAULT 0.0,   -- fingerprint rarity guard
    first_seen       TEXT,
    last_seen        TEXT
);
CREATE INDEX IF NOT EXISTS idx_device_fp ON devices(fingerprint_hash);

CREATE TABLE IF NOT EXISTS ip_addresses (
    ip_id           TEXT PRIMARY KEY,
    ip_address      TEXT NOT NULL,
    asn             TEXT,
    isp             TEXT,
    network_type    TEXT,                 -- residential|mobile|datacenter|business|cgnat
    proxy_p         REAL DEFAULT 0.0,
    vpn_p           REAL DEFAULT 0.0,
    hosting_p       REAL DEFAULT 0.0,
    cgnat_suspected INTEGER NOT NULL DEFAULT 0,
    geo_region      TEXT,
    geo_country     TEXT,
    geo_city        TEXT,
    latitude        REAL,
    longitude       REAL,
    hostname        TEXT,
    account_count   INTEGER NOT NULL DEFAULT 0,
    -- external intelligence provenance: an address may be carried on a
    -- fraud-linked list. This is intelligence with a source and a tier, never
    -- ground truth, and is hard-capped in the fusion layer accordingly.
    intel_source    TEXT,
    intel_tier      INTEGER,
    fraud_linked    INTEGER NOT NULL DEFAULT 0,
    residential_proxy INTEGER NOT NULL DEFAULT 0,
    anonymous       INTEGER NOT NULL DEFAULT 0,
    first_seen      TEXT,
    last_seen       TEXT
);
CREATE INDEX IF NOT EXISTS idx_ip_asn ON ip_addresses(asn);

CREATE TABLE IF NOT EXISTS sessions (
    session_id  TEXT PRIMARY KEY,
    account_id  TEXT NOT NULL REFERENCES accounts(account_id),
    device_id   TEXT REFERENCES devices(device_id),
    ip_id       TEXT REFERENCES ip_addresses(ip_id),
    started_at  TEXT    NOT NULL,
    started_epoch INTEGER NOT NULL,
    ended_epoch INTEGER,
    auth_method TEXT,
    auth_result TEXT,
    txn_count   INTEGER NOT NULL DEFAULT 0,
    batch_id    TEXT REFERENCES ingest_batches(batch_id)
);
CREATE INDEX IF NOT EXISTS idx_sess_account ON sessions(account_id, started_epoch);
CREATE INDEX IF NOT EXISTS idx_sess_device  ON sessions(device_id);
CREATE INDEX IF NOT EXISTS idx_sess_ip      ON sessions(ip_id);

-- ---------------------------------------------------------------- features
CREATE TABLE IF NOT EXISTS account_profiles (
    account_id  TEXT NOT NULL REFERENCES accounts(account_id),
    window      TEXT NOT NULL,             -- 1h|24h|7d|30d|life
    as_of_epoch INTEGER NOT NULL,
    features    TEXT NOT NULL,             -- JSON object
    computed_at TEXT NOT NULL,
    PRIMARY KEY (account_id, window, as_of_epoch)
);

-- ---------------------------------------------------------------- evidence
CREATE TABLE IF NOT EXISTS evidence (
    evidence_id       TEXT PRIMARY KEY,
    evidence_type     TEXT NOT NULL,       -- TRANSACTION|SESSION|DERIVED|DOCUMENT|EXTERNAL
    source_system     TEXT NOT NULL,
    source_tier       INTEGER NOT NULL CHECK (source_tier BETWEEN 1 AND 4),
    source_reliability REAL NOT NULL CHECK (source_reliability BETWEEN 0 AND 1),
    observed_at       TEXT NOT NULL,
    collected_at      TEXT NOT NULL,
    collector         TEXT NOT NULL,
    content_hash      TEXT NOT NULL,
    content_inline    TEXT,
    derivation        TEXT,
    superseded_by     TEXT REFERENCES evidence(evidence_id)
);
CREATE INDEX IF NOT EXISTS idx_evidence_type ON evidence(evidence_type);

-- ---------------------------------------------------------------- risk
CREATE TABLE IF NOT EXISTS rule_hits (
    hit_id       INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id      TEXT NOT NULL,
    rule_version INTEGER NOT NULL,
    subject_type TEXT NOT NULL,
    subject_id   TEXT NOT NULL,
    as_of_epoch  INTEGER NOT NULL,
    contribution REAL NOT NULL,
    explanation  TEXT NOT NULL,
    values_json  TEXT NOT NULL,
    evidence_ids TEXT,
    created_at   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_rulehit_subject ON rule_hits(subject_type, subject_id);
CREATE INDEX IF NOT EXISTS idx_rulehit_rule    ON rule_hits(rule_id);

-- append-only; corrections are new rows, never updates
CREATE TABLE IF NOT EXISTS risk_scores (
    score_id        INTEGER PRIMARY KEY AUTOINCREMENT,
    subject_type    TEXT NOT NULL,
    subject_id      TEXT NOT NULL,
    priority_score  INTEGER NOT NULL CHECK (priority_score BETWEEN 0 AND 100),
    band            TEXT NOT NULL,
    components      TEXT NOT NULL,          -- JSON
    top_signals     TEXT NOT NULL,          -- JSON array, must be non-empty
    corroboration   REAL NOT NULL DEFAULT 0.0,
    ruleset_version TEXT NOT NULL,
    model_version   TEXT,
    as_of_epoch     INTEGER NOT NULL,
    computed_at     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_risk_subject ON risk_scores(subject_type, subject_id, score_id);
CREATE INDEX IF NOT EXISTS idx_risk_band    ON risk_scores(band);

CREATE TABLE IF NOT EXISTS alerts (
    alert_id     TEXT PRIMARY KEY,
    alert_type   TEXT NOT NULL,
    subject_type TEXT NOT NULL,
    subject_id   TEXT NOT NULL,
    score_id     INTEGER REFERENCES risk_scores(score_id),
    band         TEXT NOT NULL,
    state        TEXT NOT NULL DEFAULT 'NEW',
    case_id      TEXT,
    raised_at    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alert_state ON alerts(state, band);

-- ---------------------------------------------------------------- cases
CREATE TABLE IF NOT EXISTS cases (
    case_id            TEXT PRIMARY KEY,
    title              TEXT NOT NULL,
    status             TEXT NOT NULL DEFAULT 'OPEN',
    priority           TEXT NOT NULL,
    owner_id           TEXT,
    exposure_paise     INTEGER,
    attribution_policy TEXT,
    opened_at          TEXT NOT NULL,
    closed_at          TEXT,
    disposition        TEXT,
    disposition_reason TEXT
);

CREATE TABLE IF NOT EXISTS case_subjects (
    case_id      TEXT NOT NULL REFERENCES cases(case_id),
    subject_type TEXT NOT NULL,
    subject_id   TEXT NOT NULL,
    added_at     TEXT NOT NULL,
    PRIMARY KEY (case_id, subject_type, subject_id)
);

-- ---------------------------------------------------------------- audit
CREATE TABLE IF NOT EXISTS audit_log (
    audit_id     INTEGER PRIMARY KEY AUTOINCREMENT,
    ts           TEXT NOT NULL,
    actor_id     TEXT NOT NULL,
    actor_role   TEXT NOT NULL,
    action       TEXT NOT NULL,
    subject_type TEXT,
    subject_id   TEXT,
    reason_code  TEXT,
    result       TEXT NOT NULL DEFAULT 'ALLOWED',
    detail       TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_actor   ON audit_log(actor_id);
CREATE INDEX IF NOT EXISTS idx_audit_subject ON audit_log(subject_type, subject_id);

-- ---------------------------------------------------------------- evaluation
-- Ground truth exists only for generated evaluation datasets. It is never an
-- input to any detector, rule or model; it is read exclusively by the
-- evaluation harness.
CREATE TABLE IF NOT EXISTS ground_truth (
    account_id   TEXT PRIMARY KEY REFERENCES accounts(account_id),
    role         TEXT NOT NULL,            -- BENIGN|COLLECTION|LAYERING|DISTRIBUTION|CASHOUT
    network_id   TEXT,
    template     TEXT,
    sophistication TEXT
);
CREATE INDEX IF NOT EXISTS idx_gt_network ON ground_truth(network_id);
CREATE INDEX IF NOT EXISTS idx_gt_role    ON ground_truth(role);

-- ------------------------------------------------- ip intelligence cache
-- External IP lookups cost money and quota, and the answer for an address is
-- stable over hours. Every lookup is cached with an explicit TTL and the
-- provider that produced it, so a stale or downgraded answer is visible in the
-- evidence trail rather than indistinguishable from a fresh one.
-- Transaction-level evaluation labels.
--
-- `ground_truth` above says which *accounts* were in a network. This says which
-- *payments* were the fraud, and its absence is why every published metric in
-- this project was about ranking accounts: the authorisation layer rules on
-- payments before they settle, and there was nothing to score its decisions
-- against.
--
-- The label cannot be derived from the account table, and the reason is the
-- `leg` column. A mule account also makes ordinary payments -- the generator
-- adds them deliberately, to dilute the account's profile -- so "either end is
-- a network member" is true of roughly thirteen times more transactions than
-- are actually fraudulent. Inferring the label that way would inflate the
-- positive class with real grocery payments and measure nothing.
--
--   COLLECT  a victim's money entering the network
--   LAYER    movement between members to obscure the trail
--   CASHOUT  the exit
--
-- COVER legs are not recorded here at all, because they are not fraud.
--
-- Read only by the evaluator, exactly like `ground_truth`. No detector, rule,
-- model or assessment may reference this table.
CREATE TABLE IF NOT EXISTS ground_truth_transactions (
    transaction_id TEXT PRIMARY KEY REFERENCES transactions(transaction_id),
    leg            TEXT NOT NULL,          -- COLLECT|LAYER|CASHOUT
    network_id     TEXT,
    template       TEXT,
    sophistication TEXT
);
CREATE INDEX IF NOT EXISTS idx_gt_txn_network ON ground_truth_transactions(network_id);
CREATE INDEX IF NOT EXISTS idx_gt_txn_leg     ON ground_truth_transactions(leg);

CREATE TABLE IF NOT EXISTS ip_intelligence_cache (
    ip_address      TEXT PRIMARY KEY,
    provider        TEXT    NOT NULL,
    payload         TEXT    NOT NULL,      -- normalised IpIntel as JSON
    asn             TEXT,
    country         TEXT,
    is_proxy        INTEGER,               -- NULL means "provider could not tell"
    is_vpn          INTEGER,
    is_tor          INTEGER,
    is_datacenter   INTEGER,
    reputation_score REAL,
    fetched_at      TEXT    NOT NULL,
    fetched_epoch   INTEGER NOT NULL,
    expires_epoch   INTEGER NOT NULL,
    hit_count       INTEGER NOT NULL DEFAULT 0,
    last_error      TEXT
);
CREATE INDEX IF NOT EXISTS idx_ipcache_expires ON ip_intelligence_cache(expires_epoch);
CREATE INDEX IF NOT EXISTS idx_ipcache_asn     ON ip_intelligence_cache(asn);

-- =====================================================================
-- Append-only enforcement.
--
-- The design states that evidence, audit records and risk scores are
-- append-only: a correction is a NEW row that supersedes the old one, and both
-- remain visible. That property is what makes the audit trail trustworthy,
-- because nothing can be quietly rewritten after a decision was taken on it.
--
-- Stating it in a comment is not enforcement. These triggers make the database
-- refuse the operation.
-- =====================================================================
CREATE TRIGGER IF NOT EXISTS evidence_no_update
BEFORE UPDATE ON evidence
BEGIN
    SELECT RAISE(ABORT, 'evidence is append-only: supersede it with a new row');
END;

CREATE TRIGGER IF NOT EXISTS evidence_no_delete
BEFORE DELETE ON evidence
BEGIN
    SELECT RAISE(ABORT, 'evidence is append-only: it cannot be deleted');
END;

CREATE TRIGGER IF NOT EXISTS audit_no_update
BEFORE UPDATE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;

CREATE TRIGGER IF NOT EXISTS audit_no_delete
BEFORE DELETE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;

-- risk_scores is append-only for UPDATE so that score history, and therefore
-- the trajectory of an account, is preserved. DELETE is permitted only so that
-- a rescoring run can replace a batch; that is an operational action, not a
-- correction of the record.
CREATE TRIGGER IF NOT EXISTS risk_scores_no_update
BEFORE UPDATE ON risk_scores
BEGIN
    SELECT RAISE(ABORT, 'risk_scores is append-only: write a new score row');
END;
