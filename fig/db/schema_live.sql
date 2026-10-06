-- =====================================================================
-- Live acquisition layer: the companion payment application.
--
-- Chapter 8 of the design states the constraint plainly: a transaction
-- reference does not carry the originating client address, because network
-- and device telemetry is generated at the authentication and session layer
-- inside the application backend. An independent platform cannot derive it.
--
-- These tables are that application backend. They are what makes the
-- session-telemetry join real rather than simulated: the app observes the
-- device and the address at authentication time, and the payment it later
-- submits is joined to that observation by session, exactly as an operating
-- institution would.
--
-- Design notes carried over from schema.sql, and deliberately unchanged:
--   * accounts, devices, ip_addresses, sessions and transactions are REUSED
--     as they stand. The payment app produces precisely those rows; nothing
--     about the canonical model needed to move to accommodate it.
--   * there is still deliberately NO is_fraud column anywhere
--   * assessments are append-only, like evidence and audit
-- =====================================================================

PRAGMA foreign_keys = ON;

-- ------------------------------------------------------------- app identity
-- An app user is a person holding an account in the payment application. It is
-- distinct from `accounts`, which models the bank account: one user, one
-- primary account, but an account may be reachable from several devices.
CREATE TABLE IF NOT EXISTS app_users (
    user_id      TEXT PRIMARY KEY,
    phone        TEXT NOT NULL UNIQUE,
    display_name TEXT,
    pin_hash     TEXT NOT NULL,          -- salted PBKDF2; the PIN is never stored
    pin_salt     TEXT NOT NULL,
    account_id   TEXT NOT NULL REFERENCES accounts(account_id),
    created_at   TEXT NOT NULL,
    created_epoch INTEGER NOT NULL,
    status       TEXT NOT NULL DEFAULT 'ACTIVE'
);
CREATE INDEX IF NOT EXISTS idx_appuser_account ON app_users(account_id);

-- An account is present only on the device it was registered on, or on a
-- device it was explicitly added to afterwards. That second case is the
-- account-takeover surface, and the reason `method` is recorded rather than
-- inferred: "this account was added to a device it had never been seen on"
-- is a materially different observation from "this account has always been
-- here", and the assessment layer is entitled to say so.
CREATE TABLE IF NOT EXISTS app_device_bindings (
    device_id   TEXT NOT NULL REFERENCES devices(device_id),
    account_id  TEXT NOT NULL REFERENCES accounts(account_id),
    user_id     TEXT REFERENCES app_users(user_id),
    bound_at    TEXT    NOT NULL,
    bound_epoch INTEGER NOT NULL,
    method      TEXT    NOT NULL,        -- REGISTERED | ADDED
    PRIMARY KEY (device_id, account_id)
);
CREATE INDEX IF NOT EXISTS idx_binding_account ON app_device_bindings(account_id);
CREATE INDEX IF NOT EXISTS idx_binding_device  ON app_device_bindings(device_id);

-- ------------------------------------------------------------------ balance
-- The canonical `accounts` table has no balance column, and it is not given
-- one here. A balance is application state, not a fact about the account that
-- the analytics layer has any business reading: no detector, rule or model
-- should be able to condition on how much money someone has.
--
-- So the app keeps its own opening figure and derives the displayed balance as
-- opening + inflows - outflows over the transaction ledger, which has the
-- pleasant property that the number on the phone and the number the platform
-- can reconstruct are the same number.
CREATE TABLE IF NOT EXISTS app_account_state (
    account_id            TEXT PRIMARY KEY REFERENCES accounts(account_id),
    opening_balance_paise INTEGER NOT NULL DEFAULT 0,
    daily_limit_paise     INTEGER NOT NULL DEFAULT 10000000,   -- Rs. 1,00,000
    created_at            TEXT NOT NULL
);

-- Money added to a wallet from outside the modelled population.
--
-- Deliberately not a row in `transactions`. A top-up has no counterparty
-- inside this system: the money arrives from a bank the platform cannot see.
-- Inventing a funding account to be the sender would put a node in the payment
-- graph that every wallet pays out of, and it would immediately look like the
-- largest distribution hub in the population -- distorting degree, centrality,
-- k-core and the fan-out detector, all to represent money that never moved
-- between two parties the platform models.
--
-- So a top-up credits the balance and is shown in the app's activity, and the
-- fraud graph never sees it. If a real funding rail were integrated, its
-- transactions would be ordinary edges and this table would go away.
CREATE TABLE IF NOT EXISTS app_topups (
    topup_id     TEXT PRIMARY KEY,
    account_id   TEXT    NOT NULL REFERENCES accounts(account_id),
    amount_paise INTEGER NOT NULL CHECK (amount_paise > 0),
    source       TEXT    NOT NULL,          -- BANK | CARD | UPI | DEMO
    session_id   TEXT REFERENCES sessions(session_id),
    ts_epoch     INTEGER NOT NULL,
    created_at   TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_topup_account ON app_topups(account_id, ts_epoch);

-- --------------------------------------------------------- device attributes
-- What the handset actually reported, kept as observed.
--
-- The canonical `devices` table stores a fingerprint *hash*, which is the right
-- thing for linking accounts: it is stable, comparable, and reveals nothing on
-- its own. But a hash is useless to a person reading a case file. An
-- investigator looking at a held payment needs to see that it came from an
-- x86_64 emulator running a UTC clock and a US locale while the account's
-- other sessions are an arm64 handset on Asia/Kolkata -- and no hash can say
-- that.
--
-- Every field here is client-supplied and therefore attacker-controllable.
-- That is exactly why the *rarity* of a fingerprint is computed server-side
-- against the observed population and never accepted from the client: a claim
-- is evidence about what the client said, not about what is true.
CREATE TABLE IF NOT EXISTS app_device_attributes (
    device_id        TEXT PRIMARY KEY REFERENCES devices(device_id),
    user_agent       TEXT,
    platform         TEXT,
    screen           TEXT,        -- WxHxdepth
    viewport         TEXT,
    pixel_ratio      REAL,
    timezone         TEXT,
    tz_offset_min    INTEGER,
    language         TEXT,
    languages        TEXT,
    cpu_cores        INTEGER,
    device_memory_gb REAL,
    touch_points     INTEGER,
    gpu_vendor       TEXT,
    gpu_renderer     TEXT,
    canvas_hash      TEXT,
    webgl_hash       TEXT,
    emulator_hint    INTEGER NOT NULL DEFAULT 0,
    raw              TEXT,        -- the whole payload as submitted
    first_seen       TEXT NOT NULL,
    last_seen        TEXT NOT NULL
);

-- ---------------------------------------------------------------- assessment
-- The per-transaction assessment produced at payment time.
--
-- Read the column names carefully. There is an `action`, and it is a
-- recommendation about what the *platform* should do next -- clear the
-- payment, watch it, route it to a human, or hold it pending review. There is
-- no column asserting that a transaction was fraudulent, or that any person
-- did anything, because the platform is not entitled to that claim and has
-- nowhere to put it.
--
-- `factors` holds the signals that actually fired. The fusion layer already
-- refuses to produce a non-zero priority with an empty factor list, so an
-- elevated assessment can always name its reasons.
--
-- `checks` holds every test that was *evaluated*, whether it fired or not.
-- It exists because "we looked at the device, the address and the payee, and
-- none of them was unusual" is a materially different statement from "we did
-- not look", and a cleared payment that cannot tell the two apart is not
-- evidence of anything.
CREATE TABLE IF NOT EXISTS txn_assessments (
    assessment_id   TEXT PRIMARY KEY,
    transaction_id  TEXT NOT NULL REFERENCES transactions(transaction_id),
    session_id      TEXT REFERENCES sessions(session_id),
    score_id        INTEGER REFERENCES risk_scores(score_id),
    action          TEXT NOT NULL,       -- CLEAR | MONITOR | REVIEW | HOLD
    confidence      REAL NOT NULL CHECK (confidence BETWEEN 0 AND 1),
    priority_score  INTEGER NOT NULL CHECK (priority_score BETWEEN 0 AND 100),
    band            TEXT NOT NULL,
    components      TEXT NOT NULL,       -- JSON object
    factors         TEXT NOT NULL,       -- JSON array of signals that fired
    checks          TEXT,                -- JSON array: every test evaluated, fired or not
    evidence_ids    TEXT,                -- JSON array
    origin          TEXT NOT NULL DEFAULT 'OBSERVED',  -- OBSERVED | SIMULATED
    model_version   TEXT,
    ruleset_version TEXT NOT NULL,
    as_of_epoch     INTEGER NOT NULL,
    created_at      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_assess_txn    ON txn_assessments(transaction_id);
CREATE INDEX IF NOT EXISTS idx_assess_action ON txn_assessments(action);
CREATE INDEX IF NOT EXISTS idx_assess_epoch  ON txn_assessments(as_of_epoch);

-- Append-only, for the same reason risk_scores is: the assessment a payment
-- was cleared on is part of the record of that decision. Revising it in place
-- would destroy the ability to ask what was known at the time.
CREATE TRIGGER IF NOT EXISTS txn_assessments_no_update
BEFORE UPDATE ON txn_assessments
BEGIN
    SELECT RAISE(ABORT, 'txn_assessments is append-only: write a new assessment');
END;

-- -------------------------------------------------------------- beneficiaries
-- Saved payees for the bank rails.
--
-- UPI addresses a payee by VPA and needs nothing stored; IMPS, NEFT and RTGS
-- address one by account number and IFSC, which a person is not going to retype
-- correctly every time. Saving them is ordinary payment-app behaviour.
--
-- It is also a fraud signal in its own right, which is why `added_epoch` is
-- kept: a beneficiary added four minutes before a large transfer is a
-- materially different object from one that has been on the list for a year,
-- and the assessment layer is entitled to know which it is looking at.
CREATE TABLE IF NOT EXISTS app_beneficiaries (
    beneficiary_id TEXT PRIMARY KEY,
    account_id     TEXT NOT NULL REFERENCES accounts(account_id),
    label          TEXT NOT NULL,
    payee_account  TEXT NOT NULL REFERENCES accounts(account_id),
    bank_account_number TEXT,
    ifsc           TEXT,
    vpa            TEXT,
    added_at       TEXT    NOT NULL,
    added_epoch    INTEGER NOT NULL,
    UNIQUE (account_id, payee_account)
);
CREATE INDEX IF NOT EXISTS idx_beneficiary_owner ON app_beneficiaries(account_id);

-- ------------------------------------------------------------------ decisions
-- What the platform decided about a payment, before the money moved.
--
-- This table is the difference between an investigation tool and a payment
-- control. `txn_assessments` records what the platform *thought*; this records
-- what it *did* -- and what it did had consequences for somebody who was
-- trying to pay their landlord.
--
-- That is why the columns look the way they do. `reasons` is mandatory: a
-- payment stopped for reasons nobody wrote down cannot be explained to the
-- person it was stopped for, and cannot be appealed. `policy_version` records
-- the operating point in force, so a decision taken in September can be read
-- against the thresholds that actually produced it rather than today's.
-- `latency_ms` and `degraded` record whether the engine answered in time and
-- under its own power, because a decision taken while the risk engine was down
-- is a different object from one taken while it was working, and an outcome
-- that hides the difference is lying about its own confidence.
--
-- Append-only. A release or a rejection is a *new* review row below, never an
-- edit to the decision: what the platform decided at the time is a fact about
-- the past and stays legible after a human overturns it.
CREATE TABLE IF NOT EXISTS txn_decisions (
    decision_id     TEXT PRIMARY KEY,
    transaction_id  TEXT NOT NULL REFERENCES transactions(transaction_id),
    assessment_id   TEXT REFERENCES txn_assessments(assessment_id),
    outcome         TEXT NOT NULL,       -- AUTHORISED | HELD | DECLINED
    priority        INTEGER NOT NULL,
    band            TEXT NOT NULL,
    confidence      REAL NOT NULL,
    reasons         TEXT NOT NULL,       -- JSON array; never empty for a stop
    policy_version  TEXT NOT NULL,
    latency_ms      INTEGER NOT NULL DEFAULT 0,
    degraded        INTEGER NOT NULL DEFAULT 0,
    degraded_reason TEXT,
    decided_at      TEXT    NOT NULL,
    decided_epoch   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_decision_txn     ON txn_decisions(transaction_id);
CREATE INDEX IF NOT EXISTS idx_decision_outcome ON txn_decisions(outcome, decided_epoch);

CREATE TRIGGER IF NOT EXISTS txn_decisions_no_update
BEFORE UPDATE ON txn_decisions
BEGIN
    SELECT RAISE(ABORT, 'txn_decisions is append-only: a review is a new row');
END;

-- A human overturning, or confirming, a machine decision.
--
-- Every held payment must be reachable by a person who can release it. An
-- automated control with no route to a human is not a control, it is a wall,
-- and the people it lands on hardest are the ones least able to argue with it.
--
-- `reviewer_id` and `reason` are both required. "Released" with no name and no
-- reason attached is indistinguishable from a bug.
CREATE TABLE IF NOT EXISTS txn_reviews (
    review_id      TEXT PRIMARY KEY,
    transaction_id TEXT NOT NULL REFERENCES transactions(transaction_id),
    decision_id    TEXT REFERENCES txn_decisions(decision_id),
    action         TEXT NOT NULL,        -- RELEASE | REJECT
    reviewer_id    TEXT NOT NULL,
    reason         TEXT NOT NULL,
    reviewed_at    TEXT NOT NULL,
    reviewed_epoch INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_review_txn ON txn_reviews(transaction_id);

CREATE TRIGGER IF NOT EXISTS txn_reviews_no_update
BEFORE UPDATE ON txn_reviews
BEGIN
    SELECT RAISE(ABORT, 'txn_reviews is append-only');
END;

-- ------------------------------------------------------------- auth attempts
-- Failed authentication is not a session -- a session that never authenticated
-- has no session_id to hang telemetry from -- but the burst of failures before
-- a success is one of the strongest takeover signals available, so it is
-- recorded in its own right.
CREATE TABLE IF NOT EXISTS auth_attempts (
    attempt_id   INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id   TEXT REFERENCES accounts(account_id),
    phone        TEXT,
    device_id    TEXT REFERENCES devices(device_id),
    ip_id        TEXT REFERENCES ip_addresses(ip_id),
    auth_method  TEXT NOT NULL,          -- PIN | BIOMETRIC | OTP | PASSWORD
    auth_result  TEXT NOT NULL,          -- SUCCESS | FAILED | LOCKED
    ts_epoch     INTEGER NOT NULL,
    created_at   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_auth_account ON auth_attempts(account_id, ts_epoch);
CREATE INDEX IF NOT EXISTS idx_auth_device  ON auth_attempts(device_id, ts_epoch);

-- ------------------------------------------------------------ investigators
-- Who is allowed to overturn a machine decision.
--
-- `txn_reviews.reviewer_id` is the record that makes an automated control
-- accountable, and until this table existed that field was whatever string the
-- client sent. A name nobody had to prove is not an identity: it makes the
-- audit trail a form field, and it means anyone who can reach the port can
-- release somebody else's reserved money and sign it with any name they like.
--
-- The reviewer is therefore resolved from an authenticated session and written
-- by the server. The client cannot state who it is.
--
-- Roles are deliberately coarse. INVESTIGATOR may read the workbench and act on
-- held payments; SUPERVISOR may additionally create and disable accounts. A
-- finer permission model would be inventing requirements this build does not
-- have, and a role column that is never read is worse than no role column.
CREATE TABLE IF NOT EXISTS investigators (
    investigator_id  TEXT PRIMARY KEY,
    username         TEXT NOT NULL UNIQUE,
    display_name     TEXT NOT NULL,
    role             TEXT NOT NULL DEFAULT 'INVESTIGATOR',  -- INVESTIGATOR | SUPERVISOR
    password_hash    TEXT NOT NULL,
    password_salt    TEXT NOT NULL,
    status           TEXT NOT NULL DEFAULT 'ACTIVE',        -- ACTIVE | DISABLED
    created_at       TEXT NOT NULL,
    created_epoch    INTEGER NOT NULL,
    last_login_epoch INTEGER
);
CREATE INDEX IF NOT EXISTS idx_investigator_status ON investigators(status);

-- An authenticated workbench session.
--
-- The bearer token is never stored. What is stored is its SHA-256, so a reader
-- of this table -- a backup, a dump, an analyst with database access -- cannot
-- impersonate anyone with what they find there. The same reasoning as
-- `app_users.pin_hash`, applied to the credential that actually carries
-- authority over other people's money.
--
-- Unlike `txn_decisions` and `txn_reviews` this table is *not* append-only. A
-- session is mutable state, not evidence: it expires, it is touched on use, and
-- it can be revoked. The evidence of what was done with it lives in
-- `audit_log` and `txn_reviews`, which are append-only and which reference the
-- investigator rather than the session.
CREATE TABLE IF NOT EXISTS investigator_sessions (
    token_hash       TEXT PRIMARY KEY,
    investigator_id  TEXT NOT NULL REFERENCES investigators(investigator_id),
    issued_at        TEXT NOT NULL,
    issued_epoch     INTEGER NOT NULL,
    expires_epoch    INTEGER NOT NULL,
    last_seen_epoch  INTEGER NOT NULL,
    origin_ip        TEXT,
    user_agent       TEXT,
    revoked_epoch    INTEGER
);
CREATE INDEX IF NOT EXISTS idx_inv_session_owner
    ON investigator_sessions(investigator_id, expires_epoch);

-- Failed and throttled workbench sign-ins.
--
-- These are kept apart from `auth_attempts` on purpose. That table is read by
-- the transaction assessor as takeover evidence about a *customer*: a burst of
-- failures followed by a success is one of its strongest signals. An
-- investigator mistyping their own password is not evidence about any customer,
-- and writing it into the same table would put noise -- or, worse, a usable
-- injection point -- into the input of a control that stops people's payments.
-- Two populations, two tables.
CREATE TABLE IF NOT EXISTS investigator_auth_attempts (
    attempt_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    username        TEXT,
    investigator_id TEXT,
    origin_ip       TEXT,
    result          TEXT NOT NULL,        -- SUCCESS | FAILED | DISABLED | THROTTLED
    ts_epoch        INTEGER NOT NULL,
    created_at      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_inv_attempt_user ON investigator_auth_attempts(username, ts_epoch);

-- ------------------------------------------------------------ issued logins
-- A FigPay login issued by a supervisor for an account that already existed
-- in the platform, rather than one opened through the app.
--
-- The login itself is an ordinary `app_users` row, so the sign-in path has no
-- special case and cannot tell the two apart; this table is the record of who
-- issued it and when, which the sign-in path does not need and the audit does.
-- The PIN is never here: it is shown once to the supervisor and stored only as
-- the salted hash on `app_users`.
CREATE TABLE IF NOT EXISTS app_login_issues (
    issue_id      TEXT PRIMARY KEY,
    account_id    TEXT NOT NULL REFERENCES accounts(account_id),
    user_id       TEXT NOT NULL REFERENCES app_users(user_id),
    phone         TEXT NOT NULL,
    issued_by     TEXT NOT NULL,         -- investigator_id, or 'cli'
    issued_at     TEXT    NOT NULL,
    issued_epoch  INTEGER NOT NULL,
    revoked_epoch INTEGER                -- set when a re-issue replaces it
);
CREATE INDEX IF NOT EXISTS idx_login_issue_account ON app_login_issues(account_id);

-- ---------------------------------------------------------------- mule chains
-- A chain of three or more settled hops, recorded at the payment that
-- completed it. What the assessor saw at that moment, kept as it was: a chain
-- is re-derivable from the ledger later, but only with hindsight, and the
-- question an investigator asks is what the platform knew when it decided.
CREATE TABLE IF NOT EXISTS mule_chains (
    chain_id       TEXT PRIMARY KEY,
    transaction_id TEXT NOT NULL REFERENCES transactions(transaction_id),
    length         INTEGER NOT NULL,
    total_paise    INTEGER NOT NULL,
    first_epoch    INTEGER NOT NULL,
    last_epoch     INTEGER NOT NULL,
    hops_json      TEXT    NOT NULL,     -- JSON: the chain as the walk found it
    created_at     TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_chain_txn   ON mule_chains(transaction_id);
CREATE INDEX IF NOT EXISTS idx_chain_epoch ON mule_chains(last_epoch);
