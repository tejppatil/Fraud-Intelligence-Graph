# Fraud Intelligence Graph (FIG)

A temporal fraud-intelligence platform that fuses a **financial transaction graph**, a
**digital infrastructure graph** and an **evidence graph** into one structure, traces money
across multiple hops, discovers coordinated account networks, and produces an **explainable
Investigation Priority Score** for human analysts.

> Do not investigate a transaction in isolation. Investigate the network behind the
> transaction, and preserve the evidence supporting every inference.

**Tejas Prakash Patil** · <tppatil397@gmail.com>
Minor project, Department of Computer Engineering.

---

## What works today

| Stage | Component | State |
|---|---|---|
| 1 | Project scaffold, config, storage layer | done |
| 2 | Schema, migrations, append-only enforcement | done |
| 3 | Synthetic scenario generator (8 segments, 8 topologies, L0–L3) | done |
| 4 | Ingestion: validation, quarantine, idempotency, batch lineage | done |
| 5 | Temporal graph projection (financial + digital) | done |
| 6 | Money trail engine (forward / backward / bow-tie, 3 attribution policies) | done |
| 7 | Behavioural profiling with peer-relative z-scores | done |
| 8 | Six pattern detectors with look-alike suppression | done |
| 9 | Declarative rule engine (16 rules, versioned, suppressions) | done |
| 10 | Risk fusion → Investigation Priority Score with signal breakdown | done |
| 11 | Cross-modal network expansion (money → infrastructure → money) | done |
| 12 | Real access-log + IP-intelligence ingestion and analysis | done |
| 13 | Evaluation harness against ground truth | done |
| 14 | CLI pipeline, 40 passing tests | done |
| 15 | REST API + investigator workbench UI | done |
| 16 | ML role classifier + SHAP | not started |
| 17 | AI Investigator (tool-restricted) | not started |

## Measured results

Held-out evaluation (seed `777001`, never used for tuning; thresholds were calibrated on
seed `20260819`). 4,000 accounts, 21 days, ~390k transactions, 150 network members at
3.6% prevalence.

| k | precision | random | lift | account recall | **network recall** |
|---:|---:|---:|---:|---:|---:|
| 25 | 0.560 | 0.036 | **15.5×** | 0.093 | 0.619 |
| 50 | 0.400 | 0.036 | **11.1×** | 0.133 | 0.809 |
| 100 | 0.240 | 0.036 | 6.6× | 0.160 | 0.905 |
| 250 | 0.120 | 0.036 | 3.3× | 0.200 | **0.952** |

PR-AUC 0.170 held-out (0.179 on the tuning set — the thresholds generalise).

**Network recall is the metric that matters**, and it is the one the architecture is built
for. Reviewing 50 accounts surfaces at least one member of 81% of all fraud networks;
reviewing 250 surfaces 95%. Catching one member is sufficient, because cross-modal
traversal recovers the rest — demonstrated below.

Recall by role shows where the per-account ranking succeeds and fails honestly:

| role | recall @250 |
|---|---:|
| COLLECTION | 0.913 |
| DISTRIBUTION | 0.300 |
| CASHOUT | 0.154 |
| LAYERING | **0.000** |

Layering accounts are small, quiet and individually unremarkable: 2 senders, 2 receivers,
no distinguishing volume. Per-account scoring does not find them, and the evaluation says
so. They are recovered by traversal instead:

```
$ fig network A-004001 --money-hops 1

  INFRASTRUCTURE: 16 (top 6 by priority)
    A-004002  priority=79  via D-0007851,IP-0007852     COLLECTION   NET-0001
    A-004003  priority=79  via D-0007851                COLLECTION   NET-0001
    A-004016  priority=63  via IP-0007852               CASHOUT      NET-0001
    A-004014  priority=52  via IP-0007852               DISTRIBUTION NET-0001
    A-004005  priority=47  via D-0007855                LAYERING     NET-0001
    A-004009  priority=40  via IP-0007852               LAYERING     NET-0001

  6 of 6 infrastructure-only discoveries are in the same true network.
```

Detection degrades with adversarial sophistication, as expected and as designed to be
measurable: L0 0.500, L1 0.173, L2 0.226, L3 0.107.

False positives are dominated by `GIG_WORKER` (91) and `SELF_EMPLOYED` (67) — the two
benign segments deliberately built to look like rapid pass-through. That is a diagnostic,
not a defect: it says the next improvement is a suppression rule, not a better model.

## Storage note

The reference architecture specifies PostgreSQL as the authoritative store and Neo4j as a
rebuildable relationship projection. Docker is unavailable on this machine, so this build
uses embedded equivalents:

| Reference | This build | Why it is faithful |
|---|---|---|
| PostgreSQL | SQLite (WAL) | Same relational model, same DDL shape, same authoritative role. |
| Neo4j | In-memory adjacency + NetworkX | The graph is defined as a *rebuildable projection*; it is regenerated from the relational store on demand. |

All relational access goes through `fig.db.store.Store` and all graph access through
`fig.graph.projection`, so swapping in psycopg/neo4j drivers touches those two modules only.

## Quick start

```bash
cd "D:/Minor Project/Main Project"
python -m fig.cli init --force
python -m fig.cli generate --seed 20260819 --accounts 4000 --days 21
python -m fig.cli ingest
python -m fig.cli analyse                 # profiles → detectors → rules → fusion
python -m fig.cli queue --limit 20        # ranked investigation queue
python -m fig.cli explain A-004002        # why this account is prioritised
python -m fig.cli trace TX00166753 --depth 4
python -m fig.cli network A-004001 --money-hops 1
python -m fig.cli evaluate                # measure against ground truth
```

Runtime on 4,000 accounts / 390k transactions: generate 8s, ingest 17s, analyse 46s.

### Investigator workbench

```bash
cd web && npm install          # once
cd ..
python dev.py                  # backend + frontend together
```

Then open <http://127.0.0.1:3000>. `python dev.py --prod` serves the production
build; `--db` selects the database.

The frontend is **Next.js 16 + React 19 + TypeScript + Tailwind 4**, with
**Cytoscape** for the network graph, as specified in the system design. It
proxies `/api` to the FastAPI backend so the browser sees one origin.

A dependency-free fallback client is also served directly by FastAPI at
`python -m fig.cli serve` → <http://127.0.0.1:8642>. It renders the same seven
views with no Node toolchain required, which is useful for a machine that has
Python but not npm.

Seven views, each addressable by URL (`/case/A-004002`, `/network/A-004001`,
`/trace?seed=TX00166753&policy=FIFO`):

| View | Purpose |
|---|---|
| Dashboard | Counts, band distribution, rules firing, top of queue |
| Queue | Ranked queue, filterable by band and account |
| Case | Reasons first, then score, components, profile, recent movement |
| Trace | Money flow with attribution policy and completeness stated |
| Network | Cross-modal graph: money, shared-device and shared-address edges |
| Intel | Digital-origin analysis over session telemetry |
| Evaluation | Ranked-queue quality against ground truth |

Trace parameters live in the URL rather than in component state: a trace is only
meaningful alongside the attribution policy, depth and window that produced it,
so a link reproduces the result exactly.

Interface commitments carried over from the design and visible in the UI:

- **Answer first.** The case view opens with the ranked reasons, not the score.
- **Absence is visible.** A component with no data renders as
  `no data — absence, not zero`, never as 0.
- **Colour is never the only encoding.** Every band carries a text label and a
  shape marker, because red/green encoding fails for a significant fraction of
  users.
- **Truncation is stated.** Every response carries `as_of` and `completeness`;
  the graph says how many nodes it is not showing.
- **Ground truth is an overlay.** Where present it is shown clearly labelled as
  an evaluation aid, and it reaches no detector, rule or score.

### Real access-log analysis

```bash
python -m fig.cli --db data/intel.db load-intel "D:/Minor Project/Og Data"
python -m fig.cli --db data/intel.db intel
```

Ingests application access logs (org, user, client address, timestamp, user-agent) joined
to commercial IP enrichment. This is the session-telemetry join that an operating
institution has and an independent platform does not: a transaction reference does not
carry the client address, but the authentication layer does.

Two handling rules are enforced. The enrichment list is Tier-2 intelligence with a named
source and a reliability weight — presence on it is a signal, never a finding. And the
exported spreadsheets state organisation and user once per merged block, so those columns
are not row-wise readable; the per-row `r_cre_id` field is used as the identity instead.

## Design properties enforced in code

- **No verdicts.** There is no `is_fraud` column anywhere in the schema, and a test asserts
  it. The system cannot express a determination because there is nowhere to store one.
- **No unexplained score.** Fusion refuses to write a non-zero priority with no contributing
  signal. Every score decomposes into ranked, rendered sentences containing real values.
- **Append-only evidence and audit.** Enforced by database triggers, not by convention. A
  correction is a new superseding row; both stay visible.
- **Absence is not zero.** A missing component is excluded from the weighted mean rather
  than counted as zero, and the UI prints `no data` rather than `0`.
- **No label leakage.** Mule accounts carry a plausible cover segment in the accounts table;
  the true role exists only in `ground_truth`, which only the evaluator reads. The profile
  builder raises if a forbidden field appears in a feature set.
- **Bounded traversal that reports its own limits.** Every trace carries completeness
  metadata stating where it stopped and why.

## Layout

```
fig/
  config.py          runtime configuration and fusion weights
  db/                schema, append-only triggers, storage layer
  generate/          synthetic scenario generator
  ingest/            validation, idempotent loading, real access-log loader
  graph/             temporal projection, cross-modal traversal
  analytics/         money trail engine, profiling, detectors, intel analysis
  risk/              rule engine, risk fusion, priority scoring
  evaluate.py        ground-truth evaluation harness
  cli.py             command-line pipeline
  api/               FastAPI app + dependency-free fallback client
rules/rules.yaml     declarative rule definitions
web/                 Next.js frontend (App Router, TypeScript, Tailwind, Cytoscape)
  src/app/           routes: dashboard, queue, case, trace, network, intel, evaluation
  src/components/    Shell, CaseView, NetworkView, NetworkGraph, QueueTable, ui
  src/lib/           typed API client, response types, formatters
dev.py               runs backend and frontend together
tests/               40 tests
data/                generated datasets and databases (git-ignored)
```

## Known limitations

1. Layering accounts are not found by per-account scoring (recall 0.000). They are found by
   traversal from a detected network member.
2. Thresholds are calibrated for a retail population. The calibration note in `rules.yaml`
   records why absolute infrastructure thresholds do not transfer between populations: a
   rule keyed to "10+ addresses" fired on 3,937 retail accounts at precision 0.002.
3. Evaluation uses controlled data with known ground truth. The metrics establish
   comparative behaviour between configurations, not production performance.
4. Betweenness centrality is sampled (k=32 above 2,000 nodes); it is used as a rank signal,
   where sampling is stable well before the absolute value is.
5. The four-arm ablation from the report design (transaction / +IP / +device / +graph) is
   not yet wired as a switchable feature-set configuration.
