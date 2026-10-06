# Fraud Intelligence Graph (FIG)

A temporal fraud-intelligence platform that fuses a **financial transaction graph**, a
**digital infrastructure graph** and an **evidence graph** into one structure, traces money
across multiple hops, discovers coordinated account networks, and produces an **explainable
Investigation Priority Score** for human analysts.

> Do not investigate a transaction in isolation. Investigate the network behind the
> transaction, and preserve the evidence supporting every inference.

It does not only investigate. It **authorises**: every payment is ruled on before the money
moves, and the platform can stop it.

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
| 9 | Declarative rule engine (15 rules, versioned, suppressions) | done |
| 10 | Risk fusion → Investigation Priority Score with signal breakdown | done |
| 11 | Cross-modal network expansion (money → infrastructure → money) | done |
| 12 | Real access-log + IP-intelligence ingestion and analysis | done |
| 13 | Evaluation harness against ground truth | done |
| 14 | CLI pipeline, 237 passing tests | done |
| 15 | REST API + investigator workbench UI | done |
| 16 | ML role classifier + SHAP + separability audit | done |
| 17 | Companion payment app, live ingest, per-payment assessment | done |
| 18 | **Transaction authorisation: the platform stops payments** | done |
| 19 | **Access control: authenticated reviewers, throttled credentials** | done |
| 20 | Measured decision latency, invariants under load, CI | done |
| 21 | **Transaction-level ground truth; decisions scored; baselines; traversal aggregate** | done |
| 22 | **Payer-defect correction; harder held-out population; old-vs-hard** | done |
| 23 | Genuinely independent population (different author or real data) | not started |
| 24 | AI Investigator (tool-restricted) | not started |

## Measured results — the original generator  *(baseline, preserved)*

> **These are the results of the population built by the original generator, which
> contained the payer-selection defect documented in
> [Generator correction and robustness evaluation](#generator-correction-and-robustness-evaluation).
> They are kept because they are what was published and because the comparison
> needs them, not because they measure the detector well. Several conclusions
> drawn from them are withdrawn there. Reproduce with `--payer-model uniform`.**

Held-out population (seed `777001`, never used for tuning; thresholds were calibrated on
seed `20260819`). 4,000 accounts, 21 days, 389,450 transactions, 150 network members at
3.6% account prevalence and **547 fraudulent payments at 0.14% transaction prevalence**.

Everything below is reproducible from the repository:

```bash
python -m fig.cli --db data/holdout_v2.db evaluate --deep --train data/tuning.db
python -m fig.cli --db data/holdout_v2.db evaluate-txn --dataset data/holdout_v2 --cut 0.5
```

Each figure is marked **observed** (measured on this population), **estimated** (derived
from an observation under a stated assumption) or **unproven**.

### The evaluation was not reproducible, and the published figures were the best of a range

Before any of the results below could be trusted, one defect had to be fixed. Running
`analyse` twice on an unchanged database produced different scores. `FinancialGraph.
to_networkx` built its node list from a `set` of account ids, so node order followed
Python's per-process hash randomisation. Betweenness (k=32 pivots) and Louvain community
detection both read that order, and both are passed `seed=42` — which fixes *which
positions* are drawn, not what sits at them.

Measured: under three hash seeds on one identical graph, `betweenness` for `A-000001` came
out as 6.25e-05, 3.64e-05 and 6.23e-05, and the partition as 24, 21 and 21 communities.
Downstream that moved `betweenness` for 4,124 of 4,150 accounts and `community_size` for
all of them, and **precision@25 ranged from 0.680 to 0.760 across runs of the same pipeline
on the same data**.

Node and edge insertion are now sorted and community ids are keyed on their lowest member.
Two consecutive analyses of one database now agree on every profile field and every
priority, and `tests/test_evaluation.py::TestDeterminism` pins it.

The corrected figures, and what this README previously claimed:

| | previously published | reproducible |
|---|---:|---:|
| PR-AUC | 0.278 | **0.2607** |
| precision@25 | 0.760 | **0.720** |
| precision@50 | 0.580 | 0.580 |
| precision@100 | 0.320 | 0.320 |
| precision@250 | 0.252 | 0.252 |
| network recall@250 | 0.952 | 0.952 |
| LAYERING recall@250 | 0.218 | 0.218 |

Most figures reproduce exactly. The two that do not are the two most sensitive to the top
of the ranking, which is what the non-determinism perturbed.

### Account ranking  *(observed)*

| k | precision | recall | network recall |
|---:|---:|---:|---:|
| 25 | 0.720 | 0.120 | 0.714 |
| 50 | 0.580 | 0.193 | 0.905 |
| 100 | 0.320 | 0.213 | 0.905 |
| 250 | 0.252 | 0.420 | 0.952 |

PR-AUC 0.2607. Recall by role at k=250: COLLECTION 0.913, DISTRIBUTION 0.600, CASHOUT
0.487, LAYERING 0.218. Recall by adversarial level: L0 0.500, L1 0.519, L2 0.468, **L3
0.107** — against the most sophisticated arm, roughly nine networks in ten go undetected.

### Baselines: trivial rankers beat the full system  *(observed)*

The previous comparison was against random ordering only. Random is the weakest comparator
that exists. Five methods, all scored under one protocol — same population, same
tie-breaking, same unranked-last rule. Each feature arm's direction is chosen on the
*tuning* population and applied unchanged here, because in this data the discriminative
direction is inverted and ranking descending would have misreported the baseline.

| Method | PR-AUC | P@25 | P@50 | P@100 | P@250 | R@250 |
|---|---:|---:|---:|---:|---:|---:|
| Random (seeded) | 0.0377 | 0.000 | 0.020 | 0.060 | 0.040 | 0.067 |
| Transaction value, descending | 0.4587 | 0.640 | 0.660 | 0.650 | 0.384 | 0.640 |
| Unique counterparties, ascending | 0.7495 | 1.000 | 1.000 | 0.910 | 0.472 | 0.787 |
| Transaction count, ascending | 0.7840 | 1.000 | 1.000 | 0.910 | 0.472 | 0.787 |
| Logistic regression (49 features) | 0.9951 | 1.000 | 1.000 | 1.000 | 0.600 | 1.000 |
| **`ORDER BY out_degree ASC`** | **1.0000** | **1.000** | **1.000** | **1.000** | 0.600 | **1.000** |
| **Full system** | **0.2607** | 0.720 | 0.580 | 0.320 | 0.252 | 0.420 |

**Every baseline except random beats the full platform, and one column solves the dataset
completely.** Network members have `out_degree` 1–37; benign accounts have 38–128. There is
no overlap — not one benign account falls inside the members' range. `ORDER BY out_degree
ASC` is a perfect classifier here.

This is the same finding the ML chapter records, but stronger and applied more widely. The
conclusion there was that the classifier's PR-AUC of 0.974 described the generator rather
than a capability. The correct conclusion is broader:

> **No account-ranking number from this dataset measures the platform's capability —
> including the rule-based ones.** The population is perfectly separable by a single
> feature, so the architecture is being scored on a problem that requires none of it. That
> the full system scores 0.2607 where one SQL clause scores 1.0000 says the score is a
> property of the dataset, not of the design.

The dataset manifest's own `max_single_feature_auc` reports a reassuring 0.5256. It tests
two features. The audit tests all of them and flags seven as degenerate — and the logistic
regression still reaches 0.9951 after those seven are removed, so the separability is
distributed, not concentrated.

### Transaction authorisation  *(observed)*

The claim this platform is built around is that it rules on payments before they settle.
Until now nothing measured it: `ground_truth` is keyed by account, and no `txn_decisions`
existed on any evaluated database because batch ingestion never routes through
`Authoriser`.

Both gaps are now closed. The generator writes per-payment labels
(`ground_truth_transactions`, with `COLLECT`/`LAYER`/`CASHOUT` legs; deliberate cover
traffic is **not** counted as fraud — 2,579 transactions touch a network member and only
547 are fraud). Transactions are replayed through the production `Authoriser` against a
point-in-time cut: the state is rebuilt from the first half of the window, and the second
half is replayed against it, because the assessor reads `risk_scores` and a whole-period
score would let it judge a payment using the payee's future.

197,401 payments replayed, 295 of them fraudulent:

| ground truth | AUTHORISE | HOLD | DECLINE |
|---|---:|---:|---:|
| Legitimate (197,106) | 197,010 | 96 | 0 |
| Fraud (295) | **295** | **0** | **0** |

| metric | value |
|---|---:|
| fraud recall | **0.00%** (0 of 295) |
| fraud precision | **0.00%** (0 of 96 stopped) |
| false positive rate | 0.05% (96 of 197,106) |
| false negative rate | 100.00% |
| decision accuracy | 99.80% |
| accuracy of authorising everything | **99.85%** |

Every leg, and every adversarial level including the easiest, was stopped 0% of the time.

The threshold-free score underneath shows this is not a calibration problem:

| | median | p90 | max |
|---|---:|---:|---:|
| fraud priority | 15 | 38 | **54** |
| legitimate priority | 12 | 18 | **80** |

PR-AUC on payment priority is 0.0062 against a random baseline of 0.0015 — a weak signal,
about 4× random. The HOLD band begins at 61. **No fraudulent payment in the replay reached
54, and the highest-scoring payment in the entire window was legitimate (80).** Lowering
the threshold would not fix this; the distributions overlap with the legitimate tail above
the fraud maximum.

What this measures and what it does not: the replay passes `session=None`, because a batch
transaction has no device, address or authentication history. The assessor reports the
digital-infrastructure component as *unavailable* rather than clean, so **these figures
measure the financial and graph arms only**. The live path through FigPay carries session
telemetry and demonstrably does produce holds and declines on it — the takeover scenario
reaches priority 97 and `scripts/loadcheck.py` produces holds from OTP-linked handsets with
automation tells. Those are not a controlled comparison, because the populations differ.

The defensible reading is that **the per-payment control depends on the session telemetry,
not on the transaction graph.** That makes the companion payment app load-bearing rather
than a demonstration convenience: without its sensor there is, on this evidence, no
per-payment detection at all.

### Traversal across all 21 networks  *(observed)*

The README previously supported "cross-modal traversal recovers the rest" with one seed
account. Run over every network, from the seeds the ranking actually found at k=250:

| | value |
|---|---:|
| networks | 21 |
| networks with at least one seed | 20 |
| networks fully recovered | 17 |
| true members | 150 |
| seeds the ranking found | 63 |
| members recovered | 139 |
| **initial detection recall** | **0.420** |
| **recall after traversal** | **0.9267** |
| recall within seeded networks only | 0.9653 |

**The traversal claim holds.** Recall more than doubles, 0.42 → 0.93, and this is the one
result in the project that the architecture earns rather than the dataset — it depends on
the cross-modal edges, which no single-column ranker has.

The four networks not fully recovered are all L3, the most sophisticated arm: `NET-0012`
(0.714), `NET-0013` (0.750), `NET-0020` (0.857), and `NET-0021`, a dormant L3 network the
ranking never seeded and traversal therefore never reached (0.000). The denominator above is
all 150 members, including that network; the more flattering figure over seeded networks
only is reported beside it.

### Prevalence sensitivity  *(estimated — not observed)*

Synthetic account prevalence is 3.6%. Retail mule prevalence is nearer 0.01–0.1%. Precision
is not invariant to that. Reprojected via `precision = TPR·π / (TPR·π + FPR·(1−π))` with
TPR and FPR held at their observed values:

| k | TPR | FPR | 3.6% | 1.0% | 0.5% | 0.1% | 0.05% | 0.01% |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 25 | 0.120 | 0.00175 | 0.719 | 0.409 | 0.256 | **0.064** | 0.033 | 0.007 |
| 50 | 0.193 | 0.00525 | 0.579 | 0.271 | 0.156 | 0.036 | 0.018 | 0.004 |
| 100 | 0.213 | 0.01700 | 0.319 | 0.113 | 0.059 | 0.012 | 0.006 | 0.001 |
| 250 | 0.420 | 0.04675 | 0.251 | 0.083 | 0.043 | 0.009 | 0.005 | 0.001 |

At 0.1% prevalence, precision@25 falls from 0.719 to 0.064 — one real mule for every
fifteen accounts reviewed. These are **estimates under an assumption that holds TPR and FPR
fixed as the base rate moves**, which is generous: a rarer positive class is usually also
harder to find. They are not observations and do not predict production performance.

### Risk bands  *(observed)*

| Band | Accounts | True pos. | False pos. | Precision | Share of queue | **Share of all fraud** |
|---|---:|---:|---:|---:|---:|---:|
| CRITICAL | 24 | 17 | 7 | 0.708 | 0.7% | **11.3%** |
| HIGH | 57 | 13 | 44 | 0.228 | 1.7% | 8.7% |
| ELEVATED | 308 | 35 | 273 | 0.114 | 9.1% | 23.3% |
| MODERATE | 887 | 61 | 826 | 0.069 | 26.1% | **40.7%** |
| LOW | 2,117 | 19 | 2,098 | 0.009 | 62.4% | 12.7% |

The band labels do not describe the measured behaviour. CRITICAL is the only band with
usable precision and it contains **one fraud account in nine**. The band holding the most
fraud is MODERATE, at precision 0.069. An analyst who works only CRITICAL sees 11% of the
fraud; to reach 41% they must work 887 accounts at 7% precision. HIGH — the label most
likely to be read as actionable — is wrong three times in four.

### What the evidence now supports

- **Traversal works, and it is the architecture's own contribution.** 0.42 → 0.9267 member
  recall across all 21 networks, 17 fully recovered. Measured, not asserted.
- **The decision path is fast and its cost is measured.** p50 0 ms, p95 1 ms, p99 2 ms over
  197,401 replayed decisions against an 800 ms budget, zero breaches, none degraded.
- **The engineering invariants hold under load.** No stop without stated reasons, no score
  without a contributing factor, no balance driven negative — asserted over 400 payments by
  `scripts/loadcheck.py`, which fails the build if any breaks.
- **The evaluation is now reproducible.** Two runs of the same pipeline on the same data
  agree exactly, which was not true before.
- **The platform is closed by default.** Every endpoint serving case material requires an
  authenticated investigator; the reviewer on a release is resolved from the session.

### What remains unproven

- **Per-payment detection on transaction data.** Measured at 0% recall over 295 fraudulent
  payments. The financial and graph arms do not stop fraud at the current thresholds, and
  the score beneath them barely separates the classes.
- **Per-payment detection on session telemetry.** The live path does produce holds and
  declines, but there is no labelled population of live payments, so its accuracy is
  unmeasured. This is the most valuable missing measurement in the project.
- **That the architecture adds value over trivial ranking.** On this dataset it does not:
  one column reaches PR-AUC 1.0000 where the full system reaches 0.2607. Whether the
  architecture would add value on a harder population is untested, because no harder
  population exists yet.
- **Any account-ranking figure as a capability claim.** The population is perfectly
  separable by `out_degree`. The numbers are internally valid comparisons between
  configurations and say nothing transferable.
- **Independence of rules from the generator.** The 15 rules (the README previously said 16)
  were written against a generator by the same author. The coupling has not been mapped and
  no independent population exists.
- **L3 behaviour.** 0.107 account recall and 0% payment detection against the most
  sophisticated arm.
- **Anything about production.** No real transaction data has ever been ingested. The
  `Og Data/` files are access logs and IP enrichment — session telemetry, not payments.
- **The workbench interface.** Never rendered in a browser during this work; no browser
  driver was available. The API and served markup were verified, the visual result was not.
- **CI.** The workflows are valid YAML and have never executed. There is no git remote.

## Generator correction and robustness evaluation

The account-ranking results above were shaped by a defect in the data generator,
not only by the detector. This section documents the defect, the correction, and
what the same unchanged detector does on a population that no longer contains it.

**The original results are preserved, not replaced.** They are reproducible with
`--payer-model uniform`, which exists solely for that purpose, and a test asserts
that the legacy mode still exhibits the original artefact.

### The defect

One line in the benign generator chose who paid each inbound-stream transaction:

```python
payer = self.rng.choice(self._benign_ids)     # fig/generate/generator.py
```

A uniform draw over all 4,000 benign accounts, for every inbound transaction to
every merchant, gig worker and self-employed account. With enough such traffic,
**every benign account was drafted as somebody's payer at least 39 times** —
regardless of its own segment. Measured on the original population:

| | own outgoing activity | drafted as someone else's payer |
|---|---:|---:|
| `DORMANT` accounts (specified: 0.03 payments/day) | median **0** | median **60** |
| all benign accounts | — | min 39, median 70 |
| mule accounts | — | min 0, median 2, max **13** |

Mules were never in `_benign_ids`, so they were never drafted. That produced a
hard wall:

| population | mule out-degree | benign out-degree | benign inside the mules' range |
|---|---|---|---:|
| original | 1–37 (median 7) | 38–128 (median 73) | **0 (0.0%)** |

`ORDER BY out_degree ASC` was therefore a perfect classifier — PR-AUC 1.0000 —
and every trivial baseline beat the full system. **That was a property of one line
of the generator, not of fraud.**

### What was changed

| file | change |
|---|---|
| `fig/generate/generator.py` | `payer_model` config; each sink keeps a **stable customer circle** sized by its inbound rate, and its inbound stream draws from that circle; `_mule_consumer_traffic()` gives mules ordinary consumer payments to sinks, labelled `BENIGN` |
| `fig/generate/networks.py` | `HARD_LEVELS`; the held-out `shared_sink` topology |
| `fig/generate/generator.py` | `profile` config; `HARD_NETWORKS` |

### What was deliberately NOT changed

The 15 rules, their weights and thresholds. Risk fusion. The band boundaries.
The authorisation thresholds (HOLD 61, DECLINE 81). The traversal
implementation. Every feature definition. **The same detector was run against
every population.** `out_degree` was not removed.

### How the hard population differs

Its own seed (`888002`), never used for tuning. Same schema, same roles, same
legs, same ground truth, same evaluation interfaces.

- **A held-out topology.** `shared_sink`: several unrelated collectors draining
  into one rented exit, meeting nowhere else, arriving days apart, cashing out in
  tranches. No rule in `rules.yaml` describes it.
- **L4 present**, which the standard population never generates.
- **Every dial the coupling map flagged, moved.** `scripts/rule_coupling.py`
  showed 14 of 15 rules depend on at least one generator parameter. In
  `HARD_LEVELS`, retention rises by an order of magnitude (RULE-001, RULE-002),
  forwarding ratio falls (RULE-001/002/006/014), cover traffic rises (RULE-014),
  address and device sharing are removed (RULE-003/008/013/015), and fan-in caps
  tighten (RULE-001/006).
- **The easy arms are thinned.** L0 fell from five networks to one.

### Out-degree distributions

| population | mules | benign | overlap |
|---|---|---|---:|
| original | 1–37 (median 7) | 38–128 (median 73) | **0.0%** |
| payer-fixed | 2–33 (median 11) | 8–92 (median 36) | **42.0%** |
| hard | 14–98 (median 41) | 11–88 (median 38) | **99.8%** |

### Baselines on all three populations  *(observed)*

PR-AUC, same protocol throughout:

| Method | original | payer-fixed | hard |
|---|---:|---:|---:|
| Random (seeded) | 0.0377 | 0.0410 | 0.0464 |
| Unique counterparties | 0.7495 | 0.6766 | **0.0357** |
| Transaction count | 0.7840 | 0.7713 | **0.0472** |
| Transaction value | 0.4587 | 0.4208 | **0.0738** |
| **`out_degree`** | **1.0000** | 0.7420 | **0.0385** |
| Logistic regression | 0.9951 | 0.9928 | 0.8595 |
| **Full system** | 0.2607 | 0.3619 | **0.4769** |

On the hard population **every trivial baseline collapses to approximately
random**, and the full system is the only method that works. Giving `out_degree`
the most generous possible treatment — letting it choose its direction *after*
seeing the test labels — it reaches 0.2102, still less than half the full
system's 0.4769.

### Old versus hard  *(observed)*

| Metric | original | hard | change |
|---|---:|---:|---:|
| Account PR-AUC | 0.2607 | **0.4769** | +0.216 |
| precision@25 | 0.720 | **0.960** | +0.240 |
| precision@100 | 0.320 | **0.630** | +0.310 |
| precision@250 | 0.252 | **0.416** | +0.164 |
| recall@250 | 0.420 | **0.533** | +0.113 |
| network recall@250 | 0.952 | **1.000** | +0.048 |
| `out_degree` baseline PR-AUC | **1.0000** | **0.0385** | −0.962 |
| Transaction fraud recall | 0.00% | 1.89% | +1.89pp |
| Transaction fraud precision | 0.00% | 8.45% | +8.45pp |
| Payment-level PR-AUC | 0.0062 | 0.0209 | ×3.4 |
| Initial network recall | 0.420 | 0.533 | +0.113 |
| Post-traversal recall | 0.9267 | 0.9179 | −0.009 |

Account prevalence differs (3.61% original, 4.65% hard), and PR-AUC is
prevalence-sensitive. The random floor moved 0.0377 → 0.0464, about +23%, while
the full system moved +83%; prevalence accounts for a small part of the gain, not
most of it.

### Transaction authorisation  *(observed)*

| | original | payer-fixed | hard |
|---|---:|---:|---:|
| replayed | 197,401 | 197,727 | 209,540 |
| fraudulent | 295 | 306 | 317 |
| AUTHORISED | 197,305 | 197,638 | 209,469 |
| HELD | 96 | 89 | 71 |
| DECLINED | 0 | 0 | 0 |
| fraud recall | 0.00% | 0.00% | **1.89%** |
| fraud precision | 0.00% | 0.00% | **8.45%** |
| false positive rate | 0.05% | 0.05% | 0.03% |
| fraud priority median / max | 15 / 54 | 23 / 53 | **32 / 77** |
| legitimate priority median | 12 | **0** | **0** |

Thresholds were identical across all three. The layer still stops almost nothing
— 1.89% is not detection — but the separation is no longer flat: legitimate
payments now score a median of 0 rather than 12, and some fraud reaches 77
against a HOLD threshold of 61.

### Rule-level discrimination  *(observed)*

Firing rate on fraud divided by firing rate on legitimate traffic:

| check | original | payer-fixed | hard |
|---|---:|---:|---:|
| `payee_recently_opened` | never fired | **67.91×** | **23.36×** |
| `amount_above_history` | 15.37× | 17.76× | **20.21×** |
| `payee_fan_in` | 9.90× | 12.81× | did not fire |
| `first_time_payee` | **0.86×** | **2.45×** | **2.28×** |
| `payee_already_prioritised` | **0.31×** | **2.02×** | **2.41×** |

Both checks that measured as *anti-discriminative* on the original population
become discriminative once the defect is removed. The reason is the same line:
the uniform payer draw meant almost every legitimate payment went to a
counterparty its payer had never used, so `first_time_payee` fired on 74% of
legitimate traffic. With customer circles it fires on 31–35%. `payee_recently_opened`,
which never fired once on the original population, is the strongest check on both
corrected ones.

### Which original conclusions no longer hold

- ~~*"Every baseline except random beats the full platform."*~~ True on the
  defective population; false on the corrected one, where every trivial baseline
  falls to near random and the full system leads by an order of magnitude.
- ~~*"`ORDER BY out_degree ASC` is a perfect classifier."*~~ PR-AUC 1.0000 →
  0.0385. It was an artefact of the payer draw.
- ~~*"No account-ranking number from this dataset measures capability."*~~ Too
  strong. It was true of the original population. On the corrected populations
  the ranking numbers do discriminate between methods.
- ~~*"`first_time_payee` is anti-discriminative and actively degrades the
  ranking."*~~ Also an artefact: 0.86× → 2.45×.
- ~~*"The 0% transaction recall is a hard arithmetic ceiling."*~~ Partly an
  artefact: the defect inflated legitimate scores and capped fraud scores. Fraud
  now reaches 77.

### Which conclusions still hold

- **Traversal works and is robust.** 0.42 → 0.9267 original, 0.366 → 0.9869
  payer-fixed, 0.533 → 0.9179 hard. Every network seeded on both corrected
  populations. It survives the held-out topology and L4.
- **The authorisation layer does not stop fraud on transaction data alone.**
  0%, 0%, 1.89% across the three, with thresholds unchanged.
- **Real multivariate separability remains.** Logistic regression still reaches
  PR-AUC 0.8595 on the hard population. It is no longer 0.9951, but the
  population is not yet hard in the way real data is hard.
- **This is not independent validation.** Same author, same generator
  architecture, same rule set. The coupling is reduced and named, not removed.
- **No real transaction data has been used.**
- **The `has_telemetry` / `device_count` gap.** The case "telemetry present, no
  device recorded" occurred 6 times in 4,150 accounts originally, by luck, and
  zero times after the correction. The generator should emit device-less
  sessions deliberately at a stated rate; the test now asserts the
  representation rather than the lucky sample.


## What this is

A **transaction authorisation system**. Three parts, one job.

1. **FigPay** — a payment app carrying the real Indian rails: UPI, IMPS, NEFT and RTGS,
   each with the limits and settlement behaviour it actually has. Not a demo shell with a
   dropdown.
2. **The app is the sensor.** Every payment ships with the device that made it, the address
   it came from, and the session it was authorised in.
3. **The platform decides.** Rules and the model rule on the payment *before* the money
   moves, and the answer is binding: authorised payments settle, held ones reserve the funds
   and wait for a person, declined ones move nothing at all.

![The authorisation path: a payment submitted by the app passes through rail rules and the risk engine, which produce a binding decision before any ledger write. Authorised payments settle, held payments reserve the funds and wait for an authenticated reviewer, declined payments move nothing.](docs/authorisation-path.svg)

The ordering is the whole design. An assessment produced *after* settlement is a report
about money that has already gone; one produced before it is a control. See
`fig/risk/decision.py` for the policy, the latency budget, and the behaviour under failure.

| Priority | Outcome | What happens to the money |
|---:|---|---|
| 0–60 | `AUTHORISED` | settles now |
| 61–80 | `HELD` | reserved, not delivered; a reviewer releases or rejects it |
| 81–100 | `DECLINED` | nothing moves |

## Phones over the internet: mule chains, issued logins, access policy

Several real phones can now open **one public FigPay link**, sign in to
accounts the platform already investigates or register new ones, and move
money between each other. The workbench flags the hops as they happen.

```bash
winget install --id Cloudflare.cloudflared      # once
python dev.py --tunnel --demo                   # prints https://<name>.trycloudflare.com/app
python -m fig.cli app-login issue A-004001      # phone number + PIN, shown once
```

The workbench stays on `http://localhost:3000` and is never published. A
supervisor can also issue a login from any case page (**Issue app login**).

**Issued logins.** A generated account has no phone or PIN, so no handset could
sign in to it. An issued login is an ordinary `app_users` row; the PIN is
shown once and stored only as a salted hash. The first phone to sign in with
it binds the account as `ADDED` -- operated from a phone it was never opened
on, which the device-binding check already reports. A customer's own app
registration can never be issued over.

**Trusted client address.** `X-Forwarded-For` is never believed. With
`FIG_TRUSTED_PROXY=cloudflare`, `CF-Connecting-IP` and `CF-IPCountry` are
believed only on loopback connections, which is where cloudflared connects
from. A request reaching the port any other way gets its socket address.

**Access policy** (`fig/risk/policy.py`). Evaluated for every payment, on the
address the payment is made from:

| Condition | Outcome | Reason |
|---|---|---|
| VPN, proxy, Tor or datacenter address | DECLINED | `ANONYMISER_BLOCKED` |
| Country outside `FIG_ALLOWED_COUNTRIES` (default `IN`) | DECLINED | `GEO_BLOCKED` |
| Country cannot be established | HELD | `GEO_UNKNOWN` |

The phone is told what to do ("turn the VPN off and try again"); nothing
moves. Two refusals on one account in a day add `repeated_policy_blocks` to
its next payment. VPN detection is only as good as the provider: without an
`IPQUALITYSCORE_API_KEY` it is `LIMITED` to a bundled list of ranges, every
decision records that, and a clean payment says "VPN check limited", never
"not a VPN".

**Mule chains** (`fig/analytics/chain.py`). Every payment walks settled money
backwards: inbound payments within 24 hours whose onward amount is at least
half of what arrived. A payment that completes a chain of three or more hops
carries `mule_chain` (62 points, 66 from four hops, +10 when a hop was sent
from a phone the account was added to, +10 when one phone sent hops for two
accounts, capped at 70). A qualifying three-hop chain is held for review
whatever the timing of the hops; on its own the chain can never decline a
payment. Legitimate money moves this way too, which is why it is evidence and
the window is a setting (`FIG_CHAIN_WINDOW_HOURS`).

**Workbench.** *Chains* shows each chain hop by hop with the phone behind
each hop; *Rules & policy* lists the access policy, all 15 account rules in
words with their live firing counts, and every payment-time check with its
weight.

## The companion payment app

Chapter 8 of the design states a constraint and then declines to work around it: a
transaction reference does not carry the originating client address, because device and
network telemetry is observed at the *authentication and session* layer inside an
application backend. An independent platform cannot derive it, so in the prototype that
layer was simulated.

It is no longer simulated. **FigPay** is a working payment app that is also the
acquisition client, and the platform owns the join the design describes.

```bash
python -m fig.cli --db data/live.db init --force
python -m fig.cli --db data/live.db generate --seed 4242 --accounts 400 \
    --days 14 --start-date today-14 --out data/live
python -m fig.cli --db data/live.db ingest --source data/live
python -m fig.cli --db data/live.db analyse

python dev.py --db data/live.db --lan --demo
```

`--lan` binds every interface and prints the address to open on a phone. The app is
served by the API process itself at `/app`, on the same origin as the endpoints it calls,
so a handset on the same network needs no CORS exception and no second port. It is
dependency-free: no Node toolchain, no build step, and no secure context — which matters,
because service workers and SubtleCrypto are unavailable over plain HTTP on a private
address.

What it collects, and where each item goes:

| Observed | Stored as | Read by |
|---|---|---|
| Browser fingerprint (UA, screen, timezone, canvas, WebGL) | `devices.fingerprint_hash` | shared-device signals, behind a rarity guard |
| Client address, read from the socket | `ip_addresses`, enriched | IP-origin scoring |
| Sign-in, and every failed attempt | `sessions`, `auth_attempts` | takeover signals |
| Which accounts are on which handset | `app_device_bindings` | "added to a device it had never been on" |
| The payment | `transactions` | everything downstream |

**An account is present only on the handset it was opened on, or one it was explicitly
added to.** That is enforced in the API rather than the interface, and it is what makes
the takeover demonstration mean anything: the attacker's phone shows the victim's account
as `ADDED`, and the assessment says so.

### Per-payment assessment

Every payment is scored at the moment it is submitted, by the *same* fusion arithmetic the
account score uses (`FusionEngine.combine`), and mapped to a recommended action:

| Band | Outcome | What happens to the money |
|---|---|---|
| CRITICAL | `DECLINED` | refused; nothing moves |
| HIGH | `HELD` | reserved and stopped, pending a reviewer |
| ELEVATED, MODERATE, LOW | `AUTHORISED` | settles now |

The outcome is binding, and it is a decision about *this payment* — not a finding about the
person who attempted it. There is still no `is_fraud` column anywhere and a test still
asserts it, because stopping a transaction and accusing a human being are different claims
and the platform is only entitled to the first.

Two properties are worth calling out. **Confidence is separate from priority**: priority
says how concerning a payment is, confidence says how much of the available evidence could
actually be observed, so a HOLD resting on three of seven components is visibly weaker
than one resting on all seven. And **every check that ran is recorded even when it found
nothing**, because a cleared payment that can say "the device is the registered one, the
address matches the usual carrier, and this payee has been paid eleven times before" is
evidence, while one that is merely silent is not.

### Demonstration scenarios

```bash
python scripts/demo_scenarios.py --scenario all
```

Four scenarios, chosen to be falsifiable against each other rather than individually
impressive:

| Scenario | Result | What it tests |
|---|---|---|
| `normal` | `AUTHORISED`, priority 0 | Cold-start signals suppressed, each with a stated reason |
| `takeover` | `DECLINED`, priority 97 | New device, rented proxy, OTP after biometric and PIN failed — and **no money moves** |
| `otp_fraud` | `AUTHORISED`, priority 44 | Sending side genuinely clean; only the payee is wrong |
| `mule_ring` | six `AUTHORISED` payments | Payment-time scoring *fails*, and the network view recovers it |

`otp_fraud` is the scenario that justifies the architecture. The user's device, PIN and
connection are all genuinely theirs, so a system reading only device and address signals
cannot distinguish it from `normal`. It scores above `normal` purely on what is already
known about the payee.

`mule_ring` is the scenario that is honest about a limit. Six modest payments to a new
payee are individually unremarkable and all six clear. The ring becomes visible only when
the account-level pass re-runs and cross-modal expansion connects six accounts through two
shared handsets — pairs that never sent each other a rupee.

### Live re-scoring

Account-level analysis re-runs on a trailing-edge debounce: five seconds after a burst of
payments goes quiet, or every 25 payments, or every 20 seconds, whichever comes first. On
the 400-account demo database a full pass takes about two seconds, so the ranked queue,
the network view and the payee-side signals a new assessment reads are never more than a
few seconds stale.

### A demonstration limitation, stated plainly

Every phone behind one router presents the same NAT'd address, so origin signals would be
identical for all of them. The app's settings carry a network picker that sends a chosen
address as `X-Demo-Origin-IP`. The server honours it **only** when started with
`FIG_DEMO_MODE=1`, and every assessment built from one is stamped `SIMULATED` — in the
database, in the API, in the workbench, and in the limitations block. A simulated
observation is never allowed to look like a real one.

## Who may ask

The workbench answers questions about identifiable people: who paid whom, from
which handset, at which address, and why the platform thought a payment was
worth stopping. Everything under `/api/` therefore requires a signed-in
investigator, with three exceptions — the health probe, the sign-in endpoints
themselves, and the companion app's own routes, which carry a customer wallet
session that is checked against that customer's account.

```bash
python -m fig.cli investigator add --username you
python -m fig.cli investigator list
```

There is no default credential in any deployment. A fresh database has no
accounts, and the sign-in page says so rather than silently rejecting
everything.

**Demonstration mode is the one exception, and it is gated and labelled.** With
`FIG_DEMO_MODE` set — the same flag that gates the simulated-origin header —
the platform creates two accounts of its own, `demo-analyst` and
`demo-supervisor`, and the sign-in page offers them as click-to-fill buttons so
a demonstration is not a memory test. Two roles rather than one, because the
difference is worth showing: the analyst can release a held payment and gets a
403 from the account-creation endpoint that the supervisor does not.

Three things are true of that roster and each is pinned by a test. It does not
exist outside demonstration mode. It never names a real account, because a
sign-in form that enumerates its users is a staff directory. And no real
password appears on it or could — they are PBKDF2 hashes the server cannot
reverse, so what the page shows is a value the platform *chose*, never one
somebody trusted it with.

**The reviewer is no longer something the client says it is.** This is the
defect the rest of the section exists to fix. `POST /api/live/held/{id}/release`
moves real money out of a reservation, and it used to take `reviewer_id` as a
field in the request body and write whatever string arrived into the audit
trail. Anyone who could reach the port could release anybody's held payment and
sign for it as anybody. The platform's own argument — that a decision nobody is
named for cannot be appealed — was being carried by a text box. The reviewer is
now resolved from the authenticated session and written by the server, and
`tests/test_authorisation.py` asserts that a `reviewer_id` in the body is
ignored.

Three more things follow from the same reasoning:

- **The gate is a deny-list, not an allow-list.** Everything under `/api/` needs
  a session unless it appears in one of two named sets. A route added next month
  is protected because nobody did anything, rather than exposed because somebody
  forgot. A test asserts the default rather than the current contents of the
  sets.
- **Credentials travel in headers, never in URLs.** The wallet session moved
  from `?session_id=` to `X-FIG-Session`. A token in a URL is copied into the
  access log, the browser history and the `Referer` sent to wherever the user
  clicks next — three places nobody treats as credential storage, in a platform
  whose entire thesis is that session telemetry is evidence worth protecting.
- **Sign-in is throttled, and the throttle is recorded.** `auth_attempts` already
  made a credential-stuffing run *visible* to the assessor; visibility is not a
  defence. Answering every request in the run at line speed while writing it
  down produces an excellent account of how the attacker succeeded. Investigator
  failures are kept in a separate table from customer ones, because
  `auth_attempts` is an *input to the fraud assessor* and an analyst mistyping
  their own password is not evidence about any customer.

Tokens are stored as SHA-256, never in clear: a database dump does not hand its
reader a working session, for the same reason `app_users` stores a PIN hash
rather than a PIN.

## How long the decision takes

The authorisation design rests on an ordering claim — the decision happens
*before* the money moves — and an ordering claim with no measured distribution
behind it is a design intention rather than a result. `txn_decisions.latency_ms`
has recorded the cost of every decision since the table existed; what was
missing was any way to read the distribution back.

```bash
python scripts/loadcheck.py --wallets 24 --payments 400
python -m fig.cli latency
```

400 payments, 24 wallets, six of them also on a second OTP-linked handset
carrying automation tells — constructed so the stop path is actually exercised
rather than left to whether a rescore happened to land mid-run:

| arm | n | p50 | p95 | p99 | max |
|---|---:|---:|---:|---:|---:|
| overall | 384 | 3 ms | 5 ms | 9 ms | 65 ms |
| AUTHORISED | 304 | 3 ms | 5 ms | 8 ms | 13 ms |
| HELD | 77 | 2 ms | 5 ms | 65 ms | 65 ms |
| DECLINED | 3 | 2 ms | 4 ms | 4 ms | 4 ms |

**Nothing exceeded the 800 ms budget**, and no decision was taken while
degraded. Percentiles are nearest-rank rather than interpolated: every figure
above is a latency some decision actually took, which is the honest form for a
claim about worst-case behaviour.

Three qualifications, because the numbers are only worth what they state. This
is a single process over an in-memory transport, so it measures the decision
path and not a network. It is the traffic this harness generates, not production
load — `latency_report` says so in its own `basis` field rather than relying on
a reader to remember. And the absolute figures move with what else the machine
is doing: a run taken while this laptop was busy produced a p95 of 16 ms and a
max of 206 ms. The number that carries the argument is not 3 ms, it is the two
orders of magnitude between any of these and the budget.

The same run asserts the four properties the platform claims, over payments
nobody chose: no stop without stated reasons, no score without a contributing
factor, no decision past the deadline, no balance driven negative. It exits
non-zero if any of them breaks, which is what makes it a check rather than a
demonstration.

## Machine learning, and what it found

Stage 16 is built: a LightGBM classifier over the behavioural profile features,
isotonic-calibrated, with exact SHAP attributions rendered as sentences so a model
contribution reads like a rule contribution.

It is **off by default**, and that default is the result.

```bash
python -m fig.ml.train --db data/tuning.db --holdout data/holdout_fresh.db
python -m fig.cli --db data/holdout_fresh.db analyse --with-model
```

| Arm | PR-AUC | p@25 | p@250 | network recall @250 |
|---|---:|---:|---:|---:|
| Rules + detectors + IP origin | 0.279 | 0.760 | 0.252 | 0.952 |
| ... plus the classifier | **0.974** | **1.000** | 0.596 | 1.000 |

A PR-AUC of 0.974 is not a success. It is evidence that **the synthetic population is
separable**, and the ablation above measures the generator rather than any capability that
would transfer to real payments.

The shortcut was found by a per-feature audit (`fig/ml/audit.py`) added for exactly this
purpose. In the *original* population every network member had an out-degree of 37 or below
and every benign account 38 or above, with no overlap at all; `ip_count` and `k_core`
behaved the same way. Seven features separated the classes almost perfectly on their own and
were excluded from training automatically.

**The out-degree half of that finding was a generator defect, not a property of the fraud.**
It is documented and corrected below; on the corrected population `out_degree` is no longer
degenerate and falls to a baseline PR-AUC of 0.0385. The audit itself was right and remains
the mechanism that caught the problem — but a classifier still reaches PR-AUC 0.8595 on the
harder population, so the separability is reduced rather than removed and the layer stays
off. The score survives their exclusion, which is what shows the problem is the
dataset rather than a handful of columns.

The dataset manifest already carries a `max_single_feature_auc` check, and it reports a
reassuring 0.52. **It only tests two features.** The audit tests all of them, which is
what that reassurance needed in order to mean anything.

So the honest position: the ML layer is implemented, calibrated, explainable and wired
into fusion, and it cannot be evaluated until the generator produces a population that is
actually hard. Making benign accounts as sparse and as varied as real ones is the next
piece of work, and `tests/test_ml.py` pins the current finding so that fixing the
generator shows up as a failing test.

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

That is an argument from where the seams are, not a demonstration: the swap has not been
performed, and this README does not claim it has. One part is known not to port cleanly and
is worth naming rather than discovering later — the append-only guards are written inline in
SQLite trigger bodies, where PostgreSQL wants the same guard as a PL/pgSQL function the
trigger calls. Identical enforcement, different syntax.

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
python -m fig.cli investigator add --username you   # before opening the workbench
```

Runtime on 4,000 accounts / 390k transactions: generate 8s, ingest 17s, analyse 46s.

### Investigator workbench

```bash
cd web && npm install          # once
cd ..
python dev.py                  # backend + frontend together
```

Then open <http://127.0.0.1:3000> and sign in. `python dev.py --prod` serves the
production build; `--db` selects the database.

The workbench opens closed: with no account the sign-in page says so and prints
the command that creates one, rather than rejecting every credential and
explaining nothing. `python dev.py --demo` generates an account and prints its
password once — generated per database, never a shipped default.

The frontend is **Next.js 16 + React 19 + TypeScript + Tailwind 4**, with
**Cytoscape** for the network graph, as specified in the system design. It
proxies `/api` to the FastAPI backend so the browser sees one origin.

A dependency-free fallback client is also served directly by FastAPI at
`python -m fig.cli serve` → <http://127.0.0.1:8642>. It renders the same seven
views with no Node toolchain required, which is useful for a machine that has
Python but not npm.

Nine views, each addressable by URL (`/case/A-004002`, `/network/A-004001`,
`/transaction/TXL-C848123F7B9D`, `/trace?seed=TX00166753&policy=FIFO`):

| View | Purpose |
|---|---|
| Dashboard | Counts, band distribution, rules firing, top of queue |
| **Live** | Payments as they arrive, with the action assessed at submission |
| Queue | Ranked queue, filterable by band and account |
| Case | Reasons first, then score, components, profile, recent movement |
| **Transaction** | One payment: ranked reasons, action, confidence, session, device, address, payee, checks that found nothing, limitations |
| Trace | Money flow with attribution policy and completeness stated |
| Network | Cross-modal graph: money, shared-device and shared-address edges |
| Intel | Digital-origin analysis over session telemetry |
| Evaluation | Ranked-queue quality against ground truth |

The Live view polls rather than streams. A websocket is the obvious choice and the wrong
one: the assessment is written synchronously before the payment response returns, so there
is no event to push that a two-second poll does not already catch, and a poll degrades to
a stale screen rather than a silent one when the backend restarts.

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

- **The platform rules on payments, never on people.** It stops money — that is the point —
  but `DECLINED` is a decision about one transaction, not a finding that a person committed
  fraud. There is no `is_fraud` column anywhere in the schema and a test asserts it, because
  the platform is not entitled to the second claim and a field that existed would eventually
  be filled. The customer message is checked in test for accusatory language.
- **No stop without stated reasons.** A decision that would halt a payment with an empty
  reason list is refused before it is written. A payment stopped for reasons nobody wrote
  down cannot be explained to the person it was stopped for, and cannot be appealed.
- **Every stop reaches a human, and the human is named by the server.** Held payments appear
  in a work queue with a release path, and a release requires an authenticated reviewer and a
  written reason. The reviewer is resolved from the session, not read out of the request: a
  name the caller could type is a form field, not an identity, and a test asserts that a
  `reviewer_id` in the body is ignored. An automated control with no route to a person is not
  a control, it is a wall — and one whose audit trail anybody can sign is not accountable.
- **Case material is closed by default.** Everything under `/api/` requires a signed-in
  investigator unless it is named in one of two exemption sets, so a route added later is
  protected by inaction rather than exposed by oversight. Credentials travel in headers, never
  in URLs, and sign-in is rate limited — `auth_attempts` made credential stuffing visible, and
  visibility is not a defence.
- **The failure behaviour is chosen, not accidental.** When the risk engine cannot answer in
  time, payments under a value ceiling are let through and larger ones are held — and the
  decision records that it was taken while degraded.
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
- **The projection has a ceiling, and reaching it is an answer.** The graph is rebuilt from
  the store on every pass, so it does not leak — but it grows with the history behind it,
  and nothing was watching. It now refuses to build past a configured size rather than
  truncating to fit: a money trail that stopped at the edge of what happened to be retained
  would still report itself as complete, which is the one thing the traversal layer exists
  not to do. The refusal names the remedy, and the remedy is real — the projection takes a
  time window. `/api/health` and `fig status` report the distance to the ceiling, because a
  limit whose approach is invisible is one that gets discovered by hitting it.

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
  evaluate.py        account-ranking evaluation harness
  evaluate_txn.py    authorisation decisions replayed and scored
  evaluate_depth.py  traversal aggregate, prevalence sensitivity, risk bands
  baselines.py       trivial rankers under the same protocol
  cli.py             command-line pipeline
  api/               FastAPI app + dependency-free fallback client
    security.py      rate limiting, response headers, credential derivation
    investigators.py workbench accounts, sessions, the reviewer identity
rules/rules.yaml     declarative rule definitions
web/                 Next.js frontend (App Router, TypeScript, Tailwind, Cytoscape)
  src/app/           routes: dashboard, queue, case, trace, network, intel, evaluation
  src/components/    Shell, CaseView, NetworkView, NetworkGraph, QueueTable, ui
  src/lib/           typed API client, response types, formatters
dev.py               runs backend and frontend together
scripts/
  demo_scenarios.py  the four falsifiable demonstrations
  loadcheck.py       invariants under load; prints the latency distribution
.github/workflows/   the suite, the invariants, the documented pipeline
tests/               237 tests, including access control, evaluation, generator
data/                generated datasets and databases (git-ignored)
```

## Known limitations

1. **Residual separability, reduced but not removed.** The original population was
   perfectly separable by `out_degree` (AUC 0.0000, no overlap); that was a generator
   defect and is corrected. The per-feature audit now flags **1 degenerate feature of 46**
   on the hard population, down from 8 of 48, and `out_degree` is "ok" at AUC 0.6000. But a
   plain logistic regression still reaches PR-AUC **0.8595** there *after* the audit's seven
   exclusions, so the separability is distributed across many features rather than sitting
   in any one of them, and no single-feature audit can find it. The one remaining degenerate
   feature is `account_age_days` (AUC 0.0184): its ranges overlap 61%, but mules cluster at
   a median age of 27 days against 725 for benign accounts, because `NetworkBuilder` only
   ever creates *new* mule accounts. Real operations also use bought and compromised old
   accounts, and this generator cannot produce that case.
2. **The authorisation layer stops no fraud on transaction data alone.** 0 of 295 fraudulent
   payments held or declined; 96 legitimate payments held. No fraudulent payment exceeded
   priority 54 against a HOLD threshold of 61. The live path with session telemetry does
   produce stops, but no labelled population of live payments exists, so its accuracy is
   unmeasured.
3. Layering accounts are poorly found by per-account scoring (recall 0.218). They are
   recovered by traversal, which is measured across all 21 networks: 0.42 → 0.9267.
4. Thresholds are calibrated for a retail population. The calibration note in `rules.yaml`
   records why absolute infrastructure thresholds do not transfer between populations: a
   rule keyed to "10+ addresses" fired on 3,937 retail accounts at precision 0.002.
5. Evaluation uses controlled data with known ground truth, and no real transaction data has
   ever been ingested. The `Og Data/` files are access logs and IP enrichment — session
   telemetry, not payments.
6. Betweenness centrality is sampled (k=32 above 2,000 nodes). The sample is now stable
   across processes; it was not before, and that made the whole evaluation irreproducible.
9. **Nothing here is independent validation.** The correction, the harder population and
   the rules all come from the same author and the same generator architecture. The
   coupling is measured and reduced; it is not removed.
10. The generator no longer emits the "telemetry present, no device recorded" case at all.
   It occurred 6 times in 4,150 accounts originally, by luck. Emitting it deliberately at a
   stated rate is outstanding work; the test now asserts the representation rather than the
   lucky sample.
7. The four-arm ablation from the report design (transaction / +IP / +device / +graph) is
   not yet wired as a switchable feature-set configuration.
8. The workbench has not been visually verified in a browser, and CI has never executed —
   there is no git remote.
