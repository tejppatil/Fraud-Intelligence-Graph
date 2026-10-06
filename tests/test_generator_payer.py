"""Regression tests for the payer-selection defect.

One line in the benign generator drew the payer of every inbound-stream
transaction uniformly from all benign accounts:

    payer = self.rng.choice(self._benign_ids)

Three separate conclusions in this project turned out to be artefacts of it.

  * Every benign account was drafted as somebody's payer at least 39 times,
    which put a floor under benign out-degree that no mule could reach. That
    made `ORDER BY out_degree ASC` a perfect classifier and made every trivial
    baseline beat the full system.
  * A `DORMANT` account, specified at 0.03 payments a day, had a median
    out-degree of 60 of which its own behaviour contributed zero. The benign
    segments were far more homogeneous than their own definitions.
  * Because the draw was uniform, legitimate payments almost always went to a
    counterparty the payer had never used, so `first_time_payee` fired on 74% of
    legitimate traffic and measured as anti-discriminative.

These tests pin the *semantics* of the correction, not any metric. None of them
asserts a PR-AUC or a precision, because the point of the fix is to stop the
dataset deciding those numbers.
"""
from __future__ import annotations

import collections

import pytest

from fig.generate import Generator, GeneratorConfig

SEED = 20260926
SMALL = dict(n_accounts=900, n_days=14)


def build(**kwargs) -> Generator:
    gen = Generator(GeneratorConfig(seed=SEED, **SMALL, **kwargs))
    gen.run()
    return gen


def out_degree(gen: Generator) -> dict[str, int]:
    seen: dict[str, set[str]] = collections.defaultdict(set)
    for t in gen.transactions:
        seen[t["src_account_id"]].add(t["dst_account_id"])
    return {a: len(v) for a, v in seen.items()}


@pytest.fixture(scope="module")
def fixed() -> Generator:
    return build()


@pytest.fixture(scope="module")
def legacy() -> Generator:
    return build(payer_model="uniform")


class TestPayerSelection:
    def test_mule_accounts_can_pay_a_sink(self, fixed):
        """They were structurally excluded before, which is not realistic.

        Sink customer circles are drawn during population build, before any mule
        account exists, and the old uniform pool was benign-only. Either way a
        mule could never appear as an ordinary customer of a merchant -- and a
        mule that never buys anything is a mule with an implausibly clean
        profile.
        """
        mules = {g["account_id"] for g in fixed.ground_truth}
        sinks = {a["account_id"] for a in fixed.accounts
                 if a.get("segment") in ("MERCHANT", "GIG_WORKER", "SELF_EMPLOYED")}
        paid = {t["src_account_id"] for t in fixed.transactions
                if t["dst_account_id"] in sinks and t["src_account_id"] in mules}
        assert paid, "no mule account ever paid a sink"

    def test_mules_do_not_get_a_floor_of_their_own(self, fixed):
        """The correction must not replace one artefact with its mirror image."""
        mules = [g["account_id"] for g in fixed.ground_truth]
        sinks = {a["account_id"] for a in fixed.accounts
                 if a.get("segment") in ("MERCHANT", "GIG_WORKER", "SELF_EMPLOYED")}
        per_mule = collections.Counter()
        for t in fixed.transactions:
            if t["dst_account_id"] in sinks and t["src_account_id"] in mules:
                per_mule[t["src_account_id"]] += 1
        counts = [per_mule.get(m, 0) for m in mules]
        assert min(counts) == 0, (
            "if every mule pays a sink, consumer traffic has become a signature"
        )
        assert max(counts) > 0

    def test_benign_accounts_have_no_universal_out_degree_floor(self, fixed, legacy):
        """The defect, stated as a test.

        Under the old draw every benign account was somebody's payer dozens of
        times, so the minimum benign out-degree sat far above zero. A population
        in which the quietest account is as connected as a busy one is not a
        varied population.
        """
        for gen, label, floor in ((legacy, "legacy", 20), (fixed, "fixed", 20)):
            mules = {g["account_id"] for g in gen.ground_truth}
            deg = out_degree(gen)
            benign = [deg.get(a["account_id"], 0) for a in gen.accounts
                      if a["account_id"] not in mules]
            if label == "legacy":
                assert min(benign) > floor, (
                    "this asserts the defect still exists in the legacy mode, "
                    "which is what keeps the published baseline reproducible"
                )
            else:
                assert min(benign) < floor, (
                    f"benign out-degree still has a floor of {min(benign)}"
                )

    def test_a_dormant_account_is_actually_dormant(self, fixed):
        """Its own specification is 0.03 payments a day. It should look like it."""
        mules = {g["account_id"] for g in fixed.ground_truth}
        deg = out_degree(fixed)
        dormant = [deg.get(a["account_id"], 0) for a in fixed.accounts
                   if a.get("segment") == "DORMANT" and a["account_id"] not in mules]
        busy = [deg.get(a["account_id"], 0) for a in fixed.accounts
                if a.get("segment") == "SELF_EMPLOYED" and a["account_id"] not in mules]
        assert dormant, "the population should contain dormant accounts"
        med = sorted(dormant)[len(dormant) // 2]
        busy_med = sorted(busy)[len(busy) // 2]
        assert med < busy_med, (
            "the quietest segment must be quieter than the busiest one; under "
            "the defect both were drafted into the same uniform activity"
        )

    def test_the_classes_are_no_longer_perfectly_separated_by_out_degree(
            self, fixed, legacy):
        """Structural, not a metric: the ranges must actually intersect.

        This asserts overlap, not a score. A dataset whose classes occupy
        disjoint ranges of one feature cannot measure a detector, whatever the
        detector does.
        """
        for gen, label, want_overlap in ((legacy, "legacy", False),
                                         (fixed, "fixed", True)):
            mules = {g["account_id"] for g in gen.ground_truth}
            deg = out_degree(gen)
            m = [deg.get(a, 0) for a in mules]
            b = [deg.get(a["account_id"], 0) for a in gen.accounts
                 if a["account_id"] not in mules]
            overlap = sum(1 for v in b if min(m) <= v <= max(m))
            if want_overlap:
                assert overlap > 0, "the ranges still do not intersect"
            else:
                assert overlap == 0, (
                    "the legacy mode should still show the original artefact"
                )


class TestDeterminismAndSemantics:
    def test_generation_is_deterministic_under_a_fixed_seed(self):
        a, b = build(), build()
        assert len(a.transactions) == len(b.transactions)
        assert [t["transaction_id"] for t in a.transactions][:500] == \
            [t["transaction_id"] for t in b.transactions][:500]
        assert [(t["src_account_id"], t["dst_account_id"], t["amount_paise"])
                for t in a.transactions] == \
            [(t["src_account_id"], t["dst_account_id"], t["amount_paise"])
             for t in b.transactions]

    def test_the_legacy_mode_still_reproduces_its_own_output(self):
        a, b = build(payer_model="uniform"), build(payer_model="uniform")
        assert [t["transaction_id"] for t in a.transactions] == \
            [t["transaction_id"] for t in b.transactions]

    def test_transaction_ground_truth_survives_the_change(self, fixed):
        ids = {t["transaction_id"] for t in fixed.transactions}
        labels = fixed.ground_truth_transactions
        assert labels, "the population should still carry per-payment labels"
        assert all(row["transaction_id"] in ids for row in labels)
        assert {row["leg"] for row in labels} <= {"COLLECT", "LAYER", "CASHOUT"}

    def test_consumer_traffic_is_not_labelled_as_fraud(self, fixed):
        """A mule buying groceries is not a laundering leg."""
        mules = {g["account_id"] for g in fixed.ground_truth}
        sinks = {a["account_id"] for a in fixed.accounts
                 if a.get("segment") in ("MERCHANT", "GIG_WORKER", "SELF_EMPLOYED")}
        labelled = {row["transaction_id"] for row in fixed.ground_truth_transactions}
        consumer = {t["transaction_id"] for t in fixed.transactions
                    if t["src_account_id"] in mules
                    and t["dst_account_id"] in sinks
                    and t.get("leg") == "BENIGN"}
        assert consumer, "mules should make some ordinary payments"
        assert not (consumer & labelled), (
            "consumer traffic must not enter the fraud label set"
        )

    def test_networks_legs_and_roles_are_still_assigned(self, fixed):
        assert fixed.ground_truth, "network membership must survive"
        networks = {g["network_id"] for g in fixed.ground_truth}
        assert len(networks) > 1
        assert all(g["role"] != "BENIGN" for g in fixed.ground_truth)
        assert {g["sophistication"] for g in fixed.ground_truth} <= {
            "L0", "L1", "L2", "L3", "L4"}
        for row in fixed.ground_truth_transactions:
            assert row["network_id"] in networks


class TestHardProfile:
    def test_the_hard_profile_uses_the_held_out_topology_and_l4(self):
        gen = build(profile="hard")
        templates = {g["template"] for g in gen.ground_truth}
        levels = {g["sophistication"] for g in gen.ground_truth}
        assert "shared_sink" in templates, (
            "the held-out topology must actually appear in the population"
        )
        assert "L4" in levels, "L4 must be present as a genuinely held-out arm"

    def test_the_hard_profile_moves_the_dials_the_rules_depend_on(self):
        from fig.generate.networks import HARD_LEVELS, LEVELS
        for level in ("L1", "L2", "L3"):
            assert HARD_LEVELS[level].retention[0] > LEVELS[level].retention[0]
            assert HARD_LEVELS[level].forward_ratio[0] < LEVELS[level].forward_ratio[0]
            assert HARD_LEVELS[level].cover_txns > LEVELS[level].cover_txns

    def test_the_hard_profile_is_deterministic(self):
        a, b = build(profile="hard"), build(profile="hard")
        assert [(t["src_account_id"], t["dst_account_id"], t["amount_paise"])
                for t in a.transactions] == \
            [(t["src_account_id"], t["dst_account_id"], t["amount_paise"])
             for t in b.transactions]

    def test_the_standard_profile_is_unchanged_by_the_hard_one_existing(self):
        from fig.generate.generator import DEFAULT_NETWORKS
        cfg = GeneratorConfig(seed=SEED, **SMALL)
        assert cfg.profile == "standard"
        assert cfg.networks == DEFAULT_NETWORKS
