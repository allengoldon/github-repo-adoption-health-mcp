"""Unit tests for Pay-Per-Event (PPE) BillingLedger."""

from __future__ import annotations

import math
import unittest

from src.billing import (
    EVENT_ACTOR_START,
    EVENT_ADOPTION_SIGNAL_EMITTED,
    EVENT_PACKAGE_DOWNLOADS_LOOKUP,
    EVENT_REPO_TELEMETRY_QUERY,
    BillingLedger,
    get_pricing_plan_dict,
    normalize_budget_micro_usd,
)


class BillingTests(unittest.TestCase):
    def test_infinite_and_nan_budget_handled_safely(self) -> None:
        self.assertIsNone(normalize_budget_micro_usd(None))
        self.assertIsNone(normalize_budget_micro_usd(float("inf")))
        self.assertIsNone(normalize_budget_micro_usd(float("nan")))

        ledger = BillingLedger(max_budget_usd=float("inf"))
        self.assertTrue(ledger.is_unlimited)
        self.assertTrue(ledger.charge(EVENT_ACTOR_START, 1))
        self.assertTrue(ledger.charge(EVENT_REPO_TELEMETRY_QUERY, 4))
        self.assertTrue(ledger.charge(EVENT_PACKAGE_DOWNLOADS_LOOKUP, 4))
        self.assertTrue(ledger.charge(EVENT_ADOPTION_SIGNAL_EMITTED, 4))
        self.assertAlmostEqual(ledger.total_usd, 0.065, places=6)
        self.assertFalse(ledger.budget_stopped)

    def test_finite_budget_soft_stop(self) -> None:
        ledger = BillingLedger(max_budget_usd=0.015)
        self.assertTrue(ledger.charge(EVENT_ACTOR_START, 1))           # $0.005
        self.assertTrue(ledger.charge(EVENT_REPO_TELEMETRY_QUERY, 1))  # $0.013
        self.assertFalse(ledger.charge(EVENT_PACKAGE_DOWNLOADS_LOOKUP, 1))  # would be $0.017
        self.assertTrue(ledger.budget_stopped)
        self.assertAlmostEqual(ledger.total_usd, 0.013, places=6)

    def test_negative_budget_raises(self) -> None:
        with self.assertRaises(ValueError):
            normalize_budget_micro_usd(-1.0)

    def test_pricing_plan_matches_contract(self) -> None:
        plan = get_pricing_plan_dict()
        prices = {e["eventName"]: e["priceUsd"] for e in plan["events"]}
        self.assertEqual(
            prices,
            {
                "actor-start": 0.005,
                "repo-telemetry-query": 0.008,
                "package-downloads-lookup": 0.004,
                "adoption-signal-emitted": 0.003,
            },
        )


if __name__ == "__main__":
    unittest.main()
