import unittest

from backend import advanced_range as engine


class TestAdvancedRange(unittest.TestCase):
    def start(self, scenario_id, seed=42):
        session = engine.start(scenario_id, seed=seed)
        self.addCleanup(engine.release, session["session_id"])
        return session["session_id"]

    def suitable_action(self, session_id, event_id):
        options = engine.decision_options(session_id, event_id)["options"]
        for action in options:
            result = engine.decide(session_id, event_id, action)
            if result["matches_recommendation"]:
                return action
        self.fail(f"No suitable simulated control found for {event_id}")

    def test_catalog(self):
        catalog = engine.catalog()
        self.assertEqual(
            catalog["total_scenarios"],
            len(catalog["scenarios"]),
        )
        self.assertGreaterEqual(catalog["total_scenarios"], 6)
        self.assertEqual(
            len({scenario["id"] for scenario in catalog["scenarios"]}),
            catalog["total_scenarios"],
        )

    def test_distinct_modules(self):
        modules = {
            scenario["module"]
            for scenario in engine.catalog()["scenarios"]
        }
        self.assertGreaterEqual(len(modules), 5)

    def test_evidence_gate(self):
        session_id = self.start("ransomware-response")
        with self.assertRaisesRegex(ValueError, "Inspect evidence"):
            engine.contain(session_id, "E1")

        engine.inspect(session_id, "E1")
        with self.assertRaisesRegex(ValueError, "Choose a defensive control"):
            engine.contain(session_id, "E1")

        self.suitable_action(session_id, "E1")
        status = engine.contain(session_id, "E1")["status"]
        self.assertTrue(status["events"][0]["contained"])

    def test_reproducible_experiment(self):
        session_id = self.start("phishing-breach", seed=42)
        first = engine.experiment(session_id, repeats=5)
        second = engine.experiment(session_id, repeats=5)
        self.assertEqual(first["metrics"], second["metrics"])

    def test_controls_change_outcome(self):
        session_id = self.start("ransomware-response", seed=123)
        strong_controls = engine.experiment(
            session_id,
            {
                "response_delay": 0,
                "control_effectiveness": 1,
                "detection_sensitivity": 0,
            },
            repeats=10,
        )
        weak_controls = engine.experiment(
            session_id,
            {
                "response_delay": 120,
                "control_effectiveness": 0,
                "detection_sensitivity": 0.6,
            },
            repeats=10,
        )
        self.assertLess(
            strong_controls["metrics"]["residual_impact"]["candidate_mean"],
            weak_controls["metrics"]["residual_impact"]["candidate_mean"],
        )

    def test_report_contains_defensive_decision(self):
        session_id = self.start("phishing-breach")
        engine.inspect(session_id, "E1")
        selected_action = engine.decision_options(
            session_id,
            "E1",
        )["options"][0]
        engine.decide(session_id, "E1", selected_action)

        actions = engine.report(session_id)["defensive_actions"]
        self.assertTrue(
            any(
                item["selected_action"] == selected_action
                for item in actions
            )
        )


if __name__ == "__main__":
    unittest.main()
