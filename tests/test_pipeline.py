import os
import tempfile
import unittest

from ailogsim import analyzer, custody, generator


class PipelineTests(unittest.TestCase):
    def setUp(self):
        self.events = generator.generate(seed=7, noise=60)
        self.findings = analyzer.detect(self.events)

    def test_all_events_marked_synthetic(self):
        self.assertTrue(all(e["synthetic"] for e in self.events))

    def test_generation_is_deterministic(self):
        self.assertEqual(self.events, generator.generate(seed=7, noise=60))

    def test_exactly_one_finding_high_confidence(self):
        self.assertEqual(len(self.findings), 1)
        f = self.findings[0]
        self.assertEqual(f["confidence"], "high")
        self.assertTrue(all(f["stages"].values()))
        self.assertTrue(f["email_spf_fail_before"] and f["firewall_corroborated"] and f["edr_alert_seen"])

    def test_decoy_and_noise_not_flagged(self):
        result = analyzer.evaluate(self.events, self.findings)
        self.assertEqual(result["benign_flagged"], 0)
        self.assertEqual(result["recall"], 1.0)

    def test_ai_involvement_never_asserted(self):
        self.assertIn("indeterminate", self.findings[0]["ai_involvement"])
        self.assertIn("Nothing here shows whether AI", analyzer.report_markdown(self.findings))

    def test_internal_ip_helper(self):
        self.assertTrue(analyzer.is_internal("10.0.0.5"))
        self.assertFalse(analyzer.is_internal("198.51.100.24"))

    def test_custody_detects_tampering(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "logs.jsonl")
            generator.write_jsonl(self.events, p)
            rows = custody.build_records([p], "SIM-1", "Analyst A")
            self.assertEqual(custody.verify(rows), [])
            with open(p, "a") as fh:
                fh.write("tamper\n")
            self.assertEqual(custody.verify(rows), ["EV-001"])


if __name__ == "__main__":
    unittest.main()
