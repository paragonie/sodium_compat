"""Exercise the aggregate gate through its command-line interface."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class MutationMsiTest(unittest.TestCase):
    def run_gate(self, counts, minimum="80", timeouts_as_escaped=False):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            results = root / "results"
            results.mkdir()
            for shard, stats in enumerate(counts, 1):
                directory = results / f"mutation-php8.4-shard{shard}"
                directory.mkdir()
                if stats is not None:
                    (directory / "mutation-summary.json").write_text(
                        json.dumps({"stats": stats}),
                        encoding="utf-8",
                    )
            config = root / "infection.json"
            config.write_text(json.dumps({"timeoutsAsEscaped": timeouts_as_escaped}), encoding="utf-8")
            return subprocess.run(
                [sys.executable, str(Path(__file__).with_name("check-mutation-msi.py")),
                 str(results), "--php-version", "8.4", "--shards", "2",
                 "--minimum", minimum, "--config", str(config)],
                capture_output=True, text=True)

    @staticmethod
    def stats(total, killed, **changes):
        stats = dict(
            totalMutantsCount=total,
            killedCount=killed,
            escapedCount=total - killed,
            notCoveredCount=0,
            errorCount=0,
            syntaxErrorCount=0,
            skippedCount=0,
            ignoredCount=0,
            timeOutCount=0,
        )
        stats.update(changes)
        return stats

    def test_weighted_counts_instead_of_average_percentages(self):
        result = self.run_gate([self.stats(100, 100), self.stats(1, 0)])
        self.assertEqual(0, result.returncode, result.stdout)
        self.assertIn("100/101", result.stdout)
        result = self.run_gate([self.stats(1, 1), self.stats(100, 0)])
        self.assertEqual(1, result.returncode)

    def test_exact_threshold_and_just_below(self):
        counts = [self.stats(10000, 7999), self.stats(0, 0)]
        self.assertEqual(1, self.run_gate(counts).returncode)
        self.assertEqual(0, self.run_gate(counts, "79.99").returncode)

    def test_infection_detection_and_exclusion_rules(self):
        stats = self.stats(110, 70, escapedCount=10, notCoveredCount=10,
                           errorCount=3, syntaxErrorCount=2, timeOutCount=5,
                           skippedCount=7, ignoredCount=3)
        counts = [stats, self.stats(0, 0)]
        self.assertEqual(0, self.run_gate(counts).returncode)
        self.assertEqual(1, self.run_gate(counts, timeouts_as_escaped=True).returncode)

    def test_missing_shard_and_missing_summary_fail(self):
        self.assertEqual(1, self.run_gate([self.stats(100, 100)]).returncode)
        self.assertEqual(1, self.run_gate([self.stats(100, 100), None]).returncode)

    def test_invalid_counts_and_zero_total_fail(self):
        for stats in (
            self.stats(0, 0),
            self.stats(1, 2),
            self.stats(1, 1, escapedCount=-1),
            self.stats(1, 1, killedCount=True),
        ):
            with self.subTest(stats=stats):
                self.assertEqual(1, self.run_gate([stats, self.stats(0, 0)]).returncode)

    def test_invalid_threshold_fails(self):
        for minimum in ("NaN", "Infinity", "-1", "101", "oops"):
            with self.subTest(minimum=minimum):
                self.assertEqual(1, self.run_gate([self.stats(1, 1)] * 2, minimum).returncode)


if __name__ == "__main__":
    unittest.main()
