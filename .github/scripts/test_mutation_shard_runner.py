"""Exercise worker commands and rejection of stale or incomplete shard runs."""

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("mutation_shards", Path(__file__).with_name("mutation-shards.py"))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class MutationShardRunnerTest(unittest.TestCase):
    def execute(self, exit_code=0, evaluated=2, stale=False):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            plan = root / "plan.json"
            identifiers = [f"{i:032x}" for i in (1, 2)]
            plan.write_text(
                json.dumps(
                    {
                        "workspace": str(Path.cwd()),
                        "sourceDigest": "stale" if stale else "current",
                        "shards": [identifiers],
                    }
                )
            )
            summary = root / "summary.json"
            summary.write_text(json.dumps({"stats": {"totalMutantsCount": evaluated}}))
            real_path = Path

            def select_path(value="."):
                return summary if value == "mutation-summary.json" else real_path(value)

            with patch.object(module, "source_digest", return_value="current"), \
                    patch.object(module, "Path", side_effect=select_path) as path_type, \
                    patch.object(module.subprocess, "run", return_value=SimpleNamespace(returncode=exit_code)) as process, \
                    patch("sys.argv", ["mutation-shards.py", "run", "--plan", str(plan), "--shard", "1"]):
                path_type.cwd.return_value = real_path.cwd()
                result = module.main()
                return result, process.call_args

    def test_exact_ids_and_shared_coverage_are_passed(self):
        result, call = self.execute()
        self.assertEqual(0, result)
        command = call.args[0]
        self.assertIn("--coverage=mutation-coverage", command)
        self.assertIn("--skip-initial-tests", command)
        self.assertEqual([f"--id={i:032x}" for i in (1, 2)], [arg for arg in command if arg.startswith("--id=")])

    def test_infection_failure_is_preserved(self):
        self.assertEqual(7, self.execute(exit_code=7)[0])

    def test_missing_assigned_mutant_fails(self):
        self.assertEqual(1, self.execute(evaluated=1)[0])

    def test_stale_plan_never_starts_infection(self):
        result, call = self.execute(stale=True)
        self.assertEqual(1, result)
        self.assertIsNone(call)


if __name__ == "__main__":
    unittest.main()
