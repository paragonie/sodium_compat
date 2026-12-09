"""Verify that fine-grained shards preserve the complete mutant population."""

import importlib.util
import unittest
from collections import Counter
from pathlib import Path

spec = importlib.util.spec_from_file_location("mutation_shards", Path(__file__).with_name("mutation-shards.py"))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class MutationShardsTest(unittest.TestCase):
    @staticmethod
    def row(number, source="src/Core/Curve25519.php", mutator="Plus"):
        return {"id": f"{number:032x}", "mutator": {"originalFilePath": source, "mutatorName": mutator}}

    def test_large_file_is_distributed_without_loss_or_duplicates(self):
        rows = [self.row(i) for i in range(1, 1002)]
        rows += [self.row(i, "src/Core/MLDSA/Ring.php") for i in range(1002, 1036)]
        shards = module.partition({"stats": {"totalMutantsCount": len(rows)}, "escaped": rows}, "", 8)
        assigned = [identifier for shard in shards for identifier in shard]
        self.assertEqual(Counter(row["id"] for row in rows), Counter(assigned))
        self.assertLessEqual(max(map(len, shards)) - min(map(len, shards)), 1)
        heavy_ids = {row["id"] for row in rows[:1001]}
        heavy_counts = [len(heavy_ids.intersection(shard)) for shard in shards]
        self.assertLessEqual(max(heavy_counts) - min(heavy_counts), 1)

    def test_skipped_and_ignored_are_retained(self):
        ignored, skipped = self.row(1), self.row(2)
        catalogue = {"stats": {"totalMutantsCount": 2}, "ignored": [ignored], "escaped": []}
        text = f"1) src/Core/Curve25519.php:20    [M] Plus [ID] {skipped['id']}\n"
        shards = module.partition(catalogue, text, 2)
        self.assertEqual({ignored["id"], skipped["id"]}, {item for shard in shards for item in shard})

    def test_text_and_json_overlap_is_not_double_counted(self):
        row = self.row(1)
        catalogue = {"stats": {"totalMutantsCount": 1}, "escaped": [row]}
        text = f"1) src/Core/Curve25519.php:20    [M] Plus [ID] {row['id']}\n"
        self.assertEqual([[row["id"]]], module.partition(catalogue, text, 1))

    def test_missing_mutants_fail(self):
        with self.assertRaises(ValueError):
            module.partition({"stats": {"totalMutantsCount": 2}, "escaped": [self.row(1)]}, "", 1)

    def test_empty_shards_fail(self):
        catalogue = {"stats": {"totalMutantsCount": 1}, "escaped": [self.row(1)]}
        for count in (0, 2):
            with self.subTest(count=count), self.assertRaises(ValueError):
                module.partition(catalogue, "", count)

    def test_assignment_is_independent_of_report_order(self):
        rows = [self.row(i) for i in range(1, 21)]
        forward = {"stats": {"totalMutantsCount": 20}, "escaped": rows}
        backward = {"stats": {"totalMutantsCount": 20}, "escaped": rows[::-1]}
        self.assertEqual(module.partition(forward, "", 8), module.partition(backward, "", 8))


if __name__ == "__main__":
    unittest.main()
