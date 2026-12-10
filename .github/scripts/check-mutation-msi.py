"""Enforce overall Infection MSI using complete, unrounded shard counts."""

import argparse
import json
import os
from decimal import Decimal, InvalidOperation
from pathlib import Path


def calculate(results, php_version, shards, timeouts_as_escaped=False):
    if shards < 1:
        raise ValueError("Shard count must be positive")
    expected = {f"mutation-php{php_version}-shard{i}" for i in range(1, shards + 1)}
    actual = {path.name for path in results.iterdir()}
    if actual != expected:
        raise ValueError(f"Shard artifacts differ: missing={sorted(expected - actual)}, unexpected={sorted(actual - expected)}")
    defeated = total = 0
    for name in sorted(expected):
        path = results / name / "mutation-summary.json"
        stats = json.loads(path.read_text(encoding="utf-8"))["stats"]
        keys = ("totalMutantsCount", "killedCount", "notCoveredCount", "escapedCount",
                "errorCount", "syntaxErrorCount", "skippedCount", "ignoredCount", "timeOutCount")
        for key in keys:
            if type(stats[key]) is not int or stats[key] < 0:
                raise ValueError(f"{path}: {key} must be a nonnegative integer")
        considered = stats["totalMutantsCount"] - stats["skippedCount"] - stats["ignoredCount"]

        detected = considered - stats["escapedCount"] - stats["notCoveredCount"]
        known_detected = sum(stats[key] for key in ("killedCount", "errorCount", "syntaxErrorCount", "timeOutCount"))
        if considered < 0 or detected < known_detected:
            raise ValueError(f"{path}: inconsistent mutant counts")
        if timeouts_as_escaped:
            detected -= stats["timeOutCount"]
        defeated += detected
        total += considered
        print(f"{name}: {detected}/{considered} mutants detected")
    if total == 0:
        raise ValueError("No scored mutants across all shards")
    return defeated, total


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("results", type=Path)
    parser.add_argument("--php-version", required=True)
    parser.add_argument("--shards", type=int, required=True)
    parser.add_argument("--minimum", required=True)
    parser.add_argument("--config", type=Path, required=True)
    args = parser.parse_args()
    try:
        minimum = Decimal(args.minimum)
        if not minimum.is_finite() or not 0 <= minimum <= 100:
            raise ValueError("Minimum MSI must be between 0 and 100")
        config = json.loads(args.config.read_text(encoding="utf-8"))
        timeouts_as_escaped = config.get("timeoutsAsEscaped", False)
        if type(timeouts_as_escaped) is not bool:
            raise ValueError("timeoutsAsEscaped must be boolean")
        defeated, total = calculate(args.results, args.php_version, args.shards, timeouts_as_escaped)
        score = Decimal(100) * defeated / total
        message = f"Total MSI: {score:.4f}% ({defeated}/{total}); minimum: {minimum}%"
        print(message)
        if os.environ.get("GITHUB_STEP_SUMMARY"):
            with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
                summary.write(message + "\n")
        # Compare counts, so a rounded-up displayed score cannot pass the gate.
        return 0 if 100 * defeated >= minimum * total else 1
    except (OSError, ValueError, KeyError, TypeError, InvalidOperation) as error:
        print(f"Cannot calculate total MSI: {error}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
