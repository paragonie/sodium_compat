"""Partition Infection's dry-run catalogue, including large files, exactly once."""

import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path


def source_digest():
    digest = hashlib.sha256()
    paths = sorted(Path("src").rglob("*.php"))
    paths += [Path("infection.json.dist"), Path("composer.lock")]
    for path in paths:
        digest.update(path.as_posix().encode())
        digest.update(path.read_bytes())
    return digest.hexdigest()


def partition(catalogue, text, count):
    if count < 1:
        raise ValueError("Shard count must be positive")
    mutants = {}

    def add(identifier, source, mutator):
        if not re.fullmatch(r"[0-9a-f]{32}", identifier):
            raise ValueError(f"Invalid mutant ID: {identifier}")
        value = (source, mutator)
        if identifier in mutants and mutants[identifier] != value:
            raise ValueError(f"Conflicting mutant ID: {identifier}")
        mutants[identifier] = value

    for category, rows in catalogue.items():
        if category == "stats":
            continue
        if not isinstance(rows, list):
            raise ValueError(f"Unexpected catalogue category: {category}")
        for row in rows:
            mutator = row["mutator"]
            add(row["id"], mutator["originalFilePath"], mutator["mutatorName"])
    for match in re.finditer(r"^\d+\) (.+):\d+\s+\[M\] (\S+) \[ID\] ([0-9a-f]{32})\s*$", text, re.MULTILINE):
        source, mutator, identifier = match.groups()
        add(identifier, source, mutator)
    if len(mutants) != catalogue["stats"]["totalMutantsCount"]:
        raise ValueError("Catalogue is incomplete or contains duplicate IDs")
    if len(mutants) < count:
        raise ValueError("Not enough mutants for nonempty shards")
    shards = [[] for _ in range(count)]
    for index, identifier in enumerate(sorted(mutants, key=lambda key: (*mutants[key], key))):
        shards[index % count].append(identifier)
    return shards


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    plan = commands.add_parser("plan")
    plan.add_argument("--catalogue", type=Path, required=True)
    plan.add_argument("--text-log", type=Path, required=True)
    plan.add_argument("--shards", type=int, required=True)
    plan.add_argument("--output", type=Path, required=True)
    run = commands.add_parser("run")
    run.add_argument("--plan", type=Path, required=True)
    run.add_argument("--shard", type=int, required=True)
    args = parser.parse_args()
    try:
        if args.command == "plan":
            shards = partition(json.loads(args.catalogue.read_text()), args.text_log.read_text(), args.shards)
            data = {"workspace": str(Path.cwd()), "sourceDigest": source_digest(), "shards": shards}
            args.output.write_text(json.dumps(data), encoding="utf-8")
            for number, identifiers in enumerate(shards, 1):
                print(f"Shard {number}/{len(shards)}: {len(identifiers)} mutants")
            return 0
        data = json.loads(args.plan.read_text())
        if data["workspace"] != str(Path.cwd()) or data["sourceDigest"] != source_digest():
            raise ValueError("Workspace, source, config or dependencies differ from the catalogue")
        if not 1 <= args.shard <= len(data["shards"]):
            raise ValueError("Shard index out of range")
        identifiers = data["shards"][args.shard - 1]
        if not identifiers:
            raise ValueError("Empty shard would run all mutants")
        result = subprocess.run([
            "composer", "mutation-test", "--", "--coverage=mutation-coverage",
            "--skip-initial-tests", *(f"--id={identifier}" for identifier in identifiers),
        ])
        summary = json.loads(Path("mutation-summary.json").read_text())
        if summary["stats"]["totalMutantsCount"] != len(identifiers):
            raise ValueError("Infection did not evaluate exactly the assigned number of mutants")
        return result.returncode
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"Cannot prepare/run mutation shard: {error}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
