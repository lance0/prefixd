#!/usr/bin/env python3
"""Check that CI's test parts together run every target `cargo test` runs, once.

Reads the feature sets and parts from ci.yml's matrix, their cargo selectors from
the justfile and the targets from cargo, so a new test file, example or bench that
no part selects fails here, as does a part that CI no longer runs.
"""

import json
import re
import shlex
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUN = "run: just ${{ matrix.suite.recipe }}-${{ matrix.part }}\n"


def targets(metadata):
    """What an unfiltered `cargo test` runs: every tested target, then the doctests."""
    (package,) = metadata["packages"]
    for target in package["targets"]:
        kind = "lib" if "lib" in target["kind"] else target["kind"][0]
        if target["test"]:
            yield kind, target["name"]
        if target["doctest"]:
            yield "doc", target["name"]


def selected(command):
    """The target kinds one `cargo test` command runs."""
    args = shlex.split(command)
    kinds = [kind for kind in ("lib", "doc") if f"--{kind}" in args]
    plurals = {"bin": "--bins", "bench": "--benches", "example": "--examples"}
    kinds += [kind for kind, flag in plurals.items() if flag in args]
    if "--test" in args:
        if args[args.index("--test") + 1] != "*":
            raise SystemExit(f"error: {command!r} names one test file; use --test '*'")
        kinds.append("test")
    if not kinds:
        raise SystemExit(f"error: {command!r} selects no target kind")
    return kinds


def problems(metadata, commands):
    runs = [kind for command in commands for kind in selected(command)]
    for kind, name in targets(metadata):
        if runs.count(kind) != 1:
            yield f"{kind} target {name} runs {runs.count(kind)} times"


def self_test():
    def target(kind, name, test=True, doctest=False):
        return {"kind": [kind], "name": name, "test": test, "doctest": doctest}

    known = [target("lib", "a", doctest=True), target("bin", "b"), target("test", "c")]
    metadata = {"packages": [{"targets": [*known, target("bench", "d", test=False)]}]}
    unit, integration, doc = "cargo test --lib --bins", "cargo test --test '*'", "cargo test --doc"
    assert not list(problems(metadata, [unit, integration, doc]))
    assert list(problems(metadata, [unit, integration])) == ["doc target a runs 0 times"]
    assert list(problems(metadata, [unit, unit, integration, doc])) == [
        "lib target a runs 2 times",
        "bin target b runs 2 times",
    ]
    metadata["packages"][0]["targets"].append(target("example", "e"))
    assert list(problems(metadata, [unit, integration, doc])) == ["example target e runs 0 times"]
    assert selected("cargo test --benches --examples") == ["bench", "example"]


def main():
    self_test()
    workflow = (ROOT / ".github/workflows/ci.yml").read_text()
    recipes = re.findall(r"recipe: (test-[a-z]+), postgres:", workflow)
    (parts,) = re.findall(r"(?m)^        part: \[([a-z, ]+)\]$", workflow)
    if RUN not in workflow or not recipes:
        raise SystemExit("error: ci.yml no longer runs the test parts through just")
    metadata = json.loads(
        subprocess.check_output(
            ["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"], cwd=ROOT
        )
    )
    failed = False
    for recipe in recipes:
        names = [f"{recipe}-{part}" for part in parts.split(", ")]
        # `just` prints a dry run's commands on stderr.
        dry_run = subprocess.run(
            ["just", "--dry-run", *names], cwd=ROOT, text=True, capture_output=True, check=True
        )
        commands = dry_run.stderr.splitlines()
        for problem in problems(metadata, commands):
            print(f"error: {' + '.join(names)}: {problem}", file=sys.stderr)
            failed = True
        print(f"{' + '.join(names)}: {len(list(targets(metadata)))} targets")
    return failed


if __name__ == "__main__":
    sys.exit(main())
