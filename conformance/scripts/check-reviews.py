#!/usr/bin/env python3
"""Checks which of a plan's modules ended in REVIEW.

The suite's run-test-plan.py accepts REVIEW as a result: a module that
ends on a page of the server's own asks for a screenshot, and a person to
look at it. unblock-implicit-callback.py uploads a blank one, so a module
that ends in REVIEW without anyone expecting it would pass unnoticed. This
fails unless the modules that did are exactly the ones listed in
conformance/server/expected-reviews-<configuration>.json.

Usage:
    check-reviews.py <configuration> < <run-test-plan.py's log>
"""
import json
import re
import sys
from pathlib import Path

ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
PREFIX = "expected-reviews-"
EXPECTED_FILES = {
    path.stem.removeprefix(PREFIX): path
    for path in (Path(__file__).resolve().parents[1] / "server").glob(PREFIX + "*.json")
}


def module_result(line):
    """The module and the result in one of run-test-plan.py's per-module
    lines, "Test [1:2] <module>[<variant>] <id> <status> - result
    <result>. ...", and None for any other line."""
    words = ANSI_RE.sub("", line).split()
    if "Test" not in words:
        return None
    fields = words[words.index("Test"):][:8]
    if len(fields) < 8 or fields[5:7] != ["-", "result"]:
        return None
    return fields[2].split("[", 1)[0], fields[7].rstrip(".")


def main(configuration, log):
    if configuration not in EXPECTED_FILES:
        sys.exit(f"check-reviews: no {PREFIX}{configuration}.json")
    expected = {entry["test-name"] for entry in json.loads(EXPECTED_FILES[configuration].read_text())}
    results = [found for found in map(module_result, log) if found]
    if not results:
        sys.exit("check-reviews: no module results in the log")
    reviewed = {name for name, result in results if result == "REVIEW"}
    for name in sorted(reviewed - expected):
        print(f"check-reviews: {name} ended in REVIEW, which isn't expected")
    for name in sorted(expected - reviewed):
        print(f"check-reviews: {name} was expected to end in REVIEW, and didn't")
    if reviewed != expected:
        sys.exit(1)
    print(f"check-reviews: {len(reviewed)} modules ended in REVIEW, all expected")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1], sys.stdin)
