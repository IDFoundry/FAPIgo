#!/usr/bin/env python3
"""Checks which of a plan's modules ended in REVIEW.

The suite's run-test-plan.py accepts REVIEW as a result: a module that
ends on a page of the server's own asks for a screenshot, and a person to
look at it. unblock-implicit-callback.py uploads a blank one, so a module
that ends in REVIEW without anyone expecting it would pass unnoticed. This
fails unless the modules that did are exactly the ones expected.

Usage:
    check-reviews.py <run-test-plan.py log> <expected-reviews-*.json>
"""
import json
import re
import sys

ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
# run-test-plan.py's per-module line: the module's name, with its variant
# in brackets, its ID, its status and its result.
TEST_LINE_RE = re.compile(r"Test \[\d+:\d+\] ([^\s\[]+)\S* \S+ \S+ - result (\S+)\.")


def main(log_path, expected_path):
    with open(log_path, encoding="utf-8") as f:
        results = [TEST_LINE_RE.search(ANSI_RE.sub("", line)) for line in f]
    results = [m.groups() for m in results if m]
    with open(expected_path, encoding="utf-8") as f:
        expected = {entry["test-name"] for entry in json.load(f)}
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
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])
