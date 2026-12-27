#!/usr/bin/env python3
"""Builds report.md from a completed conformance/scripts/run-all.sh run.

run-all.sh calls this once, after all its test configurations have
finished and results.txt/the per-configuration log files already exist
— it doesn't run any part of the suite itself, only reads what's
already on disk:

  - results.txt (run-all.sh's own "NAME|LINE" record_result output)
  - as-{...AS_SUITES...}.log (run-test-plan.py's own verbose stdout,
    already captured by run-all.sh)
  - as-{...same set...}-retry.log, if retry-flaky-modules.py ran (only
    exists when that configuration came back non-clean)
  - rp-{baseline,message-signing,ciba-mtls,client-auth-mtls,mtls,client
    -auth-mtls-and-mtls}.log (cmd/conformance-client's own stdout) —
    ciba-ping, message-signing-mtls, and every AS-only leg (client
    -auth-mtls-and-mtls, both ciba-client-auth-mtls legs, all four
    client-credentials legs) have no RP-side counterpart (see
    run-all.sh's own comment on those legs)
  - federation-{deployed-entity,trust-anchor}.log (run-federation-plan.py's own
    stdout — see that script's and run-all.sh's own comments for why
    it's a bespoke script, not run-test-plan.py)
  - conformance/server/expected-reviews-production.json, the modules that
    end on production-as's own error page (see check-reviews.py)
  - conformance/server/expected-{warnings,skips}-{...same AS set...}.json
    (or another configuration's, per EXPECTED_FILES_FOR) — the same files run-test-plan.py itself reads, so every
    WARNING/SKIPPED module's "why this is expected, not a defect"
    reasoning in the report is pulled from the one place that reasoning
    is already authoritatively written down, not re-explained/duplicated
    here.

Each test-configuration section leads with a quick table of just its non-PASSED
modules (empty/omitted when everything passed) so a regression is
visible without scrolling, followed by a collapsed "All N modules run"
<details> block listing every module by name with its own status —
the full, audit-trail-grade record of what actually ran, not just how
many.

Usage:
    generate-report.py <workdir> <repo_root>

Writes <workdir>/report.md.
"""
import fnmatch
import json
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
# run-test-plan.py prefixes every line with its own "YYYY-MM-DD
# HH:MM:SS " timestamp - see retry-flaky-modules.py's identical regex
# for the same reason.
TEST_LINE_RE = re.compile(r"^(?:\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} )?Test \[(\d+):(\d+)\] (\S+) (\S+) (\S+) - result (\S+)\.")

# In run-all.sh's own order. A configuration missing here still gets a
# summary row and a section (see unlisted_labels), after the listed ones,
# but list each new one here so it keeps its place in the report.
AS_SUITES = [
    "baseline", "rar", "plain-oauth", "client-auth-pki", "pairwise", "production",
    "message-signing", "ciba-mtls", "ciba-ping", "mtls", "message-signing-mtls",
    "client-auth-mtls", "client-auth-mtls-and-mtls", "ciba-client-auth-mtls", "ciba-ping-client-auth-mtls",
    "baseline-client-credentials", "mtls-client-credentials",
    "client-auth-mtls-client-credentials", "client-auth-mtls-and-mtls-client-credentials",
]
RP_SUITES = ["baseline", "message-signing", "ciba-mtls", "client-auth-mtls", "mtls", "client-auth-mtls-and-mtls", "federation-rp"]
FEDERATION_SUITES = ["federation-deployed-entity", "federation-trust-anchor"]

# AS configurations run-all.sh checks against another configuration's
# expected-{warnings,skips}-<name>.json (the same files it passes to
# run-test-plan.py), so a WARNING or SKIPPED module's reasoning is
# looked up where it's written down.
EXPECTED_FILES_FOR = {
    "rar": "baseline",
    "plain-oauth": "baseline",
    "client-auth-pki": "client-auth-mtls",
}

# scripts/run-federation-plan.py's own per-module output line — see its
# own doc comment for why this is a bespoke script, not run-test-plan.py.
FEDERATION_LINE_RE = re.compile(r"^(\S+) \((\S+)\): (.+)$")

# Markdown separator row for a 2-column table (Module/Result).
TABLE_SEPARATOR_2COL = "|---|---|"
MODULE_RESULT_HEADER = "| Module | Result |"
DEFAULT_RESULT = "DID NOT RUN"
ALL_PASSED_MSG = "Every module PASSED.\n"
DETAILS_CLOSE = "</details>\n"


def strip_ansi(s):
    return ANSI_RE.sub("", s)


def git_info(repo_root):
    def run(*args):
        try:
            return subprocess.run(
                ["git", *args], cwd=repo_root, capture_output=True, text=True, check=True
            ).stdout.strip()
        except Exception:
            return None

    return run("rev-parse", "--short", "HEAD"), run("branch", "--show-current")


def load_results(workdir):
    results = {}
    results_file = workdir / "results.txt"
    if not results_file.exists():
        return results
    for line in results_file.read_text().splitlines():
        if "|" not in line:
            continue
        name, _, value = line.partition("|")
        results[name] = value  # last one wins, matching lookup_result's `tail -1`
    return results


def parse_as_log(log_path):
    """Returns a list of dicts: {plan_n, mod_n, test_name, module_id,
    status, result} for every module run-test-plan.py printed a Test
    [...] line for."""
    modules = []
    if not log_path.exists():
        return modules
    for raw in log_path.read_text().splitlines():
        line = strip_ansi(raw)
        m = TEST_LINE_RE.match(line)
        if not m:
            continue
        _, _, test_name, module_id, status, result = m.groups()
        # The printed name carries the variant inline, e.g.
        # "...-happy-flow[fapi_request_method=unsigned][...]" - strip
        # it back to the bare test module name so it matches
        # expected-{warnings,skips}-*.json's own "test-name" entries
        # (which never include a variant suffix; variant is matched
        # separately there, and this report doesn't need that
        # granularity).
        test_name = test_name.split("[", 1)[0]
        modules.append(
            {
                "test_name": test_name,
                "module_id": module_id,
                "status": status,
                "result": result,
            }
        )
    return modules


def load_expected(repo_root, kind, name):
    """kind is 'warnings', 'skips' or 'reviews'."""
    path = repo_root / "conformance" / "server" / f"expected-{kind}-{name}.json"
    if not path.exists():
        return []
    try:
        return json.loads(path.read_text())
    except Exception:
        return []


def find_comment(expected_list, test_name):
    for entry in expected_list:
        if fnmatch.fnmatch(test_name, entry.get("test-name", "")):
            # The files' entries carry their reasoning as "note";
            # "comment" is what they used to call it.
            return (entry.get("note") or entry.get("comment") or "").strip()
    return None


def parse_retry_log(retry_log_path):
    """Returns {module_id: outcome_string} for whatever
    retry-flaky-modules.py reported, keyed by the *original* module id
    it was retrying on behalf of."""
    outcomes = {}
    if not retry_log_path.exists():
        return outcomes
    text = retry_log_path.read_text()
    for line in text.splitlines():
        m = re.search(r"^retry-flaky-modules: (\S+) (\S+) matches a known flake signature — retrying as (\S+)", line)
        if m:
            test_name, module_id, new_id = m.groups()
            outcomes[module_id] = {"test_name": test_name, "new_id": new_id, "result": "pending"}
    for line in text.splitlines():
        m = re.search(r"^retry-flaky-modules: (\S+) retry (\S+) -> (.+)$", line)
        if m:
            test_name, new_id, result = m.groups()
            for module_id, info in outcomes.items():
                if info["new_id"] == new_id:
                    info["result"] = result
    return outcomes


def parse_rp_log(log_path):
    """Returns a list of dicts: {test_name, result, detail} for every
    line in a cmd/conformance-client log's "=== summary ===" block —
    main.go prints one "<outcome> <test-name>" line per module there,
    where <outcome> is the suite's own graded result optionally
    followed by "[driver: ...]" context (see main.go's awaitVerdict).
    test_name never contains whitespace, so it's always the line's
    last token; everything before it is the outcome/detail field."""
    modules = []
    if not log_path.exists():
        return modules
    in_summary = False
    for line in log_path.read_text().splitlines():
        if "=== summary ===" in line:
            in_summary = True
            continue
        if not in_summary or not line.strip():
            continue
        # Strip the "YYYY/MM/DD HH:MM:SS " prefix Go's log package adds.
        parts = line.split(None, 2)
        if len(parts) < 3:
            continue
        detail, _, test_name = parts[2].rpartition(" ")
        detail = detail.strip()
        result = detail.split()[0] if detail else ""
        modules.append({"test_name": test_name, "result": result, "detail": detail})
    return modules


def render_as_suite(md, name, workdir, repo_root, results):
    log_path = workdir / f"as-{name}.log"
    retry_log_path = workdir / f"as-{name}-retry.log"
    result_line = results.get(f"AS {name}", DEFAULT_RESULT)

    md.append(f"## AS {name}\n")
    md.append(f"**{result_line}**\n")

    modules = parse_as_log(log_path)
    if not modules:
        md.append(f"_No module detail available — see [{log_path.name}]({log_path.name})._\n")
        return

    retry_outcomes = parse_retry_log(retry_log_path)
    expected_name = EXPECTED_FILES_FOR.get(name, name)
    expected_warnings = load_expected(repo_root, "warnings", expected_name)
    expected_skips = load_expected(repo_root, "skips", expected_name)
    expected_reviews = load_expected(repo_root, "reviews", expected_name)

    def why_for(m):
        if m["module_id"] in retry_outcomes:
            info = retry_outcomes[m["module_id"]]
            return f"auto-retried (known suite-browser flake) → {info['result']}"
        if m["result"] == "WARNING":
            return find_comment(expected_warnings, m["test_name"]) or "**no expected-warnings entry found**"
        if m["result"] == "SKIPPED":
            return find_comment(expected_skips, m["test_name"]) or ""
        if m["result"] == "REVIEW":
            return find_comment(expected_reviews, m["test_name"]) or "requires human review of an uploaded screenshot"
        if m["result"] == "FAILED":
            return "**not in any expected list — check the log**"
        return ""

    not_passed = [m for m in modules if m["result"] != "PASSED"]
    if not_passed:
        md.append("| Module | Status | Result | Why |")
        md.append("|---|---|---|---|")
        for m in not_passed:
            md.append(f"| `{m['test_name']}` | {m['status']} | {m['result']} | {why_for(m)} |")
        md.append("")
    else:
        md.append(ALL_PASSED_MSG)

    md.append(f"<details><summary>All {len(modules)} modules run</summary>\n")
    md.append("| Module | Status | Result | Why |")
    md.append("|---|---|---|---|")
    for m in modules:
        md.append(f"| `{m['test_name']}` | {m['status']} | {m['result']} | {why_for(m)} |")
    md.append("")
    md.append(DETAILS_CLOSE)

    md.append(f"Full log: [{log_path.name}]({log_path.name})\n")


def parse_federation_log(log_path):
    """Returns a list of dicts: {test_name, result, detail} for every
    per-module line run-federation-plan.py printed — "<test_module>
    (<module_id>): <summary>", where <summary> is "OK", "OK (N
    expected: ...)", "UNEXPECTED: ...", or "ERROR: ...". Skips its
    other output lines (the plan-creation/module-list banner, the final
    "Overall totals" line render_federation_suite reads separately via
    results.txt instead)."""
    modules = []
    if not log_path.exists():
        return modules
    for raw in log_path.read_text().splitlines():
        line = strip_ansi(raw)
        m = FEDERATION_LINE_RE.match(line)
        if not m:
            continue
        test_name, module_id, detail = m.groups()
        result = "PASSED" if detail == "OK" or detail.startswith("OK (") else "FAILED"
        modules.append({"test_name": test_name, "module_id": module_id, "result": result, "detail": detail})
    return modules


def render_two_column_suite(md, label, log_path, result_key, results, parse_fn):
    """Shared renderer for a Module/Result section — RP and Federation
    suites both need exactly this shape (unlike AS suites, which also
    carry a Status column and a "why is this expected" lookup against
    expected-{warnings,skips}-*.json)."""
    result_line = results.get(result_key, DEFAULT_RESULT)
    md.append(f"## {label}\n")
    md.append(f"**{result_line}**\n")

    modules = parse_fn(log_path)
    if not modules:
        md.append(f"_No module detail available — see [{log_path.name}]({log_path.name})._\n")
        return

    not_passed = [m for m in modules if m["result"] != "PASSED"]
    if not_passed:
        md.append(MODULE_RESULT_HEADER)
        md.append(TABLE_SEPARATOR_2COL)
        for m in not_passed:
            md.append(f"| `{m['test_name']}` | {m['detail']} |")
        md.append("")
    else:
        md.append(ALL_PASSED_MSG)

    md.append(f"<details><summary>All {len(modules)} modules run</summary>\n")
    md.append(MODULE_RESULT_HEADER)
    md.append(TABLE_SEPARATOR_2COL)
    for m in modules:
        md.append(f"| `{m['test_name']}` | {m['detail']} |")
    md.append("")
    md.append(DETAILS_CLOSE)

    md.append(f"Full log: [{log_path.name}]({log_path.name})\n")


def render_federation_suite(md, name, workdir, results):
    render_two_column_suite(md, f"Federation {name}", workdir / f"{name}.log", f"Federation {name}", results, parse_federation_log)


def render_rp_suite(md, name, workdir, results):
    render_two_column_suite(md, f"RP {name}", workdir / f"rp-{name}.log", f"RP {name}", results, parse_rp_log)


def unlisted_labels(results):
    """results.txt labels ("AS x", "RP x", "Federation x") that
    AS_SUITES/RP_SUITES/FEDERATION_SUITES don't name, in the order
    run-all.sh recorded them. A configuration added to run-all.sh but
    not to those lists still reaches the report this way, rather than
    silently missing from it while its result sits in results.txt."""
    listed = (
        {f"AS {n}" for n in AS_SUITES}
        | {f"RP {n}" for n in RP_SUITES}
        | {f"Federation {n}" for n in FEDERATION_SUITES}
    )
    return [label for label in results if label not in listed]


def render_unlisted(md, label, workdir, repo_root, results):
    kind, _, name = label.partition(" ")
    if kind == "AS":
        render_as_suite(md, name, workdir, repo_root, results)
    elif kind == "RP":
        render_rp_suite(md, name, workdir, results)
    elif kind == "Federation":
        render_federation_suite(md, name, workdir, results)
    else:
        md.append(f"## {label}\n")
        md.append(f"**{results[label]}**\n")


def main():
    if len(sys.argv) != 3:
        print("usage: generate-report.py <workdir> <repo_root>", file=sys.stderr)
        sys.exit(2)
    # Resolved to an absolute, canonical path and checked up front —
    # every read/write this script does (results.txt, the per-configuration
    # logs, expected-{warnings,skips}-*.json, report.md itself) derives
    # from one of these two arguments, so this is the one place that
    # needs to fail clearly on a malformed one (e.g. a hallucinated or
    # mistyped path from an automated caller) instead of silently
    # reading or writing wherever it happens to resolve to.
    workdir = Path(sys.argv[1]).resolve()
    repo_root = Path(sys.argv[2]).resolve()
    if not workdir.is_dir():
        print(f"error: workdir {workdir} is not a directory", file=sys.stderr)
        sys.exit(2)
    if not (repo_root / "conformance" / "server").is_dir():
        print(f"error: repo_root {repo_root} does not look like a FAPIgo checkout (no conformance/server directory)", file=sys.stderr)
        sys.exit(2)

    commit, branch = git_info(repo_root)
    results = load_results(workdir)

    md = []
    md.append("# Conformance report\n")
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    if commit:
        where = f"`{commit}`" + (f" on `{branch}`" if branch else "")
    else:
        where = "(commit unknown)"
    md.append(f"Generated {generated} by `conformance/scripts/run-all.sh`, FAPIgo at {where}.\n")

    md.extend(["## Summary\n", "| Configuration | Result |", TABLE_SEPARATOR_2COL])
    # Derived from AS_SUITES/RP_SUITES (the same lists the per-configuration
    # sections below iterate over), not a separate hardcoded list — a
    # stale copy here previously left nine legs (added across later
    # PRs: client-auth-mtls-and-mtls, the two ciba-*-client-auth-mtls
    # legs, all four *-client-credentials legs, RP mtls, RP
    # client-auth-mtls-and-mtls) out of this table even though they ran
    # and recorded results, silently hiding them from run-all.sh's own
    # printed "combined summary" and this table alike.
    for name in AS_SUITES:
        label = f"AS {name}"
        md.append(f"| {label} | {results.get(label, DEFAULT_RESULT)} |")
    for name in RP_SUITES:
        label = f"RP {name}"
        md.append(f"| {label} | {results.get(label, DEFAULT_RESULT)} |")
    for name in FEDERATION_SUITES:
        label = f"Federation {name}"
        md.append(f"| {label} | {results.get(label, DEFAULT_RESULT)} |")
    unlisted = unlisted_labels(results)
    for label in unlisted:
        md.append(f"| {label} | {results[label]} |")
    md.append("")

    for name in AS_SUITES:
        render_as_suite(md, name, workdir, repo_root, results)
    for name in RP_SUITES:
        render_rp_suite(md, name, workdir, results)
    for name in FEDERATION_SUITES:
        render_federation_suite(md, name, workdir, results)
    for label in unlisted:
        render_unlisted(md, label, workdir, repo_root, results)

    report_path = workdir / "report.md"
    report_path.write_text("\n".join(md) + "\n")
    print(f"wrote {report_path}")


if __name__ == "__main__":
    main()
