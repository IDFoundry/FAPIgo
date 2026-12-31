"""Check each stable release finding against the maintainer's review."""

import argparse
import json
import sys
from pathlib import Path


ROOT = "go.idfoundry.dev/fapigo/"


def check_exclusion(package, current, next_version, named):
    # COMPATIBILITY.md, "What isn't covered", applies to the root module.
    # named is whether a section this release added to UPGRADING.md names
    # the change (report.py's findings): an edit elsewhere in the guide
    # isn't the entry the policy asks for.
    if package == ROOT + "serverconformance":
        _, old_minor, _ = current.split(".")
        _, new_minor, patch = next_version.split(".")
        if int(new_minor) <= int(old_minor) or patch != "0" or not named:
            raise ValueError(
                f"{package} needs a minor release and an entry in UPGRADING.md, "
                "added in this release, that names what changed"
            )
        return
    if package.startswith(ROOT) and package[len(ROOT):].split("/")[0] in {
        "internal", "cmd", "conformance", "interop", "examples",
    }:
        return
    raise ValueError(f"{package} has no Go API exclusion in COMPATIBILITY.md")


def review(findings, entries):
    if not isinstance(entries, list):
        raise ValueError("--accept-incompatible needs a JSON array of reviewed findings")
    reasons = {}
    for entry in entries:
        fields = ("package", "change", "basis", "reason")
        if not isinstance(entry, dict) or any(
            not isinstance(entry.get(key), str) or not entry[key].strip() for key in fields
        ):
            raise ValueError("each finding needs a package, change, basis and reason")
        package, change, basis, reason = (entry[key] for key in fields)
        key = (package, change)
        if key not in findings:
            raise ValueError(f"no matching stable release finding for {package} — {change}")
        if key in reasons:
            raise ValueError(f"duplicate review for {package} — {change}")
        if basis == "excluded-api":
            check_exclusion(package, *findings[key])
        elif basis != "false-positive":
            raise ValueError(f"{package} — {change}: basis must be false-positive or excluded-api")
        reasons[key] = f"- `{package}` — `{change}` (**{basis}**). {reason.strip()}"

    missing = findings.keys() - reasons.keys()
    if missing:
        changes = "\n".join(f"- {package} — {change}" for package, change in sorted(missing))
        raise ValueError(
            f"stable release findings still need review:\n{changes}\n"
            "Preserve the covered Go API or move the change to the next major module path. "
            "Use --accept-incompatible <file> only for evidenced false positives or explicit "
            "API exclusions (see CONTRIBUTING.md, Releasing)."
        )
    if reasons:
        return "\n### Reviewed apidiff findings\n\n" + "\n".join(reasons[key] for key in sorted(reasons))
    return ""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release", nargs=3, action="append", default=[],
                        metavar=("CURRENT", "NEXT", "FINDINGS"))
    parser.add_argument("--accept-incompatible", type=Path)
    args = parser.parse_args()
    findings = {}
    for current, next_version, path in args.release:
        report = json.loads(Path(path).read_text())
        for package, change, named in report["changes"]:
            findings[package, change] = (current, next_version, named)
    try:
        entries = json.loads(args.accept_incompatible.read_text()) if args.accept_incompatible else []
        section = review(findings, entries)
    except (ValueError, OSError) as error:
        sys.exit(f"release-prep: {error}")
    if section:
        print(section)


if __name__ == "__main__":
    main()
