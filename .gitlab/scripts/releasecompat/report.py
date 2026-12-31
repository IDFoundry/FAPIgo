"""Build the compatibility section of a Go component's release merge request.

Compares the importable packages of a component at its last tag and at HEAD
with apidiff, each loaded as a dependent module would load it, and lists the
incompatible changes with a link to the UPGRADING.md section that covers
each. Then lists the commits marked as breaking, with the sections they
added. Prints Markdown, and with --findings writes each change, and whether
a section this release added to the guide names it, for release-prep.sh's
review of a stable component (review.py).
"""

import argparse
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path

PROJECT = "https://gitlab.com/idfoundry/fapigo"
GUIDE = "UPGRADING.md"


def output(*args, cwd=None, env=None):
    return subprocess.check_output(args, cwd=cwd, env=env, text=True)


def extract(ref, directory, into):
    """Extract a directory of a revision, and return where it is."""
    into.mkdir(parents=True)
    archive = into.parent / (into.name + ".tar")
    subprocess.run(["git", "archive", "-o", archive, ref, "--", directory], check=True)
    subprocess.run(["tar", "-xf", archive, "-C", into], check=True)
    archive.unlink()
    return into / directory


def unreleased_library(ref, directory, module):
    """The library's module path, when this component requires a version of it with no tag.

    The library is the module at the repository's root. A component in a
    directory of its own may require the library's next version, and is then
    released together with it: that version is this revision's library, and
    nobody can fetch it yet.
    """
    if directory == ".":
        return None
    for line in output("git", "show", f"{ref}:go.mod").splitlines():
        if line.startswith("module "):
            library = line.split()[1].strip('"')
            break
    else:
        return None
    for requirement in module.get("Require") or []:
        if requirement["Path"] == library:
            tag = f"refs/tags/{requirement['Version']}"
            tagged = subprocess.run(["git", "rev-parse", "--quiet", "--verify", tag],
                                    stdout=subprocess.DEVNULL).returncode == 0
            return None if tagged else library
    return None


def consumer(ref, directory, scratch, env):
    """Load this revision as a dependency, so its development replaces do not apply."""
    module_dir = extract(ref, directory, scratch / "source")
    module = json.loads(output("go", "mod", "edit", "-json", module_dir / "go.mod", env=env))
    path = module["Module"]["Path"]
    replaces = f"replace {path} => {json.dumps(str(module_dir))}\n"
    library = unreleased_library(ref, directory, module)
    if library:
        replaces += f"replace {library} => {json.dumps(str(extract(ref, '.', scratch / 'library')))}\n"
    work = scratch / "consumer"
    work.mkdir()
    (work / "go.mod").write_text(
        f"module example.invalid/release-review\n\ngo {module['Go']}\n\n"
        f"require {path} v0.0.0\n{replaces}"
    )
    template = "{{if .Module}}{{.Module.Path}} {{.ImportPath}} {{.Name}}{{end}}"
    listing = output("go", "list", "-find", "-f", template, path + "/...", cwd=work, env=env)
    packages = {}
    for line in listing.splitlines():
        if line.strip():
            owner, package, name = line.split()
            if owner == path and name != "main" and "internal" not in package.split("/"):
                packages[package] = name
    return work, packages


def api_changes(tool, old, new, scratch, env):
    before, old_packages = old
    after, new_packages = new
    for package, name in sorted(old_packages.items()):
        if package not in new_packages:
            yield package, "package removed", [package]
            continue
        snapshot = scratch / "package.api"
        subprocess.run([tool, "-w", snapshot, package], cwd=before, env=env, check=True)
        report = output(tool, "-incompatible", snapshot, package, cwd=after, env=env)
        for line in report.splitlines():
            change = line.removeprefix("- ")
            yield package, change, identifiers(package, name, change.partition(":")[0])


def identifiers(package, name, symbol):
    """The ways the guide may name a changed symbol, the most exact first.

    apidiff writes a method as (*Type).Method. The guide writes Type.Method, and
    may name only the type, or only the member beside its type's other members.
    """
    plain = symbol.replace("(*", "").replace(")", "")
    names = [f"{package}.{symbol}", f"{name}.{symbol}", f"{name}.{plain}", plain]
    if "." in plain:
        owner, member = plain.split(".", 1)
        names += [f"{name}.{owner}", owner, member]
    return list(dict.fromkeys(names))


def sections(guide):
    """Return (first line, last line, title, inline code) for each Markdown section."""
    lines = guide.splitlines()
    headings = []
    fence = ""
    for number, line in enumerate(lines, start=1):
        marker = re.match(r"^ {0,3}(`{3,}|~{3,})(.*)$", line)
        if marker and not fence:
            fence = marker[1]
        elif marker and marker[1].startswith(fence) and not marker[2].strip():
            fence = ""
        elif not fence and (heading := re.match(r"^#{2,6}\s+(.+)", line)):
            headings.append((number, heading[1].strip()))
    result = []
    for index, (start, title) in enumerate(headings):
        end = headings[index + 1][0] - 1 if index + 1 < len(headings) else len(lines)
        inline = set(re.findall(r"(?<!`)`([^`\n]+)`(?!`)", "\n".join(lines[start - 1:end])))
        result.append((start, end, title, inline))
    return result


def guide_link(ref, section=None):
    url = f"{PROJECT}/-/blob/{ref}/{GUIDE}"
    if section is None:
        return f"[Upgrade guide]({url})"
    start, _, title, _ = section
    label = title.replace("[", r"\[").replace("]", r"\]")
    return f"[{label}]({url}?plain=1#L{start})"


def migration_sections(commit):
    """The guide's sections a commit added to."""
    return added_sections(commit, output("git", "show", "--format=", "--no-ext-diff", "--unified=0", commit, "--", GUIDE))


def recent_sections(tag, candidate):
    """The guide's sections added to since the tag: where this release's changes are covered."""
    return added_sections(candidate, output("git", "diff", "--no-ext-diff", "--unified=0", tag, candidate, "--", GUIDE))


def added_sections(commit, diff):
    additions = []
    for first, count in re.findall(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@", diff, re.M):
        start, length = int(first), int(count or "1")
        if length:
            additions.append((start, start + length - 1))
    if not additions:
        return []
    return [s for s in sections(output("git", "show", f"{commit}:{GUIDE}"))
            if any(start <= s[1] and end >= s[0] for start, end in additions)]


def recent_section(names, recent):
    """The section this release added to that names a change, if one does."""
    for name in names:
        for section in recent:
            if name in section[3]:
                return section
    return None


def findings(changes, recent):
    """What the review of a stable component needs of each change: its package,
    its text, and whether a section this release added to the guide names it.

    A change to an API the policy excludes on condition of an UPGRADING.md entry
    needs that entry to be about the change, not any edit to the guide.
    """
    return {"changes": [(package, change, recent_section(names, recent) is not None)
                        for package, change, names in changes]}


def migration_link(candidate, names, guide, recent):
    """The link for a change: its section among those this release added to, or
    the one section of the whole guide that names it exactly."""
    section = recent_section(names, recent)
    if section:
        return guide_link(candidate, section)
    for name in names[:3]:
        matches = [s for s in guide if name in s[3]]
        if len(matches) == 1:
            return guide_link(candidate, matches[0])
    return "Migration link needs review. " + guide_link(candidate)


def render(tag, candidate, platform, counts, changes, releases, guide, recent=()):
    lines = [f"### Changes since `{tag}`", "", "**Public Go API**", "",
             f"The importable package count on {platform} with default build tags "
             f"is {counts[0]} at the tag and {counts[1]} at the candidate.", ""]
    for package, change, names in changes:
        lines.append(f"- `{package}` — `{change}`. {migration_link(candidate, names, guide, recent)}")
    if not changes:
        lines.append("No incompatible changes to importable Go packages.")
    lines.extend(["", "**Breaking commits and migrations**", ""])
    breaking = [commit for release in releases for commit in release["commits"] if commit["breaking"]]
    for commit in breaking:
        sha = commit["id"]
        title = commit["message"].splitlines()[0]
        title = title.replace("[", r"\[").replace("]", r"\]")
        links = [guide_link(sha, s) for s in migration_sections(sha)]
        if links:
            migration = " · ".join(links)
        else:
            note = " ".join((commit.get("breaking_description") or "").split())
            migration = (note + " " if note else "") + "Review migration instructions in the " + guide_link(candidate) + "."
        lines.append(f"- [{title}]({PROJECT}/-/commit/{sha}) — {migration}")
    if not breaking:
        lines.append("No commits marked as breaking.")
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag")
    parser.add_argument("directory", choices=[".", "sqlstore"])
    parser.add_argument("context", type=Path, help="the component's git-cliff --context JSON")
    parser.add_argument("apidiff", type=Path)
    parser.add_argument("--findings", type=Path, help="write the findings for the stable release check here")
    args = parser.parse_args()
    candidate = output("git", "rev-parse", "HEAD").strip()
    env = dict(os.environ, GOWORK="off", GOFLAGS="-mod=mod")
    platform = "/".join(output("go", "env", "GOOS", "GOARCH", env=env).splitlines())
    with tempfile.TemporaryDirectory() as tmp:
        scratch = Path(tmp)
        old = consumer(args.tag, args.directory, scratch / "old", env)
        new = consumer(candidate, args.directory, scratch / "new", env)
        changes = list(api_changes(args.apidiff.resolve(), old, new, scratch, env))
    guide = sections(output("git", "show", f"{candidate}:{GUIDE}"))
    recent = recent_sections(args.tag, candidate)
    if args.findings:
        args.findings.write_text(json.dumps(findings(changes, recent)))
    print(render(args.tag, candidate, platform, (len(old[1]), len(new[1])), changes,
                 json.loads(args.context.read_text()), guide, recent))


if __name__ == "__main__":
    main()
