import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from report import (api_changes, consumer, findings, identifiers, migration_link, migration_sections, recent_sections,
                    render, sections, unreleased_library)


class ReleaseReportTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.addCleanup(os.chdir, Path.cwd())
        self.root = Path(temporary.name)
        os.chdir(self.root)
        self.git("init", "-q")

    def git(self, *args):
        return subprocess.check_output(
            ["git", "-c", "user.name=Release Test", "-c", "user.email=release@example.invalid",
             "-c", "commit.gpgsign=false", *args], text=True
        ).strip()

    def commit(self):
        self.git("add", ".")
        self.git("commit", "-qm", "fixture")
        return self.git("rev-parse", "HEAD")

    def test_breaking_commit_links_to_updated_range_heading(self):
        guide = Path("UPGRADING.md")
        guide.write_text("# Upgrading\n\n## v0.1.0 → v0.2.0\n\nOld instructions.\n")
        self.commit()
        guide.write_text(guide.read_text().replace("Old", "New") + "\n```sh\n## Example\n```\n")
        sha = self.commit()
        self.assertEqual([s[2] for s in migration_sections(sha)], ["v0.1.0 → v0.2.0"])
        commits = [{"commits": [{"id": sha, "message": "require consent", "breaking": True}]}]
        text = render("v0.1.0", sha, "linux/amd64", (1, 1), [], commits, sections(guide.read_text()))
        self.assertIn("No incompatible changes", text)
        self.assertIn(f"[require consent](https://gitlab.com/idfoundry/fapigo/-/commit/{sha})", text)
        self.assertIn(f"{sha}/UPGRADING.md?plain=1#L3", text)

    def test_declarations_link_to_their_migration(self):
        guide = sections("# Upgrading\n## Issuer keys\nMigrate `issuer.Key.D` and `issuer.Key.Key`.\n")
        changes = [("example.com/issuer", n + ": removed", ["issuer." + n]) for n in ("Key.D", "Key.Key")]
        text = render("v0.1.0", "head", "linux/amd64", (1, 1), changes, [], guide)
        self.assertEqual(text.count("head/UPGRADING.md?plain=1#L2"), 2)
        self.assertIn("No commits marked as breaking", text)

    def test_ambiguous_migration_is_visible_for_review(self):
        guide = sections("## One\n`pkg.Key`\n## Two\n`pkg.Key`\n")
        text = render("v0.1.0", "head", "linux/amd64", (1, 1),
                      [("example.com/pkg", "Key: removed", ["pkg.Key"])], [], guide)
        self.assertIn("Migration link needs review", text)

    def test_a_method_is_looked_up_as_the_guide_writes_it(self):
        names = identifiers("example.com/federation", "federation", "(*SelfIssuer).EntityConfiguration")
        self.assertEqual(names, [
            "example.com/federation.(*SelfIssuer).EntityConfiguration", "federation.(*SelfIssuer).EntityConfiguration",
            "federation.SelfIssuer.EntityConfiguration", "SelfIssuer.EntityConfiguration",
            "federation.SelfIssuer", "SelfIssuer", "EntityConfiguration",
        ])
        self.assertEqual(identifiers("example.com/federation", "federation", "NewResolver"),
                         ["example.com/federation.NewResolver", "federation.NewResolver", "NewResolver"])

    def test_a_change_links_to_the_section_this_release_added(self):
        guide = sections(
            "## v0.3.0\n### Issuers take a context\n`SelfIssuer.EntityConfiguration` and `Delegation`.\n"
            "### Opaque entity\nThe fields of a `federation.ResolvedEntity`.\n"
            "## v0.2.0\n### Signers\n`SelfIssuer.EntityConfiguration` signs with a handle, as `ResolvedEntity.Chain` shows.\n")
        recent = guide[:3]
        link = lambda symbol: migration_link("head", identifiers("example.com/federation", "federation", symbol), guide, recent)
        # Named in an earlier release's section too: this release's wins.
        self.assertIn("#L2)", link("(*SelfIssuer).EntityConfiguration"))
        # Named beside its type's other methods, by its own name alone.
        self.assertIn("#L2)", link("(*TrustMarkIssuer).Delegation"))
        # A field of a type the guide names only as a whole.
        self.assertIn("#L4)", link("ResolvedEntity.Chain"))
        # Nothing this release added names it, and no one section does exactly.
        self.assertIn("Migration link needs review", link("NewResolver"))
        # Outside this release's sections, only an exact name in one section counts.
        self.assertIn("#L7)", migration_link("head", identifiers("example.com/federation", "federation", "ResolvedEntity.Chain"), guide, ()))
        self.assertIn("Migration link needs review", migration_link("head", ["x.Chain", "x.Chain", "x.Chain", "Chain"], sections("## A\n`Chain`\n"), ()))

    def test_findings_say_whether_this_release_names_each_change(self):
        guide = sections(
            "## v1.3.0\n### Conformance helpers\n`serverconformance.OldHelper` is replaced.\n"
            "### Something else\nAn unrelated entry about `server.Config`.\n"
            "## v1.2.0\n### Earlier\n`serverconformance.Other` moved.\n")
        package = "example.com/serverconformance"
        changes = [(package, change, identifiers(package, "serverconformance", change.partition(":")[0]))
                   for change in ("OldHelper: removed", "Other: removed", "Unnamed: removed")]
        self.assertEqual(findings(changes, guide[:3]), {"changes": [
            (package, "OldHelper: removed", True),
            # Named in an earlier release's section alone: this release's entries don't cover it.
            (package, "Other: removed", False),
            (package, "Unnamed: removed", False),
        ]})
        # The guide changed, but for something else: no change is named.
        self.assertEqual([named for _, _, named in findings(changes, guide[2:3])["changes"]], [False, False, False])
        self.assertEqual(findings([], guide[:3]), {"changes": []})

    def test_recent_sections_are_those_added_to_since_the_tag(self):
        guide = Path("UPGRADING.md")
        guide.write_text("# Upgrading\n\n## v0.1.0\n\n### Old change\n\nOld.\n")
        self.commit()
        self.git("tag", "v0.1.0")
        guide.write_text("# Upgrading\n\n## v0.2.0\n\n### New change\n\n`pkg.Thing` moved.\n\n## v0.1.0\n\n### Old change\n\nOld.\n")
        sha = self.commit()
        self.assertEqual([s[2] for s in recent_sections("v0.1.0", sha)], ["v0.2.0", "New change"])
        guide.write_text(guide.read_text())
        self.assertEqual(recent_sections(sha, sha), [])

    def test_comparisons_use_only_the_released_modules_importable_packages(self):
        files = {
            "go.mod": "module example.com/kit\n\ngo 1.23\n",
            "lib.go": "package kit\n",
            "jobs/release/main.go": "package main\nfunc main() {}\n",
            "internal/one/priv.go": "package one\n",
            "util/internal/two/priv.go": "package two\n",
            "cmd/library.go": "package library\n",
            "sqlstore/go.mod": "module example.com/kit/sqlstore\n\ngo 1.23\n",
            "sqlstore/db.go": "package sqlstore\n",
        }
        for name, contents in files.items():
            p = Path(name)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(contents)
        sha = self.commit()
        env = dict(os.environ, GOWORK="off", GOFLAGS="-mod=mod", GOPROXY="off")
        _, root = consumer(sha, ".", self.root / "old", env)
        _, sql = consumer(sha, "sqlstore", self.root / "new", env)
        self.assertEqual(root, {"example.com/kit": "kit", "example.com/kit/cmd": "library"})
        self.assertEqual(sql, {"example.com/kit/sqlstore": "sqlstore"})
        removed = list(api_changes(None, (None, root), (None, {}), self.root, env))
        self.assertEqual({row[0] for row in removed}, set(root))
        self.assertTrue(all(row[1] == "package removed" for row in removed))

    def test_a_component_released_with_the_library_it_requires_loads_that_library(self):
        files = {
            "go.mod": "module example.com/kit\n\ngo 1.23\n",
            "lib.go": "package kit\n\nfunc New() int { return 1 }\n",
            "sqlstore/go.mod": "module example.com/kit/sqlstore\n\ngo 1.23\n\n"
                               "require example.com/kit v0.2.0\n\nreplace example.com/kit => ../\n",
            "sqlstore/db.go": "package sqlstore\n\nimport \"example.com/kit\"\n\nvar N = kit.New()\n",
        }
        for name, contents in files.items():
            p = Path(name)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(contents)
        sha = self.commit()
        env = dict(os.environ, GOWORK="off", GOFLAGS="-mod=mod", GOPROXY="off")
        requires = {"Require": [{"Path": "example.com/kit", "Version": "v0.2.0"}]}
        # No v0.2.0 tag: nobody can fetch that version, so it is this revision's library.
        self.assertEqual(unreleased_library(sha, "sqlstore", requires), "example.com/kit")
        work, sql = consumer(sha, "sqlstore", self.root / "together", env)
        self.assertEqual(sql, {"example.com/kit/sqlstore": "sqlstore"})
        self.assertIn("replace example.com/kit => ", (work / "go.mod").read_text())
        # The library itself requires no library, and a component that requires none has none to load.
        self.assertIsNone(unreleased_library(sha, ".", requires))
        self.assertIsNone(unreleased_library(sha, "sqlstore", {"Require": None}))
        # Once the version is tagged it is loaded as a dependent gets it, from its release.
        self.git("tag", "v0.2.0")
        self.assertIsNone(unreleased_library(sha, "sqlstore", requires))


if __name__ == "__main__":
    unittest.main()
