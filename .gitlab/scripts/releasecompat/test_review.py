import unittest

from review import review


ROOT = "go.idfoundry.dev/fapigo"
MINOR = ("1.2.3", "1.3.0", True)
PATCH = ("1.2.3", "1.2.4", True)


def decision(package, basis, reason, change="OldHelper: removed"):
    return {"package": package, "change": change, "basis": basis, "reason": reason}


class CompatibilityReviewTest(unittest.TestCase):
    def test_covered_signature_cannot_use_security_or_excluded_api_as_its_basis(self):
        for suffix in ("", "/client", "/fapitest", "/storage/storagetest", "/sqlstore",
                       "/serverconformanceextra", "/serverconformance/other", "/client/examples"):
            package = ROOT + suffix
            change = "Verify: changed from func() to func(string)"
            findings = {(package, change): MINOR}
            for basis in ("security-fix", "excluded-api"):
                with self.subTest(package=package, basis=basis), self.assertRaisesRegex(ValueError, package):
                    review(findings, [decision(package, basis, "Security fix", change)])

    def test_mixed_findings_need_separate_reasons_across_components(self):
        first = decision(ROOT + "/cmd/helper", "excluded-api", "The cmd directory is excluded.")
        second = decision(ROOT + "/sqlstore", "false-positive",
                          "The aliases remain identical in the downstream assignment test.",
                          "Value: changed from shared.Value to Value")
        findings = {(e["package"], e["change"]): PATCH for e in [first, second]}
        with self.assertRaisesRegex(ValueError, "sqlstore — Value"):
            review(findings, [first])
        text = review(findings, [first, second])
        for entry in (first, second):
            for value in entry.values():
                self.assertIn(value, text)

    def test_serverconformance_needs_a_minor_release_and_upgrade_entry(self):
        package = ROOT + "/serverconformance"
        entry = decision(package, "excluded-api", "The conformance helper migration is in UPGRADING.md.")
        key = (package, entry["change"])
        self.assertIn(entry["reason"], review({key: MINOR}, [entry]))
        for release in (PATCH, ("1.2.3", "1.3.1", True), ("1.2.3", "1.3.0", False)):
            with self.subTest(release=release), self.assertRaisesRegex(ValueError, "minor release and an entry"):
                review({key: release}, [entry])

    def test_every_review_matches_one_exact_finding(self):
        entry = decision(ROOT + "/examples/tool", "excluded-api", "The examples directory is excluded.")
        findings = {(entry["package"], entry["change"]): PATCH}
        cases = [
            ([], "still need review"),
            ([entry, entry], "duplicate review"),
            ([dict(entry, change="Other: removed")], "no matching"),
            ([dict(entry, reason="  ")], "needs a package, change, basis and reason"),
            ([dict(entry, basis="")], "needs a package, change, basis and reason"),
            ({"all": True}, "JSON array"),
        ]
        for entries, message in cases:
            with self.subTest(entries=entries), self.assertRaisesRegex(ValueError, message):
                review(findings, entries)
        self.assertEqual(review({}, []), "")
        with self.assertRaisesRegex(ValueError, "no matching"):
            review({}, [entry])


if __name__ == "__main__":
    unittest.main()
