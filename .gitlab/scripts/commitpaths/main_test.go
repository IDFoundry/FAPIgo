package main

import (
	"os"
	"strings"
	"testing"
)

// TestCheck: only a commit that releases, and changes both the library
// and sqlstore, is a problem.
func TestCheck(t *testing.T) {
	library, sqlstore := "server/token.go", "sqlstore/client.go"
	for name, tc := range map[string]struct {
		message string
		files   []string
		problem bool
	}{
		"a breaking library change with a comment under sqlstore": {"feat!: rename a method", []string{library, "keys/assurance.go", sqlstore}, true},
		"a sqlstore feature with a line of root documentation":    {"feat(sqlstore): add a store", []string{sqlstore, "GETTING_STARTED.md"}, true},
		"a fix across both":                                       {"fix: handle an outage", []string{library, sqlstore}, true},
		"a performance change across both":                        {"perf: batch lookups", []string{library, sqlstore}, true},
		"a revert across both":                                    {"revert: batch lookups", []string{library, sqlstore}, true},
		"a refactor marked as breaking, across both":              {"refactor!: move a type", []string{library, sqlstore}, true},
		"a chore with a breaking footer, across both":             {"chore: drop a field\n\nBREAKING CHANGE: the field is gone", []string{library, sqlstore}, true},
		"the hyphenated footer":                                   {"chore: drop a field\n\nBREAKING-CHANGE: the field is gone", []string{library, sqlstore}, true},
		"the library alone":                                       {"feat!: rename a method", []string{library, "UPGRADING.md"}, false},
		"sqlstore alone":                                          {"fix(sqlstore): close a row set", []string{sqlstore, "sqlstore/README.md"}, false},
		"the library and an example, which releases nothing":      {"feat: add an option", []string{library, "examples/payment-consent/main.go"}, false},
		"sqlstore and the interop client, which releases nothing": {"fix(sqlstore): close a row set", []string{sqlstore, "interop/fapigo-client/main.go"}, false},
		"documentation across both":                               {"docs: correct a name", []string{library, sqlstore}, false},
		"tests across both":                                       {"test: cover an outage", []string{library, sqlstore}, false},
		"a refactor across both":                                  {"refactor: move a helper", []string{library, sqlstore}, false},
		"a message that isn't a Conventional Commit":              {"Merge branch 'main' into feature", []string{library, sqlstore}, false},
		"breaking named only in prose":                            {"docs: say what a BREAKING CHANGE: footer does", []string{library, sqlstore}, false},
		"a directory that only starts like sqlstore":              {"fix: handle an outage", []string{library, "sqlstorefoo/x.go"}, false},
	} {
		got := check(tc.message, tc.files)
		if (got != "") != tc.problem {
			t.Errorf("%s: check = %q, want a problem: %v", name, got, tc.problem)
		}
	}
}

// TestCheckNamesTheFiles: the problem says which files put the commit in
// each component, a few of them.
func TestCheckNamesTheFiles(t *testing.T) {
	got := check("feat!: rename a method", []string{"a.go", "b.go", "c.go", "d.go", "e.go", "sqlstore/client.go"})
	if want := "releases, and changes both the library (a.go, b.go, c.go and 2 more) and sqlstore (sqlstore/client.go)"; got != want {
		t.Errorf("check = %q, want %q", got, want)
	}
}

// TestPathsMatchReleasePrep: the components here are the ones
// release-prep.sh gives git-cliff, so the two can't drift apart.
func TestPathsMatchReleasePrep(t *testing.T) {
	raw, err := os.ReadFile("../release-prep.sh")
	if err != nil {
		t.Fatal(err)
	}
	script := string(raw)
	if want := `"sqlstore|sqlstore/v|sqlstore/CHANGELOG.md|--include-path ` + sqlstorePath + `**"`; !strings.Contains(script, want) {
		t.Errorf("release-prep.sh has no component %s", want)
	}
	excluded := "--exclude-path examples/** --exclude-path sqlstore/** --exclude-path interop/fapigo-client/**"
	if !strings.Contains(script, `"fapigo|v|CHANGELOG.md|`+excluded+`"`) {
		t.Errorf("release-prep.sh's library component no longer excludes exactly %q: update unreleasedPaths and sqlstorePath to match it", excluded)
	}
	for _, path := range append([]string{sqlstorePath}, unreleasedPaths...) {
		if !strings.Contains(excluded, "--exclude-path "+path+"**") {
			t.Errorf("%s isn't one of the paths release-prep.sh excludes from the library", path)
		}
	}
}

// TestCliffReleasingTypes: the types that release here are the ones
// cliff.toml gives a changelog group.
func TestCliffReleasingTypes(t *testing.T) {
	raw, err := os.ReadFile("../../../cliff.toml")
	if err != nil {
		t.Fatal(err)
	}
	for typ := range releasingTypes {
		if !strings.Contains(string(raw), `{ message = "^`+typ+`", group = `) {
			t.Errorf("cliff.toml has no changelog group for %q commits", typ)
		}
	}
	if got := strings.Count(string(raw), `", group = "<!-- `) - strings.Count(string(raw), "skip = true"); got != len(releasingTypes) {
		t.Errorf("cliff.toml groups %d commit types that release, and releasingTypes has %d", got, len(releasingTypes))
	}
}
