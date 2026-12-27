// Command commitpaths fails when a commit that releases touches more than
// one released component: sqlstore/, a Go module released by itself, and
// the library around it.
//
// A component's next version and changelog come from the commits that
// touch its paths (.gitlab/scripts/release-prep.sh, cliff.toml). A commit
// that releases and touches both therefore releases both, with the one
// message and breaking-change note in each changelog. A library change
// with one line under sqlstore/ makes a sqlstore release nothing in
// sqlstore asked for, and a sqlstore change with one line outside it
// makes a library release.
//
// Commits that release nothing (docs, test, chore, ci, refactor and the
// like, unless marked as breaking) may touch anything.
//
// Usage (from the repository root): go run ./.gitlab/scripts/commitpaths <base>
// checks the commits of <base>..HEAD, merges excepted.
package main

import (
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
)

// The paths of each released component, as release-prep.sh gives them to
// git-cliff: sqlstore is what is under sqlstore/, and the library is
// everything else but the paths that release nothing.
const sqlstorePath = "sqlstore/"

var unreleasedPaths = []string{"examples/", "interop/fapigo-client/"}

// A Conventional Commits subject: type, optional scope, optional "!".
var subject = regexp.MustCompile(`^([a-z]+)(\([^)]*\))?(!)?: `)

// The commit types that release (cliff.toml's commit_parsers).
var releasingTypes = map[string]bool{"feat": true, "fix": true, "perf": true, "revert": true}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: go run ./.gitlab/scripts/commitpaths <base>")
		os.Exit(2)
	}
	problems, err := run(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, "commitpaths:", err)
		os.Exit(1)
	}
	if len(problems) == 0 {
		fmt.Println("commitpaths: no commit releases both the library and sqlstore")
		return
	}
	for _, p := range problems {
		fmt.Fprintln(os.Stderr, "commitpaths: "+p)
	}
	fmt.Fprintln(os.Stderr, "commitpaths: a commit under sqlstore/ releases sqlstore and one outside it releases the library, each with the commit's own changelog entry and breaking-change note. Keep what changes under sqlstore/ in a commit of its own: feat(sqlstore) or fix(sqlstore) if sqlstore should be released for it, docs(sqlstore), test(sqlstore) or chore(sqlstore) if it shouldn't (see CONTRIBUTING.md, Commit messages)")
	os.Exit(1)
}

// run checks the commits of base..HEAD and returns a line for each that
// releases both components.
func run(base string) ([]string, error) {
	if _, err := git("merge-base", "--is-ancestor", base, "HEAD"); err != nil {
		return nil, fmt.Errorf("%s isn't an ancestor of HEAD in this clone, so the commits to check can't be listed: fetch more history", base)
	}
	commits, err := git("rev-list", "--no-merges", "--reverse", base+"..HEAD")
	if err != nil {
		return nil, err
	}
	var problems []string
	for _, commit := range strings.Fields(commits) {
		message, err := git("show", "-s", "--format=%B", commit)
		if err != nil {
			return nil, err
		}
		files, err := git("diff-tree", "--root", "--no-commit-id", "--name-only", "-r", commit)
		if err != nil {
			return nil, err
		}
		if p := check(message, strings.Split(strings.TrimSpace(files), "\n")); p != "" {
			problems = append(problems, fmt.Sprintf("%.8s %q %s", commit, firstLine(message), p))
		}
	}
	return problems, nil
}

// check returns what is wrong with a commit that has message and changes
// files, or "" if it releases at most one component.
func check(message string, files []string) string {
	if !releases(message) {
		return ""
	}
	var library, sqlstore []string
	for _, file := range files {
		switch {
		case file == "":
		case strings.HasPrefix(file, sqlstorePath):
			sqlstore = append(sqlstore, file)
		case !unreleased(file):
			library = append(library, file)
		}
	}
	if len(library) == 0 || len(sqlstore) == 0 {
		return ""
	}
	return fmt.Sprintf("releases, and changes both the library (%s) and sqlstore (%s)", some(library), some(sqlstore))
}

// releases reports whether a commit with message makes a release: its
// type is one that does, or it is marked as breaking, by "!" or by a
// BREAKING CHANGE footer, whatever its type.
func releases(message string) bool {
	m := subject.FindStringSubmatch(firstLine(message))
	if m == nil {
		// Not a Conventional Commit: git-cliff leaves it out.
		return false
	}
	if releasingTypes[m[1]] || m[3] == "!" {
		return true
	}
	for _, line := range strings.Split(message, "\n") {
		if strings.HasPrefix(line, "BREAKING CHANGE: ") || strings.HasPrefix(line, "BREAKING-CHANGE: ") {
			return true
		}
	}
	return false
}

func unreleased(file string) bool {
	for _, path := range unreleasedPaths {
		if strings.HasPrefix(file, path) {
			return true
		}
	}
	return false
}

func firstLine(message string) string {
	line, _, _ := strings.Cut(message, "\n")
	return line
}

// some names up to three of files, and counts the rest.
func some(files []string) string {
	if len(files) <= 3 {
		return strings.Join(files, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(files[:3], ", "), len(files)-3)
}

func git(args ...string) (string, error) {
	out, err := exec.Command("git", args...).Output()
	if err != nil {
		return "", fmt.Errorf("git %s: %w", strings.Join(args, " "), err)
	}
	return string(out), nil
}
