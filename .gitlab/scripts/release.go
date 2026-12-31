// Command release creates the GitLab release, and with it the tag, for each
// version .release-manifest.json names that isn't released yet. The release
// job runs it on every main pipeline, so merging a release merge request
// (from .gitlab/scripts/release-prep.sh) releases its versions, and a run
// with nothing new verifies the existing releases.
//
// Each version is published by the pipeline for the main commit that
// introduced it in the manifest. Later pipelines verify that commit. A
// version introduced again, by the revert of a later release or by a
// release prepared again after its own was reverted, is accepted where
// any of those commits released it, and created only by the pipeline for
// the latest of them while the remote default branch still names it.
// Each release takes its notes from the version's section of CHANGELOG.md. It
// authenticates with the job's own CI_JOB_TOKEN: no stored token.
//
// It refuses a version Go wouldn't serve: v2 or later for a module whose
// path doesn't end in that major version (/v2), which would leave a tag
// nobody can use, and later versions worked out from it. And it refuses
// to release a component that requires a version of the library later
// than the one .release-manifest.json names: nobody could build it. The
// library is released first, so a component released with the library
// version it requires finds that version's tag made.
//
// Usage (from the repository root): go run .gitlab/scripts/release.go [-dry-run]
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

type component struct {
	name      string // key in .release-manifest.json
	tagPrefix string
	changelog string
	goMod     string // the module's go.mod
}

// The library is first: another component may require the version
// released in the same run.
var components = []component{
	{name: libraryComponent, tagPrefix: "v", changelog: "CHANGELOG.md", goMod: "go.mod"},
	{name: "sqlstore", tagPrefix: "sqlstore/v", changelog: "sqlstore/CHANGELOG.md", goMod: "sqlstore/go.mod"},
}

// libraryComponent is the library's key in .release-manifest.json, and
// libraryModule its module path, which the other components require.
const (
	libraryComponent = "fapigo"
	libraryModule    = "go.idfoundry.dev/fapigo"
	manifestPath     = ".release-manifest.json"
)

func main() {
	dryRun := flag.Bool("dry-run", false, "print each version's notes and which commit's pipeline releases it, without calling the API")
	flag.Parse()
	if err := run(*dryRun); err != nil {
		fmt.Fprintln(os.Stderr, "release:", err)
		os.Exit(1)
	}
}

func run(dryRun bool) error {
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return err
	}
	var manifest map[string]string
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return fmt.Errorf(".release-manifest.json: %w", err)
	}

	api := gitlabAPI{
		base:    os.Getenv("CI_API_V4_URL"),
		project: os.Getenv("CI_PROJECT_ID"),
		token:   os.Getenv("CI_JOB_TOKEN"),
		client:  &http.Client{Timeout: 30 * time.Second},
	}
	ref := os.Getenv("CI_COMMIT_SHA")
	if !dryRun && (api.base == "" || api.project == "" || api.token == "" || ref == "") {
		return errors.New("CI_API_V4_URL, CI_PROJECT_ID, CI_JOB_TOKEN and CI_COMMIT_SHA must be set (run in CI, or pass -dry-run)")
	}
	history, err := currentReleaseHistory()
	if dryRun {
		return previewReleases(manifest, ref, history, err)
	}
	if err != nil {
		return err
	}
	for _, c := range components {
		version := manifest[c.name]
		if err := release(api, c, version, manifest[libraryComponent], ref, history.target(c.name, version), history.confirmHead); err != nil {
			return err
		}
	}
	return nil
}

// previewReleases is the dry run: for each version the manifest names it
// prints the notes and which commit's pipeline creates the release, as
// the job acting for ref would find them, HEAD when ref is empty. It
// calls no API, so it can't say whether a release exists already.
func previewReleases(manifest map[string]string, ref string, history releaseHistory, historyErr error) error {
	if ref == "" {
		head, err := gitOutput("rev-parse", "--verify", "HEAD")
		if err != nil {
			return err
		}
		ref = strings.TrimSpace(string(head))
	}
	for _, c := range components {
		version := manifest[c.name]
		if version == "" {
			return fmt.Errorf(".release-manifest.json has no version for %s", c.name)
		}
		tag := c.tagPrefix + version
		notes, err := releaseNotes(c, version)
		if err != nil {
			return fmt.Errorf("%s: %w", tag, err)
		}
		target := releaseTarget{inactive: historyErr}
		if historyErr == nil {
			target = history.target(c.name, version)
		}
		fmt.Printf("%s: %s, with notes:\n%s\n\n", tag, releasePlan(ref, target), notes)
	}
	return historyErr
}

// releasePlan says which commit's pipeline creates a version's release,
// for a dry run acting for ref against the current default branch.
func releasePlan(ref string, target releaseTarget) string {
	if target.pending != "" {
		return target.pending + ": once this is merged, the pipeline of the commit that merges it creates the release"
	}
	if target.inactive != nil {
		return fmt.Sprintf("cannot create a missing release (%v)", target.inactive)
	}
	introduced := target.introduced
	plan := fmt.Sprintf("introduced by %s, whose pipeline alone creates the release: this commit's, %s, only verifies one", introduced[0], ref)
	if ref == introduced[0] {
		plan = fmt.Sprintf("introduced by this commit, %s, whose pipeline creates the release if there is none", ref)
	}
	if earlier := introduced[1:]; len(earlier) > 0 {
		plan += fmt.Sprintf(" (one that exists is accepted at %s too, where the version was introduced before)", strings.Join(earlier, " or "))
	}
	return plan
}

// gitOutput runs git with args and returns what it printed. A failure
// carries what git said: without it the job's log shows only an exit
// status.
func gitOutput(args ...string) ([]byte, error) {
	out, err := exec.Command("git", args...).Output()
	var exit *exec.ExitError
	if errors.As(err, &exit) && len(bytes.TrimSpace(exit.Stderr)) > 0 {
		return nil, fmt.Errorf("%w: %s", err, bytes.TrimSpace(exit.Stderr))
	}
	return out, err
}

// Git can print a credential-bearing URL or the job token in a transport
// error. Keep the reason for the failure in the release log.
var gitDiagnosticURL = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://\S+`)

func remoteGitDiagnostic(stderr []byte) string {
	const limit = 8 << 10
	var prefix string
	if len(stderr) > limit {
		// Keep the final error lines. Dropping the first partial line also
		// avoids printing a credential whose URL prefix was truncated.
		_, stderr, _ = bytes.Cut(stderr[len(stderr)-limit:], []byte{'\n'})
		prefix = "[earlier Git output omitted]\n"
	}
	message := gitDiagnosticURL.ReplaceAllStringFunc(strings.TrimSpace(string(stderr)), func(word string) string {
		// Git commonly quotes a URL and follows it with a colon.
		end := len(strings.TrimRight(word, "'\":"))
		return "[remote URL]" + word[end:]
	})
	if token := os.Getenv("CI_JOB_TOKEN"); token != "" {
		message = strings.ReplaceAll(message, token, "[redacted]")
	}
	return strings.TrimSpace(prefix + message)
}

func remoteGit(timeout time.Duration, operation string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", append([]string{operation}, args...)...)
	// Let Git stop its transport, then bound the wait for Git and for helpers
	// that still hold its output pipes. Interrupt is unsupported on Windows.
	cmd.Cancel = func() error {
		if err := cmd.Process.Signal(os.Interrupt); err != nil {
			return cmd.Process.Kill()
		}
		return nil
	}
	cmd.WaitDelay = time.Second
	cmd.Env = append(cmd.Environ(), "GIT_TRACE_REDACT=1")
	out, err := cmd.Output()
	if err == nil && ctx.Err() == nil {
		return out, nil
	}
	var exit *exec.ExitError
	var detail string
	if errors.As(err, &exit) {
		// Output bounds the captured stderr. Redact the wrapped error too.
		detail = remoteGitDiagnostic(exit.Stderr)
		exit.Stderr = []byte(detail)
	}
	if deadline := ctx.Err(); deadline != nil {
		err = fmt.Errorf("%w after %s", deadline, timeout)
	}
	if detail != "" {
		err = fmt.Errorf("%w: %s", err, detail)
	}
	return nil, fmt.Errorf("git %s: %w", operation, err)
}

// manifestHistory follows first parents to trace the revisions on main.
func manifestHistory(ref string) ([]string, error) {
	shallow, err := gitOutput("rev-parse", "--is-shallow-repository")
	if err != nil {
		return nil, fmt.Errorf("checking release history: %w", err)
	}
	if strings.TrimSpace(string(shallow)) != "false" {
		return nil, errors.New("verifying release commits requires a full Git history")
	}
	log, err := gitOutput("log", "--first-parent", "--format=%H", ref, "--", manifestPath)
	if err != nil {
		return nil, fmt.Errorf("reading manifest history at %s: %w", ref, err)
	}
	return strings.Fields(string(log)), nil
}

// manifestRevision is the manifest as one commit on main left it.
type manifestRevision struct {
	sha      string
	versions map[string]string
}

// manifestAt reads the manifest at sha. One that can't be decoded names
// no version: it released nothing, and failing on it would fail every
// later pipeline too, long after the manifest was repaired.
func manifestAt(sha string) (manifestRevision, error) {
	raw, err := gitOutput("show", sha+":"+manifestPath)
	if err != nil {
		return manifestRevision{}, fmt.Errorf("reading %s at %s: %w", manifestPath, sha, err)
	}
	var versions map[string]string
	if err := json.Unmarshal(raw, &versions); err != nil {
		versions = nil
	}
	return manifestRevision{sha: sha, versions: versions}, nil
}

// releaseHistory is the manifest history at an immutable tip read from
// origin. A checkout or a cached remote-tracking ref can predate a withdrawal.
type releaseHistory struct {
	branch, tip string
	revisions   []manifestRevision
}

// Read the symbolic HEAD and its commit together. Even the default branch's
// name recorded by an old pipeline may no longer be current.
func remoteHead() (branch, tip string, err error) {
	out, err := remoteGit(30*time.Second, "ls-remote", "--exit-code", "--symref", "origin", "HEAD")
	if err != nil {
		return "", "", fmt.Errorf("reading the default branch from origin: %w", err)
	}
	// Git's pattern can also match branch names ending in /HEAD.
	var symref string
	for line := range strings.Lines(string(out)) {
		value, ok := strings.CutSuffix(strings.TrimSpace(line), "\tHEAD")
		if !ok {
			continue
		}
		if name, ok := strings.CutPrefix(value, "ref: "); ok {
			symref = name
		} else {
			tip = value
		}
	}
	branch, ok := strings.CutPrefix(symref, "refs/heads/")
	if !ok || branch == "" || tip == "" {
		return "", "", errors.New("origin did not report a default branch and its commit")
	}
	return branch, tip, nil
}

func currentReleaseHistory() (releaseHistory, error) {
	branch, tip, err := remoteHead()
	if err != nil {
		return releaseHistory{}, err
	}
	if err := exec.Command("git", "cat-file", "-e", tip+"^{commit}").Run(); err != nil {
		// Bring a newer tip into an old checkout without moving any refs.
		// Read only the advertised SHA even if the branch moves during fetch.
		if _, err := remoteGit(2*time.Minute, "fetch", "--no-tags", "--no-recurse-submodules", "--no-write-fetch-head", "--refmap=", "origin", "refs/heads/"+branch); err != nil {
			return releaseHistory{}, fmt.Errorf("fetching history for origin/%s at %s: %w", branch, tip, err)
		}
	}
	revisions, err := manifestRevisions(tip)
	return releaseHistory{branch: branch, tip: tip, revisions: revisions}, err
}

// confirmHead is the last check before a release POST. If the branch
// moved during verification, a retry makes a fresh per-component decision.
func (h releaseHistory) confirmHead() error {
	branch, tip, err := remoteHead()
	if err != nil {
		return err
	}
	if branch != h.branch || tip != h.tip {
		return fmt.Errorf("default branch moved from origin/%s at %s to origin/%s at %s during release verification. Retry the job to check the updated manifest", h.branch, h.tip, branch, tip)
	}
	return nil
}

func manifestRevisions(ref string) ([]manifestRevision, error) {
	history, err := manifestHistory(ref)
	if err != nil {
		return nil, err
	}
	revisions := make([]manifestRevision, 0, len(history))
	for _, sha := range history {
		revision, err := manifestAt(sha)
		if err != nil {
			return nil, err
		}
		revisions = append(revisions, revision)
	}
	if len(revisions) == 0 || revisions[0].versions == nil {
		return nil, fmt.Errorf("cannot read the current release manifest at %s", ref)
	}
	return revisions, nil
}

// A withdrawn version can still have a valid existing release. Only a
// version the branch currently names is eligible for creation.
type releaseTarget struct {
	introduced []string
	inactive   error
	// pending says, for a dry run, that the branch has never named the
	// version: a release prepared and not merged yet, which is no refusal.
	pending string
}

func (h releaseHistory) target(name, version string) releaseTarget {
	target := releaseTarget{introduced: introductions(h.revisions, name, version)}
	if current := h.revisions[0].versions[name]; current != version {
		target.inactive = fmt.Errorf("origin/%s at %s names %q for %s, cannot publish %q", h.branch, h.tip, current, name, version)
		if len(target.introduced) == 0 {
			target.pending = fmt.Sprintf("not on origin/%s yet, which names %q for %s at %s", h.branch, current, name, h.tip)
		}
	}
	return target
}

// introductions returns the commits among revisions, the latest first,
// that introduced version for the component name.
func introductions(revisions []manifestRevision, name, version string) []string {
	var commits []string
	for i, revision := range revisions {
		if revision.versions[name] != version {
			continue
		}
		if i+1 == len(revisions) || revisions[i+1].versions[name] != version {
			commits = append(commits, revision.sha)
		}
	}
	return commits
}

// release creates c's release at version, unless it exists already.
// library is the library's version in .release-manifest.json: released
// by now, or by this run before c.
// An existing release must be at one of the introductions on the default
// branch. Only the latest introduction of an active version may create it.
func release(api gitlabAPI, c component, version, library, ref string, target releaseTarget, confirmHead func() error) error {
	if version == "" {
		return fmt.Errorf(".release-manifest.json has no version for %s", c.name)
	}
	tag := c.tagPrefix + version
	notes, err := releaseNotes(c, version)
	if err != nil {
		return fmt.Errorf("%s: %w", tag, err)
	}
	if len(target.introduced) == 0 {
		return fmt.Errorf("%s: version has no introduction on the default branch", tag)
	}
	released, err := api.alreadyReleased(tag, target.introduced)
	if err != nil {
		return fmt.Errorf("%s: %w", tag, err)
	}
	if released != "" {
		fmt.Printf("%s: verified existing release at %s\n", tag, released)
		return nil
	}
	if target.inactive != nil {
		return fmt.Errorf("%s: %w", tag, target.inactive)
	}
	if latest := target.introduced[0]; ref != latest {
		return fmt.Errorf("%s: release is missing. Retry the release job for %s, the main commit that introduced this version, or, if its pipeline can't pass, revert that release and prepare it again (see CONTRIBUTING.md, Releasing)", tag, latest)
	}
	if err := checkRequiredLibrary(c.goMod, library); err != nil {
		return fmt.Errorf("%s: %w", tag, err)
	}
	if err := confirmHead(); err != nil {
		return fmt.Errorf("%s: %w", tag, err)
	}
	if err := api.createRelease(tag, ref, notes); err != nil {
		return fmt.Errorf("%s: %w", tag, err)
	}
	fmt.Printf("%s: verified new release at %s\n", tag, ref)
	return nil
}

// releaseNotes returns version's section of c's CHANGELOG.md, once the go
// command would serve that version from c's module path.
func releaseNotes(c component, version string) (string, error) {
	modulePath, err := modulePathOf(c.goMod)
	if err != nil {
		return "", err
	}
	if err := checkServable(modulePath, version); err != nil {
		return "", err
	}
	return changelogSection(c.changelog, version)
}

// modulePathOf returns the module path a go.mod declares.
func modulePathOf(goMod string) (string, error) {
	raw, err := os.ReadFile(goMod)
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if path, ok := strings.CutPrefix(strings.TrimSpace(line), "module "); ok {
			return strings.Trim(strings.TrimSpace(path), `"`), nil
		}
	}
	return "", fmt.Errorf("%s declares no module path", goMod)
}

// requiredLibraryVersion returns the version of the library goMod
// requires, without its "v", or "" when it requires none (the library's
// own go.mod). A replace directive isn't a requirement: whoever depends
// on the module gets the required version, whatever it is replaced with
// here.
func requiredLibraryVersion(goMod string) (string, error) {
	raw, err := os.ReadFile(goMod)
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.Contains(line, "=>") {
			continue
		}
		fields := strings.Fields(strings.TrimPrefix(strings.TrimSpace(line), "require "))
		if len(fields) >= 2 && fields[0] == libraryModule {
			return strings.TrimPrefix(fields[1], "v"), nil
		}
	}
	return "", nil
}

// checkRequiredLibrary refuses to release the component whose go.mod is
// goMod when it requires a version of the library later than library,
// the one .release-manifest.json names. Such a release could be built
// by nobody: the go command would find no such version of the library.
func checkRequiredLibrary(goMod, library string) error {
	required, err := requiredLibraryVersion(goMod)
	if err != nil || required == "" {
		return err
	}
	later, err := laterVersion(required, library)
	if err != nil {
		return fmt.Errorf("%s requires %s %s: %w", goMod, libraryModule, required, err)
	}
	if later {
		return fmt.Errorf("%s requires %s v%s, and the latest release .release-manifest.json names is v%s: nobody could build this release. Release the library as v%s with it (see CONTRIBUTING.md, Releasing)", goMod, libraryModule, required, library, required)
	}
	return nil
}

// laterVersion reports whether version a (x.y.z) is later than b.
func laterVersion(a, b string) (bool, error) {
	as, err := versionNumbers(a)
	if err != nil {
		return false, err
	}
	bs, err := versionNumbers(b)
	if err != nil {
		return false, err
	}
	for i := range as {
		if as[i] != bs[i] {
			return as[i] > bs[i], nil
		}
	}
	return false, nil
}

// versionNumbers returns the three numbers of version x.y.z.
func versionNumbers(version string) ([3]int, error) {
	var numbers [3]int
	parts := strings.Split(version, ".")
	if len(parts) != len(numbers) {
		return numbers, fmt.Errorf("version %q isn't of the form x.y.z", version)
	}
	for i, part := range parts {
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 {
			return numbers, fmt.Errorf("version %q isn't of the form x.y.z", version)
		}
		numbers[i] = n
	}
	return numbers, nil
}

// checkServable refuses a version the go command wouldn't serve from
// modulePath: one that isn't x.y.z, and one of major version 2 or later
// unless the path ends in that major version, as /v2.
func checkServable(modulePath, version string) error {
	parts := strings.Split(version, ".")
	if len(parts) != 3 {
		return fmt.Errorf("version %q isn't of the form x.y.z", version)
	}
	for _, part := range parts {
		if n, err := strconv.Atoi(part); err != nil || n < 0 || strconv.Itoa(n) != part {
			return fmt.Errorf("version %q isn't of the form x.y.z", version)
		}
	}
	major, _ := strconv.Atoi(parts[0])
	if suffix := fmt.Sprintf("/v%d", major); major >= 2 && !strings.HasSuffix(modulePath, suffix) {
		return fmt.Errorf("Go serves a v%d only from a module path ending in %s, and this module is %s: a v%d tag would be one nobody can use. Give the module that path first (see CONTRIBUTING.md, Releasing)", major, suffix, modulePath, major)
	}
	return nil
}

// changelogSection returns the body of the "## [version]" (or "## version")
// section of a CHANGELOG.md, up to the next "## " heading, trimmed.
func changelogSection(path, version string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	var b strings.Builder
	in := false
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "## ") {
			if in {
				break
			}
			heading := strings.TrimPrefix(line, "## ")
			if strings.HasPrefix(heading, "["+version+"]") || strings.HasPrefix(heading, version+" ") {
				in = true
				b.WriteString(line + "\n")
			}
			continue
		}
		if in {
			b.WriteString(line + "\n")
		}
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	if !in {
		return "", fmt.Errorf("%s has no section for %s", path, version)
	}
	return strings.TrimSpace(b.String()), nil
}

type gitlabAPI struct {
	base, project, token string
	client               *http.Client
}

func (a gitlabAPI) releaseURL(tag string) string {
	u := fmt.Sprintf("%s/projects/%s/releases", a.base, url.PathEscape(a.project))
	if tag != "" {
		u += "/" + url.PathEscape(tag)
	}
	return u
}

func (a gitlabAPI) do(method, u string, body any) (int, []byte, error) {
	var r io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		r = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, u, r)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("JOB-TOKEN", a.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	const maxBody = 1 << 20
	out, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if len(out) > maxBody {
		return resp.StatusCode, nil, errors.New("GitLab response exceeds 1 MiB")
	}
	return resp.StatusCode, out, err
}

// checkCommit returns the commit a GitLab response reports, which must be
// one of expected. It uses commit.id for both kinds of response: on an
// annotated tag, target can identify the tag object instead of its commit.
func checkCommit(body []byte, expected []string) (string, error) {
	var result struct {
		Commit struct {
			ID string `json:"id"`
		} `json:"commit"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return "", fmt.Errorf("cannot read commit.id: %w", err)
	}
	if result.Commit.ID == "" {
		return "", errors.New("missing commit.id")
	}
	if !slices.Contains(expected, result.Commit.ID) {
		return "", fmt.Errorf("GitLab reported commit %q, expected %s", result.Commit.ID, strings.Join(expected, " or "))
	}
	return result.Commit.ID, nil
}

// lookupCommit returns the commit GitLab reports at u, one of expected,
// or "" when there is nothing at u.
func (a gitlabAPI) lookupCommit(u string, expected []string) (string, error) {
	status, body, err := a.do(http.MethodGet, u, nil)
	switch {
	case err != nil:
		return "", err
	case status == http.StatusOK:
		return checkCommit(body, expected)
	case status == http.StatusNotFound:
		return "", nil
	default:
		return "", fmt.Errorf("HTTP %d: %s", status, body)
	}
}

func (a gitlabAPI) tagAt(tag string, expected []string) (string, error) {
	u := fmt.Sprintf("%s/projects/%s/repository/tags/%s", a.base, url.PathEscape(a.project), url.PathEscape(tag))
	commit, err := a.lookupCommit(u, expected)
	if err != nil {
		return "", fmt.Errorf("checking tag: %w", err)
	}
	return commit, nil
}

// alreadyReleased returns the commit tag is released at, one of
// introduced, or "" when it isn't released. The tag is checked either
// way. A released tag is at its release's commit. One without a release
// is the tag GitLab would release where it is, so it must be at the
// latest of introduced, where a release is created.
func (a gitlabAPI) alreadyReleased(tag string, introduced []string) (string, error) {
	released, err := a.lookupCommit(a.releaseURL(tag), introduced)
	if err != nil {
		return "", fmt.Errorf("checking existing release: %w", err)
	}
	at := introduced[:1]
	if released != "" {
		at = []string{released}
	}
	tagged, err := a.tagAt(tag, at)
	if err != nil {
		return "", err
	}
	if released != "" && tagged == "" {
		return "", errors.New("release exists but its tag is missing")
	}
	return released, nil
}

// GitLab honors ref only when it creates the tag. Verify both its creation
// response and the resulting tag before reporting success.
func (a gitlabAPI) createRelease(tag, ref, notes string) error {
	status, body, err := a.do(http.MethodPost, a.releaseURL(""), map[string]string{
		"name":        tag,
		"tag_name":    tag,
		"ref":         ref,
		"description": notes,
	})
	if err != nil {
		return err
	}
	if status != http.StatusCreated {
		return fmt.Errorf("creating the release: HTTP %d: %s", status, body)
	}
	if _, err := checkCommit(body, []string{ref}); err != nil {
		return fmt.Errorf("checking created release: %w", err)
	}
	tagged, err := a.tagAt(tag, []string{ref})
	if err != nil {
		return err
	}
	if tagged == "" {
		return errors.New("created release but its tag is missing")
	}
	return nil
}
