// Command release creates the GitLab release, and with it the tag, for each
// version .release-manifest.json names that isn't released yet. The release
// job runs it on every main pipeline, so merging a release merge request
// (from .gitlab/scripts/release-prep.sh) releases its versions, and a run
// with nothing new verifies the existing releases.
//
// Each version is published by the pipeline for the first main commit
// that names it in the manifest. Later pipelines verify that same commit.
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
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"os/exec"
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
	dryRun := flag.Bool("dry-run", false, "print what would be released without calling the API")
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

	var commits map[string]string
	if !dryRun {
		commits, err = manifestCommits(ref, manifest)
		if err != nil {
			return err
		}
	}
	for _, c := range components {
		if err := release(api, c, manifest[c.name], manifest[libraryComponent], ref, commits[c.name], dryRun); err != nil {
			return err
		}
	}
	return nil
}

// manifestHistory follows first parents to trace the revisions on main.
func manifestHistory(ref string) ([]string, error) {
	shallow, err := exec.Command("git", "rev-parse", "--is-shallow-repository").Output()
	if err != nil {
		return nil, fmt.Errorf("checking release history: %w", err)
	}
	if strings.TrimSpace(string(shallow)) != "false" {
		return nil, errors.New("verifying release commits requires a full Git history")
	}
	log, err := exec.Command("git", "log", "--first-parent", "--format=%H", ref, "--", manifestPath).Output()
	if err != nil {
		return nil, fmt.Errorf("reading manifest history at %s: %w", ref, err)
	}
	return strings.Fields(string(log)), nil
}

func manifestAt(sha string) (map[string]string, error) {
	raw, err := exec.Command("git", "show", sha+":"+manifestPath).Output()
	if err != nil {
		return nil, fmt.Errorf("reading %s at %s: %w", manifestPath, sha, err)
	}
	var versions map[string]string
	if err := json.Unmarshal(raw, &versions); err != nil {
		return nil, fmt.Errorf("decoding %s at %s: %w", manifestPath, sha, err)
	}
	return versions, nil
}

// manifestCommits finds the main-branch commit that introduced each current
// version. Comparing manifest values ignores formatting and sibling releases.
func manifestCommits(ref string, versions map[string]string) (map[string]string, error) {
	history, err := manifestHistory(ref)
	if err != nil {
		return nil, err
	}
	commits := make(map[string]string)
	pending := maps.Clone(versions)
	for _, sha := range history {
		at, err := manifestAt(sha)
		if err != nil {
			return nil, err
		}
		for name, version := range pending {
			if at[name] != version {
				delete(pending, name)
				continue
			}
			commits[name] = sha
		}
		if len(pending) == 0 {
			break
		}
	}
	for name, version := range versions {
		if commits[name] == "" {
			return nil, fmt.Errorf("cannot establish the release commit for %s %s at %s", name, version, ref)
		}
	}
	return commits, nil
}

// release creates c's release at version, unless it exists already, or
// with dryRun prints what it would be. library is the library's version
// in .release-manifest.json: released by now, or by this run before c.
func release(api gitlabAPI, c component, version, library, ref, expected string, dryRun bool) error {
	if version == "" {
		return fmt.Errorf(".release-manifest.json has no version for %s", c.name)
	}
	tag := c.tagPrefix + version
	notes, err := releaseNotes(c, version)
	if err != nil {
		return fmt.Errorf("%s: %w", tag, err)
	}
	if dryRun {
		fmt.Printf("%s: would release at %s with notes:\n%s\n\n", tag, refOrHEAD(ref), notes)
		return nil
	}
	exists, err := api.alreadyReleased(tag, expected)
	if err != nil {
		return fmt.Errorf("%s: %w", tag, err)
	}
	if exists {
		fmt.Printf("%s: verified existing release at %s\n", tag, expected)
		return nil
	}
	if ref != expected {
		return fmt.Errorf("%s: release is missing. Retry the release job for %s, the main commit that introduced this version", tag, expected)
	}
	if err := checkRequiredLibrary(c.goMod, library); err != nil {
		return fmt.Errorf("%s: %w", tag, err)
	}
	if err := api.createRelease(tag, ref, notes); err != nil {
		return fmt.Errorf("%s: %w", tag, err)
	}
	fmt.Printf("%s: verified new release at %s\n", tag, expected)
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

func refOrHEAD(ref string) string {
	if ref == "" {
		return "HEAD"
	}
	return ref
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

// checkCommit uses commit.id for both kinds of GitLab response. On an
// annotated tag, target can identify the tag object instead of its commit.
func checkCommit(body []byte, expected string) error {
	var result struct {
		Commit struct {
			ID string `json:"id"`
		} `json:"commit"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return fmt.Errorf("cannot read commit.id: %w", err)
	}
	if result.Commit.ID == "" {
		return errors.New("missing commit.id")
	}
	if result.Commit.ID != expected {
		return fmt.Errorf("GitLab reported commit %q, expected %s", result.Commit.ID, expected)
	}
	return nil
}

func (a gitlabAPI) lookupCommit(u, expected string) (bool, error) {
	status, body, err := a.do(http.MethodGet, u, nil)
	switch {
	case err != nil:
		return false, err
	case status == http.StatusOK:
		return true, checkCommit(body, expected)
	case status == http.StatusNotFound:
		return false, nil
	default:
		return false, fmt.Errorf("HTTP %d: %s", status, body)
	}
}

func (a gitlabAPI) tagAt(tag, expected string) (bool, error) {
	u := fmt.Sprintf("%s/projects/%s/repository/tags/%s", a.base, url.PathEscape(a.project), url.PathEscape(tag))
	exists, err := a.lookupCommit(u, expected)
	if err != nil {
		return false, fmt.Errorf("checking tag: %w", err)
	}
	return exists, nil
}

func (a gitlabAPI) alreadyReleased(tag, expected string) (bool, error) {
	released, err := a.lookupCommit(a.releaseURL(tag), expected)
	if err != nil {
		return false, fmt.Errorf("checking existing release: %w", err)
	}
	tagged, err := a.tagAt(tag, expected)
	if err != nil {
		return false, err
	}
	if released && !tagged {
		return false, errors.New("release exists but its tag is missing")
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
	if err := checkCommit(body, ref); err != nil {
		return fmt.Errorf("checking created release: %w", err)
	}
	tagged, err := a.tagAt(tag, ref)
	if err != nil {
		return err
	}
	if !tagged {
		return errors.New("created release but its tag is missing")
	}
	return nil
}
