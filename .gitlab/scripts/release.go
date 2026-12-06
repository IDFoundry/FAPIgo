// Command release creates the GitLab release, and with it the tag, for each
// version .release-manifest.json names that isn't released yet. The release
// job runs it on every main pipeline, so merging a release merge request
// (from .gitlab/scripts/release-prep.sh) releases its versions, and a run
// with nothing new does nothing.
//
// Each release tags the pipeline's commit (CI_COMMIT_SHA) and takes its
// notes from the version's section of the component's CHANGELOG.md. It
// authenticates with the job's own CI_JOB_TOKEN: no stored token.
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
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

type component struct {
	name      string // key in .release-manifest.json
	tagPrefix string
	changelog string
}

var components = []component{
	{name: "fapigo", tagPrefix: "v", changelog: "CHANGELOG.md"},
	{name: "sqlstore", tagPrefix: "sqlstore/v", changelog: "sqlstore/CHANGELOG.md"},
}

func main() {
	dryRun := flag.Bool("dry-run", false, "print what would be released without calling the API")
	flag.Parse()
	if err := run(*dryRun); err != nil {
		fmt.Fprintln(os.Stderr, "release:", err)
		os.Exit(1)
	}
}

func run(dryRun bool) error {
	raw, err := os.ReadFile(".release-manifest.json")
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

	for _, c := range components {
		version, ok := manifest[c.name]
		if !ok || version == "" {
			return fmt.Errorf(".release-manifest.json has no version for %s", c.name)
		}
		tag := c.tagPrefix + version
		notes, err := changelogSection(c.changelog, version)
		if err != nil {
			return fmt.Errorf("%s: %w", tag, err)
		}
		if dryRun {
			fmt.Printf("%s: would release at %s with notes:\n%s\n\n", tag, refOrHEAD(ref), notes)
			continue
		}
		exists, err := api.releaseExists(tag)
		if err != nil {
			return fmt.Errorf("%s: %w", tag, err)
		}
		if exists {
			fmt.Printf("%s: already released\n", tag)
			continue
		}
		commit, err := api.createRelease(tag, ref, notes)
		if err != nil {
			return fmt.Errorf("%s: %w", tag, err)
		}
		// An existing tag is released where it is, not at ref.
		fmt.Printf("%s: released, tag at %s\n", tag, commit)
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
	out, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, out, err
}

func (a gitlabAPI) releaseExists(tag string) (bool, error) {
	status, body, err := a.do(http.MethodGet, a.releaseURL(tag), nil)
	switch {
	case err != nil:
		return false, err
	case status == http.StatusOK:
		return true, nil
	case status == http.StatusNotFound:
		return false, nil
	default:
		return false, fmt.Errorf("looking up the release: HTTP %d: %s", status, body)
	}
}

// createRelease creates the release, and the tag at ref if it doesn't
// exist yet (an existing tag is released where it is), and returns the
// commit the tag points at.
func (a gitlabAPI) createRelease(tag, ref, notes string) (string, error) {
	status, body, err := a.do(http.MethodPost, a.releaseURL(""), map[string]string{
		"name":        tag,
		"tag_name":    tag,
		"ref":         ref,
		"description": notes,
	})
	if err != nil {
		return "", err
	}
	if status != http.StatusCreated {
		return "", fmt.Errorf("creating the release: HTTP %d: %s", status, body)
	}
	var created struct {
		Commit struct {
			ID string `json:"id"`
		} `json:"commit"`
	}
	if err := json.Unmarshal(body, &created); err != nil || created.Commit.ID == "" {
		return "(unknown commit)", nil
	}
	return created.Commit.ID, nil
}
