// Command badges publishes the README's status badges for the pipeline it
// runs in, as shields.io endpoint files
// (https://shields.io/badges/endpoint-badge) in the project's generic
// package registry, package "badges", version "main":
//
//   - ci.json, from a merge, push or manual pipeline without SCHEDULE:
//     failing when a job that can't fail did, passing otherwise.
//   - <job>.json for each job BADGES_JOBS names (space-separated path.Match
//     patterns, such as "conformance interop-*"), from whichever pipeline
//     ran it: failing when the job failed, even one allowed to fail (an
//     interop suite, say), as that is the job's result. A parallel or
//     matrix job's instances share one badge.
//   - <name>.json for each name=pattern in BADGES_GROUPS: one badge for
//     every job the pattern matches (a suite split into several jobs),
//     failing when any of them failed. It replaces a job's own badge of
//     the same name.
//
// A badge none of whose jobs ran, or one of whose jobs was cancelled, is
// left as it was. The badges job runs last, whatever happened before it
// (when: always); a job retried after the pipeline finished doesn't update
// its badge.
//
// The job list comes from the public API without a token (the project and
// its pipelines are public); the upload uses the job's own CI_JOB_TOKEN.
// The group's package settings allow the package "badges" (only) to be
// re-uploaded, so each upload replaces what the badge shows, and the
// project's cleanup policy keeps one copy of each file.
//
// Off the default branch (a merge request changing this script, say) it
// prints the files without uploading them.
//
// Usage (from the repository root): go run ./.gitlab/scripts/badges [-dry-run]
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

type job struct {
	ID           int64  `json:"id"`
	Name         string `json:"name"`
	Status       string `json:"status"`
	AllowFailure bool   `json:"allow_failure"`
}

type badge struct {
	SchemaVersion int    `json:"schemaVersion"`
	Label         string `json:"label"`
	Message       string `json:"message"`
	Color         string `json:"color"`
}

// A parallel job's instances ("fuzz 1/5") and a matrix job's ("examples:
// [demo]") share their job's badge.
var instanceSuffix = regexp.MustCompile(`( \d+/\d+|: \[.*\])$`)

func main() {
	dryRun := flag.Bool("dry-run", false, "print the badges without uploading them")
	flag.Parse()
	if err := run(*dryRun); err != nil {
		fmt.Fprintln(os.Stderr, "badges:", err)
		os.Exit(1)
	}
}

func run(dryRun bool) error {
	env := func(name string) (string, error) {
		v := os.Getenv(name)
		if v == "" {
			return "", fmt.Errorf("%s is unset", name)
		}
		return v, nil
	}
	base, err := env("CI_API_V4_URL")
	if err != nil {
		return err
	}
	project, err := env("CI_PROJECT_ID")
	if err != nil {
		return err
	}
	pipeline, err := env("CI_PIPELINE_ID")
	if err != nil {
		return err
	}
	self, _ := strconv.ParseInt(os.Getenv("CI_JOB_ID"), 10, 64)
	if os.Getenv("CI_COMMIT_BRANCH") == "" || os.Getenv("CI_COMMIT_BRANCH") != os.Getenv("CI_DEFAULT_BRANCH") {
		dryRun = true
	}

	client := &http.Client{Timeout: 30 * time.Second}
	jobs, err := pipelineJobs(client, base, project, pipeline)
	if err != nil {
		return err
	}
	var others []job
	for _, j := range jobs {
		if j.ID != self {
			others = append(others, j)
		}
	}

	badges := map[string]badge{}
	if os.Getenv("SCHEDULE") == "" {
		if b, ok := pipelineBadge(others); ok {
			badges["ci"] = b
		}
	}
	byName := map[string][]job{}
	for _, j := range others {
		name := instanceSuffix.ReplaceAllString(j.Name, "")
		byName[name] = append(byName[name], j)
	}
	for _, pattern := range strings.Fields(os.Getenv("BADGES_JOBS")) {
		for name, js := range byName {
			if matched, err := path.Match(pattern, name); err != nil {
				return fmt.Errorf("BADGES_JOBS: %w", err)
			} else if matched {
				if b, ok := jobBadge(name, js); ok {
					badges[name] = b
				}
			}
		}
	}
	for _, group := range strings.Fields(os.Getenv("BADGES_GROUPS")) {
		name, pattern, ok := strings.Cut(group, "=")
		if !ok || name == "" || pattern == "" {
			return fmt.Errorf("BADGES_GROUPS: %q isn't name=pattern", group)
		}
		var js []job
		for jobName, jobs := range byName {
			if matched, err := path.Match(pattern, jobName); err != nil {
				return fmt.Errorf("BADGES_GROUPS: %w", err)
			} else if matched {
				js = append(js, jobs...)
			}
		}
		if b, ok := jobBadge(name, js); ok {
			badges[name] = b
		}
	}
	if len(badges) == 0 {
		fmt.Println("no badge to publish")
		return nil
	}

	names := make([]string, 0, len(badges))
	for name := range badges {
		names = append(names, name)
	}
	sort.Strings(names)
	token := os.Getenv("CI_JOB_TOKEN")
	for _, name := range names {
		raw, err := json.Marshal(badges[name])
		if err != nil {
			return err
		}
		fmt.Printf("%s.json: %s\n", name, raw)
		if dryRun {
			continue
		}
		u := fmt.Sprintf("%s/projects/%s/packages/generic/badges/main/%s.json",
			base, url.PathEscape(project), url.PathEscape(name))
		if err := upload(client, u, token, raw); err != nil {
			return fmt.Errorf("%s.json: %w", name, err)
		}
	}
	if dryRun {
		fmt.Println("dry run (not the default branch, or -dry-run): nothing uploaded")
	}
	return nil
}

// pipelineBadge is the CI badge: failing when a job that can't fail
// failed. A pipeline with a cancelled job (and no failure) has no result.
func pipelineBadge(jobs []job) (badge, bool) {
	cancelled := false
	for _, j := range jobs {
		switch j.Status {
		case "failed":
			if !j.AllowFailure {
				return newBadge("CI", false), true
			}
		case "canceled", "canceling":
			cancelled = true
		}
	}
	if cancelled {
		return badge{}, false
	}
	return newBadge("CI", true), true
}

// jobBadge is the badge of one job's instances, or a group's jobs: failing
// when any of them failed, none when one was cancelled or none ran.
func jobBadge(name string, jobs []job) (badge, bool) {
	ran := false
	for _, j := range jobs {
		switch j.Status {
		case "failed":
			return newBadge(name, false), true
		case "canceled", "canceling":
			return badge{}, false
		case "success":
			ran = true
		}
	}
	return newBadge(name, true), ran
}

func newBadge(label string, passing bool) badge {
	if passing {
		return badge{SchemaVersion: 1, Label: label, Message: "passing", Color: "brightgreen"}
	}
	return badge{SchemaVersion: 1, Label: label, Message: "failing", Color: "red"}
}

// pipelineJobs lists the pipeline's jobs (the latest attempt of each).
func pipelineJobs(client *http.Client, base, project, pipeline string) ([]job, error) {
	var all []job
	for page := 1; ; page++ {
		u := fmt.Sprintf("%s/projects/%s/pipelines/%s/jobs?per_page=100&page=%d",
			base, url.PathEscape(project), url.PathEscape(pipeline), page)
		resp, err := client.Get(u)
		if err != nil {
			return nil, err
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("listing the pipeline's jobs: %s: %s", resp.Status, body)
		}
		var jobs []job
		if err := json.Unmarshal(body, &jobs); err != nil {
			return nil, fmt.Errorf("listing the pipeline's jobs: %w", err)
		}
		all = append(all, jobs...)
		if len(jobs) < 100 {
			return all, nil
		}
	}
}

func upload(client *http.Client, u, token string, body []byte) error {
	req, err := http.NewRequest(http.MethodPut, u, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("JOB-TOKEN", token)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
		return fmt.Errorf("upload: %s: %s", resp.Status, msg)
	}
	return nil
}
