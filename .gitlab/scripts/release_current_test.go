package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// releaseCheckout is a detached CI checkout. Its origin can move without
// updating the checkout or its remote-tracking refs.
type releaseCheckout struct {
	dir     string
	library string // introduction of the already published v0.1.0 library
	after   func(releaseReply)
}

func newReleaseCheckout(t *testing.T, r manifestRepo) (releaseCheckout, string) {
	t.Helper()
	if err := os.Mkdir("sqlstore", 0o700); err != nil {
		t.Fatal(err)
	}
	for path, data := range map[string]string{
		"go.mod":                "module example.com/library\n",
		"CHANGELOG.md":          "## [0.1.0]\nLibrary notes\n",
		"sqlstore/go.mod":       "module example.com/sqlstore\n",
		"sqlstore/CHANGELOG.md": "## [1.0.0]\nStore notes\n",
	} {
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	r.git("add", ".")
	base := r.commit(`{"fapigo":"0.1.0","sqlstore":"0.9.0"}`)
	first := r.merge(`{"fapigo":"0.1.0","sqlstore":"1.0.0"}`)
	// Use a nonstandard default branch so a hardcoded main cannot pass.
	r.git("branch", "-m", "stable")
	r.git("branch", "archived/HEAD", base)
	dir := filepath.Join(t.TempDir(), "job")
	r.git("clone", "-q", r.dir, dir)
	t.Setenv("CI_DEFAULT_BRANCH", "stable")
	t.Setenv("CI_API_V4_URL", "https://gitlab.example")
	t.Setenv("CI_PROJECT_ID", "42")
	t.Setenv("CI_JOB_TOKEN", "test-token")
	return releaseCheckout{dir: dir, library: base}, first
}

func commitBody(sha string) string {
	return fmt.Sprintf(`{"commit":{"id":%q}}`, sha)
}

// publish runs the actual entry point with GitLab's expected requests in
// order. A POST on a refused run fails the test at the transport boundary.
func (j releaseCheckout) publish(t *testing.T, sha, wantErr string, replies ...releaseReply) error {
	t.Helper()
	t.Chdir(j.dir)
	r := manifestRepo{t: t, dir: j.dir}
	r.git("checkout", "-q", "--detach", sha)
	t.Setenv("CI_COMMIT_SHA", sha)
	tr := &releaseTransport{t: t, ref: sha, replies: replies, after: j.after}
	previous := http.DefaultTransport
	http.DefaultTransport = tr
	t.Cleanup(func() { http.DefaultTransport = previous })
	err := run(false)
	if wantErr == "" && err != nil || wantErr != "" && (err == nil || !strings.Contains(err.Error(), wantErr)) {
		t.Errorf("publish: %v, want %q", err, wantErr)
	}
	if len(tr.replies) != 0 {
		t.Errorf("skipped %d expected API requests", len(tr.replies))
	}
	return err
}

func (j releaseCheckout) preview(t *testing.T, sha, want string, wantErr bool) {
	t.Helper()
	t.Chdir(j.dir)
	r := manifestRepo{t: t, dir: j.dir}
	r.git("checkout", "-q", "--detach", sha)
	t.Setenv("CI_COMMIT_SHA", sha)
	output, err := os.CreateTemp(t.TempDir(), "preview")
	if err != nil {
		t.Fatal(err)
	}
	previous := os.Stdout
	os.Stdout = output
	defer func() { os.Stdout = previous }()
	err = run(true)
	if (err != nil) != wantErr {
		t.Errorf("preview: %v, want error %v", err, wantErr)
	}
	if err := output.Close(); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(output.Name())
	if err != nil || !strings.Contains(string(body), "sqlstore/v1.0.0: "+want) {
		t.Errorf("preview: %s, %v; want %q for sqlstore", body, err, want)
	}
}

func (j releaseCheckout) afterLibrary(replies ...releaseReply) []releaseReply {
	body := commitBody(j.library)
	return append([]releaseReply{
		{http.MethodGet, releases + "/v0.1.0", 200, body},
		{http.MethodGet, "/projects/42/repository/tags/v0.1.0", 200, body},
	}, replies...)
}

func TestReleaseJobUsesRemoteDefaultBranch(t *testing.T) {
	r := newManifestRepo(t)
	job, first := newReleaseCheckout(t, r)
	t.Run("an unrelated change and sibling release leave the original job eligible", func(t *testing.T) {
		r.commit(`{"fapigo":"0.2.0","sqlstore":"1.0.0"}`)
		r.git("commit", "--allow-empty", "-qm", "unrelated change")
		body := commitBody(first)
		job.publish(t, first, "", job.afterLibrary(noRelease, noTag, post(body), tagGet(200, body))...)
	})
	r.commit(`{"fapigo":"0.1.0","sqlstore":"0.9.0"}`)
	t.Run("withdrawn", func(t *testing.T) {
		job.preview(t, first, "cannot create a missing release (origin/stable", false)
		job.publish(t, first, "0.9.0", job.afterLibrary(noRelease, noTag)...)
	})
	replacement := r.commit(`{"fapigo":"0.1.0","sqlstore":"1.0.0"}`)
	t.Run("original job after replacement", func(t *testing.T) {
		job.preview(t, first, "introduced by "+replacement+", whose pipeline alone creates the release", false)
		job.publish(t, first, "Retry the release job for "+replacement, job.afterLibrary(noRelease, noTag)...)
	})
	t.Run("replacement job", func(t *testing.T) {
		r.git("-C", job.dir, "fetch", "-q", "origin", "stable")
		job.preview(t, replacement, "introduced by this commit, "+replacement, false)
		body := commitBody(replacement)
		job.publish(t, replacement, "", job.afterLibrary(noRelease, noTag, post(body), tagGet(200, body))...)
	})
	t.Run("old job verifies the published replacement", func(t *testing.T) {
		body := commitBody(replacement)
		job.publish(t, first, "", job.afterLibrary(releaseGet(200, body), tagGet(200, body))...)
	})
	t.Run("default branch changed and the old branch still exists", func(t *testing.T) {
		r.git("checkout", "-qb", "new-default")
		r.commit(`{"fapigo":"0.1.0","sqlstore":"0.9.0"}`)
		job.publish(t, replacement, "origin/new-default", job.afterLibrary(noRelease, noTag)...)
	})
	t.Run("unreadable current manifest", func(t *testing.T) {
		r.commit(`{"fapigo":`)
		job.publish(t, replacement, "cannot read the current release manifest")
	})
	t.Run("unavailable origin with a cached branch", func(t *testing.T) {
		r.git("-C", job.dir, "remote", "set-url", "origin", filepath.Join(t.TempDir(), "absent"))
		job.preview(t, replacement, "cannot create a missing release (reading the default branch from origin", true)
		job.publish(t, replacement, "origin")
	})
}

func TestReleaseJobRechecksBranchBeforePost(t *testing.T) {
	r := newManifestRepo(t)
	job, first := newReleaseCheckout(t, r)
	job.after = func(reply releaseReply) {
		if reply == noTag {
			// Withdraw after GitLab reports the tag missing, while the job is
			// already checking this release.
			r.git("-C", r.dir, "revert", "--no-edit", "-m", "1", first)
		}
	}
	job.publish(t, first, "moved from origin/stable at "+first, job.afterLibrary(noRelease, noTag)...)
}

func TestReleaseJobRequiresAnAdvertisedDefaultBranch(t *testing.T) {
	r := newManifestRepo(t)
	job, first := newReleaseCheckout(t, r)
	r.git("checkout", "-q", "--detach", first)
	t.Run("detached HEAD", func(t *testing.T) {
		job.publish(t, first, "origin did not report a default branch")
	})
	r.git("tag", "marker", first)
	r.git("symbolic-ref", "HEAD", "refs/tags/marker")
	t.Run("HEAD pointing to a tag", func(t *testing.T) {
		job.publish(t, first, "origin did not report a default branch")
	})
}

func TestReleaseReportsRemoteGitFailures(t *testing.T) {
	r := newManifestRepo(t)
	job, first := newReleaseCheckout(t, r)
	r.commit(`{"fapigo":"0.1.1","sqlstore":"1.0.0"}`)
	r.git("-C", job.dir, "remote", "set-url", "origin", "ssh://git.example/repo")
	marker := filepath.Join(t.TempDir(), "serve-lookup")
	t.Setenv("RELEASE_TEST_SERVE_ONCE", marker)
	t.Setenv("RELEASE_TEST_ORIGIN", r.dir)
	t.Setenv("GIT_SSH_VARIANT", "ssh")
	t.Setenv("GIT_SSH_COMMAND", `transport() {
		if test -f "$RELEASE_TEST_SERVE_ONCE"; then
			rm "$RELEASE_TEST_SERVE_ONCE"
			exec git upload-pack "$RELEASE_TEST_ORIGIN"
		fi
		echo "fatal: connection refused for 'https://user:fixture-password@git.example/repo?access_token=fixture-query' ($CI_JOB_TOKEN)" >&2
		exit 1
	}
	transport`)
	t.Run("ls-remote", func(t *testing.T) {
		job.checkTransportError(t, first, "ls-remote")
	})
	t.Run("fetch", func(t *testing.T) {
		// Allow the lookup to advertise the new tip missing from the checkout.
		if err := os.WriteFile(marker, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		job.checkTransportError(t, first, "fetch")
	})
}

func (j releaseCheckout) checkTransportError(t *testing.T, sha, op string) {
	t.Helper()
	const want = "fatal: connection refused for '[remote URL]' ([redacted])"
	err := j.publish(t, sha, want)
	var exit *exec.ExitError
	if !errors.As(err, &exit) || !strings.Contains(err.Error(), "git "+op) {
		t.Fatalf("expected the Git operation and exit error, got %v", err)
	}
	for _, secret := range []string{"fixture-password", "fixture-query", os.Getenv("CI_JOB_TOKEN")} {
		if strings.Contains(err.Error(), secret) || strings.Contains(string(exit.Stderr), secret) {
			t.Error("Git diagnostic exposed a fixture credential")
		}
	}
}

func TestRemoteGitDeadline(t *testing.T) {
	newManifestRepo(t)
	t.Setenv("no_proxy", "*")
	for _, op := range []string{"ls-remote", "fetch"} {
		t.Run(op, func(t *testing.T) {
			var contacted atomic.Bool
			done := make(chan struct{})
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				contacted.Store(true)
				select {
				case <-done:
				case <-time.After(8 * time.Second): // also bound a regression
				}
				http.Error(w, "fixture ended", http.StatusServiceUnavailable)
			}))
			defer origin.Close()
			defer close(done)

			start := time.Now()
			_, err := remoteGit(time.Second, op, origin.URL)
			if !contacted.Load() || !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("stalled git %s: contacted=%v, error=%v", op, contacted.Load(), err)
			}
			if elapsed := time.Since(start); elapsed > 5*time.Second {
				t.Errorf("git %s returned after %s despite its 1s deadline", op, elapsed)
			}
		})
	}
}

func TestRemoteGitDiagnosticKeepsCompleteLines(t *testing.T) {
	longURL := "https://example.test/?" + strings.Repeat("fixture-secret", 8192)
	got := remoteGitDiagnostic([]byte(longURL + "\nfatal: fetch failed\n"))
	if got != "[earlier Git output omitted]\nfatal: fetch failed" {
		t.Error("a truncated URL must be discarded and the final diagnostic preserved")
	}
}
