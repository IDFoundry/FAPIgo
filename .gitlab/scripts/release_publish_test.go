package main

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestManifestCommits(t *testing.T) {
	repo := t.TempDir()
	t.Chdir(repo)
	// Keep test commits independent of the developer's Git configuration.
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	git := func(args ...string) string {
		t.Helper()
		out, err := exec.Command("git", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	manifest := func(data string) {
		t.Helper()
		if err := os.WriteFile(manifestPath, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		git("add", manifestPath)
		git("commit", "-qm", "update manifest")
	}
	git("init", "-q", "-b", "main")
	git("config", "user.name", "Release Test")
	git("config", "user.email", "test@example.com")
	manifest(`{"fapigo":"0.1.0","sqlstore":"0.1.0"}`)
	git("checkout", "-qb", "release")
	manifest(`{"fapigo":"0.2.0","sqlstore":"0.2.0"}`)
	git("checkout", "-q", "main")
	git("merge", "-q", "--no-ff", "release", "-m", "merge release")
	joint := git("rev-parse", "HEAD")
	manifest(`{"fapigo":"0.3.0","sqlstore":"0.2.0"}`)
	rootOnly := git("rev-parse", "HEAD")
	manifest(`{
		"sqlstore": "0.2.0",
		"fapigo": "0.3.0"
	}`)
	git("commit", "--allow-empty", "-qm", "unrelated main change")
	later := git("rev-parse", "HEAD")
	versions := map[string]string{"fapigo": "0.3.0", "sqlstore": "0.2.0"}
	got, err := manifestCommits(later, versions)
	if err != nil || got["fapigo"] != rootOnly || got["sqlstore"] != joint {
		t.Fatalf("got %v, %v; want root %s and sqlstore %s", got, err, rootOnly, joint)
	}
	if _, err := manifestCommits(joint, versions); err == nil {
		t.Error("accepted a manifest version absent at the pipeline commit")
	}

	shallow := filepath.Join(t.TempDir(), "shallow")
	git("clone", "-q", "--depth=1", "file://"+repo, shallow)
	t.Chdir(shallow)
	if _, err := manifestCommits(later, versions); err == nil {
		t.Error("accepted an incomplete release history")
	}
}

type releaseReply struct {
	method string
	path   string
	status int
	body   string
}

// Use the real request builder and decoder while keeping every API request local.
type releaseTransport struct {
	t       *testing.T
	replies []releaseReply
}

func (tr *releaseTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	tr.t.Helper()
	if len(tr.replies) == 0 {
		tr.t.Fatalf("unexpected %s %s", req.Method, req.URL)
	}
	reply := tr.replies[0]
	tr.replies = tr.replies[1:]
	if req.Method != reply.method || req.URL.EscapedPath() != reply.path {
		tr.t.Fatalf("got %s %s, want %s %s", req.Method, req.URL.EscapedPath(), reply.method, reply.path)
	}
	if req.Method == http.MethodPost {
		defer req.Body.Close()
		var fields map[string]string
		if err := json.NewDecoder(req.Body).Decode(&fields); err != nil {
			tr.t.Fatal(err)
		}
		if fields["tag_name"] != "sqlstore/v1.0.0" || fields["ref"] != publishSHA || fields["description"] == "" {
			tr.t.Fatalf("unexpected release fields %v", fields)
		}
	}
	return &http.Response{StatusCode: reply.status, Body: io.NopCloser(strings.NewReader(reply.body))}, nil
}

const (
	publishSHA = "1234567890123456789012345678901234567890"
	laterSHA   = "abcdef0123456789abcdef0123456789abcdef01"
)

func TestPublishVerifiesCommit(t *testing.T) {
	const releases = "/projects/42/releases"
	const tag = "sqlstore%2Fv1.0.0"
	releaseGet := func(status int, body string) releaseReply {
		return releaseReply{http.MethodGet, releases + "/" + tag, status, body}
	}
	tagGet := func(status int, body string) releaseReply {
		return releaseReply{http.MethodGet, "/projects/42/repository/tags/" + tag, status, body}
	}
	post := func(body string) releaseReply {
		return releaseReply{http.MethodPost, releases, http.StatusCreated, body}
	}
	const match = `{"commit":{"id":"` + publishSHA + `"}}`
	const other = `{"commit":{"id":"` + laterSHA + `"}}`
	const annotated = `{"target":"` + laterSHA + `","commit":{"id":"` + publishSHA + `"}}`
	noRelease, noTag := releaseGet(404, ""), tagGet(404, "")
	goodRelease, goodTag := releaseGet(200, match), tagGet(200, annotated)
	c := component{name: "sqlstore", tagPrefix: "sqlstore/v", goMod: filepath.Join(t.TempDir(), "go.mod"), changelog: filepath.Join(t.TempDir(), "CHANGELOG.md")}
	if err := os.WriteFile(c.goMod, []byte("module example.com/sqlstore\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(c.changelog, []byte("## [1.0.0]\nRelease notes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		ref     string
		replies []releaseReply
		wantErr string
	}{
		{"new", publishSHA, []releaseReply{noRelease, noTag, post(match), goodTag}, ""},
		{"existing tag", publishSHA, []releaseReply{noRelease, goodTag, post(match), goodTag}, ""},
		{"retry after creation", publishSHA, []releaseReply{goodRelease, goodTag}, ""},
		{"later pipeline", laterSHA, []releaseReply{goodRelease, goodTag}, ""},
		{"missing release on later pipeline", laterSHA, []releaseReply{noRelease, noTag}, "Retry the release job"},
		{"existing release at another commit", laterSHA, []releaseReply{releaseGet(200, other)}, "expected " + publishSHA},
		{"unreadable existing release", publishSHA, []releaseReply{releaseGet(200, "{")}, "cannot read commit.id"},
		{"release without tag", publishSHA, []releaseReply{goodRelease, noTag}, "tag is missing"},
		{"conflicting existing tag", publishSHA, []releaseReply{noRelease, tagGet(200, other)}, "expected " + publishSHA},
		{"tag without commit", publishSHA, []releaseReply{noRelease, tagGet(200, "{}")}, "missing commit.id"},
		{"tag lookup unavailable", publishSHA, []releaseReply{noRelease, tagGet(503, "")}, "HTTP 503"},
		{"release lookup unavailable", publishSHA, []releaseReply{releaseGet(403, "")}, "HTTP 403"},
		{"created without commit", publishSHA, []releaseReply{noRelease, noTag, post("{}")}, "missing commit.id"},
		{"unreadable creation response", publishSHA, []releaseReply{noRelease, noTag, post("{")}, "cannot read commit.id"},
		{"oversized creation response", publishSHA, []releaseReply{noRelease, noTag, post(match + strings.Repeat(" ", 1<<20))}, "exceeds 1 MiB"},
		{"conflicting creation response", publishSHA, []releaseReply{noRelease, noTag, post(other)}, "expected " + publishSHA},
		{"creation race", publishSHA, []releaseReply{noRelease, noTag, {http.MethodPost, releases, 409, ""}}, "HTTP 409"},
		{"tag missing after creation", publishSHA, []releaseReply{noRelease, noTag, post(match), noTag}, "tag is missing"},
		{"tag changed during creation", publishSHA, []releaseReply{noRelease, noTag, post(match), tagGet(200, other)}, "expected " + publishSHA},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := &releaseTransport{t: t, replies: tc.replies}
			api := gitlabAPI{base: "https://gitlab.example", project: "42", client: &http.Client{Transport: tr}}
			err := release(api, c, "1.0.0", "1.0.0", tc.ref, publishSHA, false)
			if tc.wantErr == "" && err != nil || tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Errorf("got %v, want %q", err, tc.wantErr)
			}
			if len(tr.replies) != 0 {
				t.Errorf("%d expected API requests were skipped", len(tr.replies))
			}
		})
	}
}
