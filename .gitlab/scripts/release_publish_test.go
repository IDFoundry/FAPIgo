package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// isolateGit keeps the Git commands a test runs in the directory they run
// in, and independent of the developer's Git configuration. Git exports
// GIT_DIR and the variables like it to a hook and to the commands it runs
// itself, and with them set every Git command acts on that repository,
// whatever the working directory is.
func isolateGit(t *testing.T) {
	t.Helper()
	names, err := exec.Command("git", "rev-parse", "--local-env-vars").Output()
	if err != nil {
		t.Fatalf("git rev-parse --local-env-vars: %v", err)
	}
	for _, name := range strings.Fields(string(names)) {
		if _, set := os.LookupEnv(name); !set {
			continue
		}
		// An empty GIT_DIR still names a repository, so the variable has
		// to go: Setenv is what restores it when the test ends.
		t.Setenv(name, "")
		if err := os.Unsetenv(name); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
}

// manifestRepo is a scratch repository whose main the tests commit
// manifests to, and the working directory from then on.
type manifestRepo struct {
	t   *testing.T
	dir string
}

func newManifestRepo(t *testing.T) manifestRepo {
	t.Helper()
	isolateGit(t)
	r := manifestRepo{t: t, dir: t.TempDir()}
	t.Chdir(r.dir)
	r.git("init", "-q", "-b", "main")
	r.git("config", "user.name", "Release Test")
	r.git("config", "user.email", "test@example.com")
	return r
}

func (r manifestRepo) git(args ...string) string {
	r.t.Helper()
	out, err := exec.Command("git", args...).CombinedOutput()
	if err != nil {
		r.t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// commit commits data as the manifest, on the branch checked out, and
// returns the commit.
func (r manifestRepo) commit(data string) string {
	r.t.Helper()
	if err := os.WriteFile(manifestPath, []byte(data), 0o600); err != nil {
		r.t.Fatal(err)
	}
	r.git("add", manifestPath)
	r.git("commit", "-qm", "update manifest")
	return r.git("rev-parse", "HEAD")
}

// merge commits data as the manifest on a branch of its own and merges
// that into main, as a merge request is merged, and returns the merge
// commit.
func (r manifestRepo) merge(data string) string {
	r.t.Helper()
	r.git("checkout", "-qb", "change")
	r.commit(data)
	r.git("checkout", "-q", "main")
	r.git("merge", "-q", "--no-ff", "change", "-m", "merge change")
	r.git("branch", "-qD", "change")
	return r.git("rev-parse", "HEAD")
}

// checkManifestCommits checks the introductions for each component on a
// default branch whose tip is ref.
func checkManifestCommits(t *testing.T, ref string, versions map[string]string, want map[string][]string) {
	t.Helper()
	revisions, err := manifestRevisions(ref)
	if err != nil {
		t.Fatal(err)
	}
	h := releaseHistory{branch: "main", tip: ref, revisions: revisions}
	for name, version := range versions {
		got := h.target(name, version)
		if got.inactive != nil || !reflect.DeepEqual(got.introduced, want[name]) {
			t.Errorf("%s at %s got %v, %v; want %v", name, ref, got.introduced, got.inactive, want[name])
		}
	}
}

func TestManifestCommits(t *testing.T) {
	// As under a Git hook, which is where a test run can meet a GIT_DIR:
	// nothing below may reach the repository it names.
	exported := filepath.Join(t.TempDir(), "exported.git")
	t.Setenv("GIT_DIR", exported)
	r := newManifestRepo(t)
	r.commit(`{"fapigo":"0.1.0","sqlstore":"0.1.0"}`)
	joint := r.merge(`{"fapigo":"0.2.0","sqlstore":"0.2.0"}`)
	rootOnly := r.commit(`{"fapigo":"0.3.0","sqlstore":"0.2.0"}`)
	r.commit(`{
		"sqlstore": "0.2.0",
		"fapigo": "0.3.0"
	}`)
	r.git("commit", "--allow-empty", "-qm", "unrelated main change")
	later := r.git("rev-parse", "HEAD")
	versions := map[string]string{"fapigo": "0.3.0", "sqlstore": "0.2.0"}
	checkManifestCommits(t, later, versions, map[string][]string{"fapigo": {rootOnly}, "sqlstore": {joint}})

	shallow := filepath.Join(t.TempDir(), "shallow")
	r.git("clone", "-q", "--depth=1", "file://"+r.dir, shallow)
	t.Chdir(shallow)
	if _, err := manifestRevisions(later); err == nil {
		t.Error("accepted an incomplete release history")
	}
	if _, err := os.Stat(exported); err == nil {
		t.Error("the test's Git commands acted on the repository GIT_DIR named")
	}
}

// A release merge request that is reverted leaves the manifest naming the
// version before it again, which was released where it was first
// introduced, and the version it named is introduced again when the
// release is prepared a second time.
func TestManifestCommitsOfAVersionIntroducedAgain(t *testing.T) {
	r := newManifestRepo(t)
	first := r.commit(`{"fapigo":"0.1.0","sqlstore":"0.1.0"}`)
	abandoned := r.merge(`{"fapigo":"0.2.0","sqlstore":"0.1.0"}`)
	reverted := r.merge(`{"fapigo":"0.1.0","sqlstore":"0.1.0"}`)
	again := r.merge(`{"fapigo":"0.2.0","sqlstore":"0.1.0"}`)

	before := map[string]string{"fapigo": "0.1.0", "sqlstore": "0.1.0"}
	after := map[string]string{"fapigo": "0.2.0", "sqlstore": "0.1.0"}
	checkManifestCommits(t, reverted, before, map[string][]string{"fapigo": {reverted, first}, "sqlstore": {first}})
	checkManifestCommits(t, again, after, map[string][]string{"fapigo": {again, abandoned}, "sqlstore": {first}})
	// The abandoned release's checkout alone cannot see the replacement.
	checkManifestCommits(t, abandoned, after, map[string][]string{"fapigo": {abandoned}, "sqlstore": {first}})
}

// A manifest merged broken names no version, so its own pipeline fails,
// and the pipelines after its repair go on from the repair.
func TestManifestCommitsAfterAnUnreadableRevision(t *testing.T) {
	r := newManifestRepo(t)
	versions := map[string]string{"fapigo": "0.1.0", "sqlstore": "0.1.0"}
	first := r.commit(`{"fapigo":"0.1.0","sqlstore":"0.1.0"}`)
	broken := r.commit(`{"fapigo":"0.1.0",`)
	repaired := r.commit(`{"fapigo":"0.1.0","sqlstore":"0.1.0"}`)

	checkManifestCommits(t, repaired, versions, map[string][]string{"fapigo": {repaired, first}, "sqlstore": {repaired, first}})
	if _, err := manifestRevisions(broken); err == nil {
		t.Error("established a release commit from a manifest that names no version")
	}
}

// A git command that fails says why in the job's log: the exit status
// alone tells an ownership check from a missing commit from a shallow
// clone no better than it tells any of them from the others.
func TestGitFailureCarriesWhatGitSaid(t *testing.T) {
	t.Setenv("LC_ALL", "C")
	r := newManifestRepo(t)
	r.commit(`{"fapigo":"0.1.0","sqlstore":"0.1.0"}`)
	_, err := manifestRevisions(strings.Repeat("0", 40))
	if err == nil || !strings.Contains(err.Error(), "fatal:") {
		t.Errorf("a commit the repository doesn't have: %v, want git's own message in the error", err)
	}
}

// The dry run names the commit whose pipeline creates each release, as
// the job would find it, in place of the commit it happens to be run at.
func TestReleasePlan(t *testing.T) {
	for name, tc := range map[string]struct {
		ref        string
		introduced []string
		err        error
		want       []string
		wantNot    string
	}{
		"at the commit that introduced the version": {
			publishSHA, []string{publishSHA}, nil,
			[]string{"introduced by this commit, " + publishSHA, "creates the release if there is none"}, "only verifies",
		},
		"at a later commit": {
			laterSHA, []string{publishSHA}, nil,
			[]string{"introduced by " + publishSHA, "this commit's, " + laterSHA + ", only verifies one"}, "if there is none",
		},
		"a version introduced again": {
			laterSHA, []string{laterSHA, publishSHA}, nil,
			[]string{"introduced by this commit, " + laterSHA, "accepted at " + publishSHA + " too"}, "only verifies",
		},
		"where the history can't say": {
			laterSHA, nil, errors.New("verifying release commits requires a full Git history"),
			[]string{"cannot create a missing release", "requires a full Git history"}, "introduced by",
		},
	} {
		got := releasePlan(tc.ref, releaseTarget{introduced: tc.introduced, inactive: tc.err})
		for _, want := range tc.want {
			if !strings.Contains(got, want) {
				t.Errorf("%s: %q, want it to say %q", name, got, want)
			}
		}
		if strings.Contains(got, tc.wantNot) {
			t.Errorf("%s: %q, want it not to say %q", name, got, tc.wantNot)
		}
	}
}

// A release branch that isn't merged yet names a version the default
// branch never has. The dry run says so, and what merging it does: it
// isn't the refusal a withdrawn version gets.
func TestDryRunOfAReleaseNotMergedYet(t *testing.T) {
	r := newManifestRepo(t)
	r.commit(`{"fapigo":"0.1.0","sqlstore":"0.9.0"}`)
	r.commit(`{"fapigo":"0.1.0","sqlstore":"1.0.0"}`)
	tip := r.commit(`{"fapigo":"0.1.0","sqlstore":"0.9.0"}`)
	revisions, err := manifestRevisions(tip)
	if err != nil {
		t.Fatal(err)
	}
	h := releaseHistory{branch: "main", tip: tip, revisions: revisions}
	for version, want := range map[string]struct{ says, not string }{
		"1.1.0": {"not on origin/main yet, which names \"0.9.0\" for sqlstore at " + tip + ": once this is merged", "cannot create"},
		"1.0.0": {"cannot create a missing release (origin/main at " + tip + " names \"0.9.0\"", "once this is merged"},
	} {
		plan := releasePlan(laterSHA, h.target("sqlstore", version))
		if !strings.Contains(plan, want.says) || strings.Contains(plan, want.not) {
			t.Errorf("sqlstore %s: %q, want it to say %q and not %q", version, plan, want.says, want.not)
		}
	}
	// The job itself still refuses to create either.
	for _, version := range []string{"1.1.0", "1.0.0"} {
		if target := h.target("sqlstore", version); target.inactive == nil {
			t.Errorf("sqlstore %s is eligible for creation though the branch doesn't name it", version)
		}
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
	ref     string // the commit a release is created at
	replies []releaseReply
	after   func(releaseReply)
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
		if fields["tag_name"] != "sqlstore/v1.0.0" || fields["ref"] != tr.ref || fields["description"] == "" {
			tr.t.Fatalf("unexpected release fields %v", fields)
		}
	}
	if tr.after != nil {
		tr.after(reply)
	}
	return &http.Response{StatusCode: reply.status, Body: io.NopCloser(strings.NewReader(reply.body))}, nil
}

const (
	publishSHA = "1234567890123456789012345678901234567890"
	laterSHA   = "abcdef0123456789abcdef0123456789abcdef01"

	releases = "/projects/42/releases"
	tag      = "sqlstore%2Fv1.0.0"

	match     = `{"commit":{"id":"` + publishSHA + `"}}`
	other     = `{"commit":{"id":"` + laterSHA + `"}}`
	annotated = `{"target":"` + laterSHA + `","commit":{"id":"` + publishSHA + `"}}`
)

func releaseGet(status int, body string) releaseReply {
	return releaseReply{http.MethodGet, releases + "/" + tag, status, body}
}

func tagGet(status int, body string) releaseReply {
	return releaseReply{http.MethodGet, "/projects/42/repository/tags/" + tag, status, body}
}

func post(body string) releaseReply {
	return releaseReply{http.MethodPost, releases, http.StatusCreated, body}
}

var (
	noRelease, noTag     = releaseGet(404, ""), tagGet(404, "")
	goodRelease, goodTag = releaseGet(200, match), tagGet(200, annotated)
)

// publishCase is one run of the release job for sqlstore 1.0.0: in the
// pipeline of ref, with the commits that introduced the version, the
// latest first, and GitLab's replies in the order they are asked for.
type publishCase struct {
	name       string
	ref        string
	introduced []string
	replies    []releaseReply
	wantErr    string
}

func runPublishCases(t *testing.T, cases []publishCase) {
	t.Helper()
	c := component{name: "sqlstore", tagPrefix: "sqlstore/v", goMod: filepath.Join(t.TempDir(), "go.mod"), changelog: filepath.Join(t.TempDir(), "CHANGELOG.md")}
	if err := os.WriteFile(c.goMod, []byte("module example.com/sqlstore\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(c.changelog, []byte("## [1.0.0]\nRelease notes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tr := &releaseTransport{t: t, ref: tc.ref, replies: tc.replies}
			api := gitlabAPI{base: "https://gitlab.example", project: "42", client: &http.Client{Transport: tr}}
			err := release(api, c, "1.0.0", "1.0.0", tc.ref, releaseTarget{introduced: tc.introduced}, func() error { return nil })
			if tc.wantErr == "" && err != nil || tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Errorf("got %v, want %q", err, tc.wantErr)
			}
			if len(tr.replies) != 0 {
				t.Errorf("%d expected API requests were skipped", len(tr.replies))
			}
		})
	}
}

func TestPublishVerifiesCommit(t *testing.T) {
	once := []string{publishSHA}
	runPublishCases(t, []publishCase{
		{"new", publishSHA, once, []releaseReply{noRelease, noTag, post(match), goodTag}, ""},
		{"existing tag", publishSHA, once, []releaseReply{noRelease, goodTag, post(match), goodTag}, ""},
		{"retry after creation", publishSHA, once, []releaseReply{goodRelease, goodTag}, ""},
		{"later pipeline", laterSHA, once, []releaseReply{goodRelease, goodTag}, ""},
		{"missing release on later pipeline", laterSHA, once, []releaseReply{noRelease, noTag}, "Retry the release job for " + publishSHA},
		{"existing release at another commit", laterSHA, once, []releaseReply{releaseGet(200, other)}, "expected " + publishSHA},
		{"unreadable existing release", publishSHA, once, []releaseReply{releaseGet(200, "{")}, "cannot read commit.id"},
		{"release without tag", publishSHA, once, []releaseReply{goodRelease, noTag}, "tag is missing"},
		{"conflicting existing tag", publishSHA, once, []releaseReply{noRelease, tagGet(200, other)}, "expected " + publishSHA},
		{"tag without commit", publishSHA, once, []releaseReply{noRelease, tagGet(200, "{}")}, "missing commit.id"},
		{"tag lookup unavailable", publishSHA, once, []releaseReply{noRelease, tagGet(503, "")}, "HTTP 503"},
		{"release lookup unavailable", publishSHA, once, []releaseReply{releaseGet(403, "")}, "HTTP 403"},
		{"created without commit", publishSHA, once, []releaseReply{noRelease, noTag, post("{}")}, "missing commit.id"},
		{"unreadable creation response", publishSHA, once, []releaseReply{noRelease, noTag, post("{")}, "cannot read commit.id"},
		{"oversized creation response", publishSHA, once, []releaseReply{noRelease, noTag, post(match + strings.Repeat(" ", 1<<20))}, "exceeds 1 MiB"},
		{"conflicting creation response", publishSHA, once, []releaseReply{noRelease, noTag, post(other)}, "expected " + publishSHA},
		{"creation race", publishSHA, once, []releaseReply{noRelease, noTag, {http.MethodPost, releases, 409, ""}}, "HTTP 409"},
		{"tag missing after creation", publishSHA, once, []releaseReply{noRelease, noTag, post(match), noTag}, "tag is missing"},
		{"tag changed during creation", publishSHA, once, []releaseReply{noRelease, noTag, post(match), tagGet(200, other)}, "expected " + publishSHA},
	})
}

// The manifest named the version at publishSHA and names it again from
// laterSHA: a release that exists is good at either, and one that doesn't
// is created by laterSHA's pipeline alone.
func TestPublishOfAVersionIntroducedAgain(t *testing.T) {
	again := []string{laterSHA, publishSHA}
	laterTag := tagGet(200, other)
	runPublishCases(t, []publishCase{
		{"released where first introduced", laterSHA, again, []releaseReply{goodRelease, goodTag}, ""},
		{"released where introduced again", laterSHA, again, []releaseReply{releaseGet(200, other), laterTag}, ""},
		{"new where introduced again", laterSHA, again, []releaseReply{noRelease, noTag, post(other), laterTag}, ""},
		{"missing release on the first pipeline", publishSHA, again, []releaseReply{noRelease, noTag}, "Retry the release job for " + laterSHA},
		{"unreleased tag where first introduced", laterSHA, again, []releaseReply{noRelease, goodTag}, "expected " + laterSHA},
		{"tag away from its release", laterSHA, again, []releaseReply{goodRelease, laterTag}, "expected " + publishSHA},
		{"release at neither", laterSHA, again, []releaseReply{releaseGet(200, `{"commit":{"id":"0000"}}`)}, "expected " + laterSHA + " or " + publishSHA},
	})
}
