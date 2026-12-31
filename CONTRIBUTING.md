# Contributing

FAPIgo implements FAPI 2.0 — a conformance-first library, not a
best-effort OAuth/OIDC implementation. Its design decisions trace back
to specific spec requirements (see `server/presets.go` for a direct
example: every value is labeled with exactly which FAPI 2.0 Security
Profile Final or RFC requirement it comes from, or that it doesn't),
and its real correctness bar is the OpenID Foundation conformance
suite, not just this repo's own unit tests.

**Open an issue before writing a merge request**, for anything beyond a trivial
fix (a typo, an obviously-wrong comment). This isn't process for its
own sake: a change that looks reasonable in isolation can conflict
with a spec requirement, an existing design rule (see
[ARCHITECTURE.md](ARCHITECTURE.md)), or conformance-suite behavior
that isn't obvious from the code alone — discussing the approach first
avoids a merge request, and the work behind it, being reworked or rejected after
the fact.

## What "conformance-first" means here

- Every design rule in [ARCHITECTURE.md](ARCHITECTURE.md) exists for a
  reason — read it before changing package structure, adding a shared
  abstraction across roles, or relaxing a validation. "No implicit
  defaults" and "closed sum types over optional fields" aren't
  stylistic preferences.
- A change to `server`, `client`, `resource`, `storage`, or `keys` that
  touches actual protocol behavior should be verified against the real
  OIDF conformance suite before it's proposed as done — see
  [conformance/README.md](conformance/README.md) and
  [GETTING_STARTED.md](GETTING_STARTED.md). "It passes the Go test
  suite" isn't the same claim as "it's still FAPI 2.0 conformant."
  The suite doesn't run on merge requests: the `conformance` job runs
  it nightly on `main`, and a maintainer can run it against a merge
  request's branch (see [CI](#ci) below).
- [`interop/`](interop/README.md) runs independent clients,
  openid-client (Node.js) and huskarl (Rust), through complete flows against
  `cmd/conformance-as` (`./interop/run-openid-client.sh`,
  `./interop/run-huskarl.sh`; the `interop-openid-client` and
  `interop-huskarl` jobs, nightly and on a merge request touching the
  suite or the server it drives). When a leg fails, first establish with a
  spec citation whose interpretation is wrong before changing FAPIgo;
  if it's the other implementation's, report it upstream generically
  and note it in `interop/README.md`.
- `./interop/run-oidc-provider.sh` runs the other direction: FAPIgo's
  client package (`interop/fapigo-client`) through the same kinds of
  flows against oidc-provider (Node.js): the `interop-oidc-provider`
  job, nightly and on a merge request touching the suite, the client
  package or what it imports. The same triage rule applies.
- `./interop/run-keycloak.sh` runs FAPIgo's client package through the
  same flows against Keycloak (Java, in Docker): the `interop-keycloak`
  job, nightly and on the same kinds of merge requests. The same triage
  rule applies.

## Commit messages

This repo merges merge requests as regular merge commits, not squash —
every commit lands in history exactly as written, so **every commit
message, not just the merge request's title,** must follow
[Conventional Commits](https://www.conventionalcommits.org/):
`fix: …`, `feat: …`, `feat!: …`/`fix!: …` for a breaking change, or
another standard type (`docs:`, `chore:`, `test:`, `refactor:`, `ci:`)
for anything that shouldn't bump the version at all.
The release tooling reads these to compute the next version and
`CHANGELOG.md` entry (see "Releasing" below). Only `feat`, `fix`,
`perf` and `revert` commits, and any breaking change, release anything
or appear in the changelog. The library is v1, and
[COMPATIBILITY.md](COMPATIBILITY.md) allows no breaking change within a
major version: a `feat!:`/`fix!:` to it doesn't work out a version, it
stops the release scripts (see "Releasing" below for what to do then).
`sqlstore` is still 0.x, where a breaking commit bumps `0.x.0`. Its
1.0.0 will be a deliberate decision, as the library's was, not
something a commit message triggers.

`sqlstore/` is a Go module of its own, released and tagged separately
(`sqlstore/vX.Y.Z`, its own `sqlstore/CHANGELOG.md`):
a commit touching only `sqlstore/` releases it and not the library,
so keep a change to `sqlstore/` in its own commit (`feat(sqlstore): …`),
apart from changes elsewhere. A commit that releases and touches both
releases both, with its one changelog entry and breaking-change note in
each: a comment under `sqlstore/` in a library change is enough to make
a `sqlstore` release. The `lint` job refuses such a commit
(`.gitlab/scripts/commitpaths`); one that releases nothing (`docs`,
`test`, `chore` and the like) may touch both. It builds against the FAPIgo release its
`go.mod` requires — CI tests it with the in-repo `replace` dropped — so
a change that needs new library API lands in the library first, and
`sqlstore` raises its requirement once that's released. Its tests need
PostgreSQL as well as SQLite: see [sqlstore/README.md](sqlstore/README.md).

A library change that alters something `sqlstore` implements, such as a
method of a `storage` interface, can't be staged that way: no `sqlstore`
builds against both the release and the checkout. Change `sqlstore` in
the same merge request, in a commit of its own, and have its `go.mod`
require the library's next version. CI then tests it against the
checkout alone (`.gitlab/scripts/sqlstore-required-release.sh` says so
in the job's log), and one release merge request releases the two
together: see "Releasing".

## Error messages

An error about something a caller passed to a function, a method or an
option names it the way Go does, so a search for it in an IDE or on
pkg.go.dev finds it:

- A field of a struct argument (a constructor's `Config`,
  `Dependencies` or `Options`, or a method's request, say) is named by
  its Go selector path from that struct's type, after the package:
  `server: Config.Limits.MaxClockSkew must not be negative`,
  `fapihttp: FetchRequest.URL is required`. The documentation of each
  `Config` says so. A constructor that builds another package's
  configuration from its own reports that package's errors by its own
  caller's fields: see `internal/fieldpath`.
- Any other argument is named after the package and the exported
  function (or `Type.Method`) by its parameter name, spelled as in the
  signature: `keys: NewJWKSIssuerKeySource: jwksURI is required`,
  `server: Server.RevokeGrant: grantID is empty`. A one-letter
  parameter is named by its type instead:
  `client: NewTokenSetSealer: the *Client is nil`. An element of a
  slice or map argument is `param[i]` or `param[key]`
  (`client: NewTokenSetSealer: keys[1] is 31 bytes, want 32`), its
  field `param[i].Field`
  (`extension: NewRARRegistry: defs[0].Type is empty`), and an error
  from a functional option names the option after the function
  (`keys: NewClientJWKSSource: WithClientJWKSMaxClients: maxClients must be positive`).
- A helper that writes the message for several functions takes the
  function's and the argument's names from its caller, rather than the
  caller rewording the message afterwards.

Two kinds of error describe the request instead. One is a typed error
with a description that may be shown to someone else, such as
`server.Error` (an OAuth error's description) or `client.Error`
(`PublicDescription`). The other is a method the library calls itself,
such as a store's: what it was passed came from the request.

## Before you open a merge request

- `gofmt -l .`, `go vet ./...`, `go build ./...`, `go test -race ./...`,
  `golangci-lint run ./...` (config in `.golangci.yml`), and
  `govulncheck ./...` all need to be clean — the `lint`, `test` and
  `govulncheck` jobs check them on every merge request. Run
  `govulncheck` under the Go version in `go.mod`
  (`GOTOOLCHAIN=go<version from go.mod> govulncheck ./...`), as CI
  does: that's the oldest Go this module may be built
  with. This module has no third-party dependencies, so a finding is
  almost always a standard-library CVE fixed in a newer Go patch
  release, not something to fix in this repo's own code — raise the
  `go` directive in every `go.mod` in the repository instead: the
  root's, `sqlstore/`'s, `interop/fapigo-client/`'s and each one under
  `examples/`.
- CI runs the tests under the minimum Go version in `go.mod` (the
  `test` job) and again under the latest stable release
  (`test-latest-go`), and the standard library can behave
  differently between them. If your local toolchain is newer than
  `go.mod`'s, also run the tests under the minimum:
  `GOTOOLCHAIN=go<version from go.mod> go test ./...`.
- CI also builds for 32-bit platforms, where `int` is 32 bits, so code
  that assumes a 64-bit `int` (comparing one with `math.MaxUint32`,
  say) doesn't compile: the `test-32-bit` job vets every package, tests
  included, for `GOARCH=arm` and `GOARCH=386`. Run the same checks
  anywhere with `GOOS=linux GOARCH=arm go vet ./...` and
  `GOOS=linux GOARCH=386 go vet ./...`. CI doesn't run the tests on a
  32-bit platform (its runner is arm64, which can't execute that code);
  `GOARCH=386 go test ./...` runs them on an x86 Linux or Windows
  machine.
- Each demo under `examples/` (and `examples/internal/demokit`) is its
  own Go module, so the commands above, run at the repository root,
  don't cover them. The demos build against this checkout (a `replace`
  to the root module), so a change to the library can break one. The
  `examples` job vets, tests (`-race`) and lints every one; run
  `go vet ./...` and `go test -race ./...` in each demo your change
  could affect.
- [`.github/mutation/mutants.json`](.github/mutation/mutants.json)
  lists security checks together with a mutation of each (the check
  deleted, inverted or moved by one) and the tests that must fail
  under it. The `mutation` job re-applies them weekly, and on a merge
  request changing the list or its runner, and fails if one survives.
  Each entry finds its check by a literal snippet of the source, so a
  change that moves or rewrites an anchored check updates its entry in
  the same merge request. Run them locally from the repository root
  with `go run .github/scripts/mutation-check.go [mutant-id ...]`.
- A breaking change (`feat!:`/`fix!:`) adds its own section to
  [UPGRADING.md](UPGRADING.md), under the version it will ship in:
  who's affected, why, and what to change.
- [COMPATIBILITY.md](COMPATIBILITY.md) is what a release keeps from
  1.0.0. Read it before changing what is sent, what is stored, or what
  production assurance refuses: a change it doesn't allow needs a new
  major version however small the diff is.
- Include tests for the behavior you're changing, not just the happy
  path — this codebase leans on tests as part of the actual
  specification (see e.g. `storage/storagetest/contract.go`'s reusable contract
  test suite).

## CI

CI runs on GitLab, from [`.gitlab-ci.yml`](.gitlab-ci.yml); its
header comment describes the runners. A merge request's pipeline runs:

- `lint`: `gofmt -l`, golangci-lint, two checks of files under
  `.github/`, a check that the merge request makes no function too
  complex (see below for all three), a check that nothing under
  `docs/` builds an `*http.Client` by hand, a check that no commit
  releases both the library and `sqlstore`, and the release scripts' own
  tests;
- `docs-snippets`: type-checks the Go blocks in `GETTING_STARTED.md`,
  `README.md` and `docs/` against the current API (see below);
- `test`: `go vet`, `go build` and `go test -race` with coverage, and
  the sealing and certificate tests again in FIPS 140-3 only mode;
- `test-latest-go`: `go vet` and `go test -race` under the newest
  stable Go;
- `test-32-bit`: `go vet` for `GOARCH=arm` and `GOARCH=386`;
- `sqlstore`: `sqlstore`'s tests against SQLite and PostgreSQL, then
  again against the FAPIgo release its `go.mod` requires, once that
  release exists;
- `examples`: vet, `go test -race` and golangci-lint in each example
  module;
- `govulncheck`, `govulncheck-sqlstore` and `govulncheck-examples`;
- `codecov`, the Codecov coverage upload;
- `mutation`, when the merge request changes
  `.github/mutation/mutants.json` or `.github/scripts/mutation-check.go`;
- an interop job (`interop-openid-client`, `interop-huskarl`,
  `interop-oidc-provider`, `interop-keycloak`), when the merge request
  changes that suite or the FAPIgo packages it exercises;
- `badges`, as a dry run, when the merge request changes
  `.gitlab/scripts/badges/`.

`codecov` is allowed to fail: a failure shows as a warning and doesn't
block the merge. Anything else failing does, an interop job included,
as a merge request can only be merged once its pipeline passes. A push to
`main` runs the same jobs except `mutation` and the interop jobs, plus
`sonar` (the SonarCloud analysis), `release` (see
[Releasing](#releasing)) and `badges` (which publishes the README's
status badges).

Pipeline schedules on `main` run the slower suites. Each sets a
`SCHEDULE` variable, and a pipeline with `SCHEDULE` set runs only the
jobs that value selects, and then `badges` to publish their results:

| `SCHEDULE` | Jobs | When |
| --- | --- | --- |
| `conformance` | `conformance` (the OIDF suite, see [conformance/README.md](conformance/README.md)) and `conformance-newer-suite` | nightly |
| `interop` | `interop-openid-client`, `interop-huskarl`, `interop-oidc-provider`, `interop-keycloak`, and `peer-versions`, which warns when a suite's pinned peer has a newer release | nightly |
| `nightly` | `govulncheck`, `govulncheck-sqlstore`, `govulncheck-examples` | nightly |
| `fuzz` | `fuzz`: every `FuzzXxx` target outside `examples/`, five minutes each, in five shards | nightly |
| `weekly` | `mutation` | Sundays |

To run one of these on another branch (the conformance suite against a
merge request's branch before it's merged, say), start a pipeline for
that branch with the variable set: **Build > Pipelines > Run
pipeline** in GitLab, or
`glab ci run -b <branch> --variables SCHEDULE:conformance`. A pipeline
started without `SCHEDULE` runs the jobs a push to that branch would. A
failing `fuzz` shard keeps the failing input as a job artifact under
`fuzz-failures/`; replay it with `go test <pkg> -run '<Target>/<file>'`
and commit it with the fix.

### What's left in `.github/`

GitLab reads only `.gitlab-ci.yml`. The GitHub Actions workflows in
`.github/workflows/` are what CI ran before the move to GitLab
(v0.91.0): GitLab doesn't run them, and the GitHub repository they
ran in isn't updated from here. `.github/dependabot.yml` configured
Dependabot there, so nothing proposes dependency updates any more.
The rest of `.github/` is still used:

- `mutation/mutants.json` and `scripts/mutation-check.go` are the
  `mutation` job's list and runner.
- `postgres/Dockerfile` pins the PostgreSQL image the `sqlstore` and
  `mutation` jobs start.
- `scripts/fuzz-target.sh` runs each target in the `fuzz` job, and
  `scripts/test-sqlstore-tenant-pools.sh` is part of the `sqlstore`
  job.
- `scripts/check-fuzz-matrix.sh` and `scripts/check-postgres-pin.sh`,
  which the `lint` job runs, still read the old workflows: the
  first fails unless `.github/workflows/fuzz.yml`'s matrix lists
  exactly the fuzz targets outside `examples/`, and the second unless
  the PostgreSQL images in `.github/workflows/ci.yml` and
  `mutation.yml` match `postgres/Dockerfile`. So a new `FuzzXxx`
  target still needs an entry in `fuzz.yml`, although the `fuzz` job
  finds targets itself, and a new PostgreSQL pin goes into both
  workflows as well as the Dockerfile.
- `scripts/check-complexity.sh`, also in the `lint` job, fails if a
  function the merge request adds, or makes more complex, has a
  cognitive complexity over 15. Functions already over that can stay.
  Run it before pushing with `.github/scripts/check-complexity.sh`; it
  compares your branch with `origin/main`. It stands in for SonarCloud's
  go:S3776, since `sonar` runs only on `main`.
- `scripts/docs-snippets.go` is the `docs-snippets` job: it wraps each
  Go code block of the documentation into a file and type-checks it,
  reporting errors at their Markdown lines. A block that is
  deliberately not Go as written opts out with
  `<!-- docs-snippets: partial: why -->` on the line before its fence,
  and then only its `pkg.Name` references are checked. Run it from the
  repository root with `go run .github/scripts/docs-snippets.go`.
- `scripts/fuzz-alert.sh` opened a GitHub issue when a nightly fuzz run
  failed. No job runs it.

## Reporting a security issue

Don't open a public issue or merge request for a vulnerability — report
it in a confidential GitLab issue as [SECURITY.md](SECURITY.md) describes.

## Releasing

Releases go through a merge request like any other change:

1. From a clean, up-to-date `main`, run
   `.gitlab/scripts/release-prep.sh` (add `--push` to push the branch
   and open the merge request with `glab`). For each component with
   releasable commits since its last tag — the library (`vX.Y.Z`, all
   but `examples/`, `sqlstore/` and `interop/fapigo-client/`) and
   `sqlstore` (`sqlstore/vX.Y.Z`, `sqlstore/` only) — it works out the
   next version and changelog section with
   [git-cliff](https://git-cliff.org) (`cliff.toml`), adds the section
   to the top of the component's `CHANGELOG.md`, records the version
   in `.release-manifest.json`, and commits that on a `release/`
   branch. The script fetches a pinned git-cliff itself.
2. Review each component's compatibility report in the merge request's
   description. The script compares the component's importable packages
   at its last tag and now with a pinned
   [apidiff](https://pkg.go.dev/golang.org/x/exp/cmd/apidiff), each
   loaded as a dependent module loads it, and lists every incompatible
   change beside the `UPGRADING.md` section that covers it, then the
   commits marked as breaking and the sections they added. A change with
   "Migration link needs review" has no section that names it: check
   that one does. The report sees the Go API only, not what the library
   does or stores.
3. Review the changelog sections (edit them in the merge request if
   needed) and merge it.
4. The `release` job in that `main` pipeline, once everything else has
   passed, tags the merge commit with each new version and creates its
   GitLab release from the `CHANGELOG.md` section
   (`.gitlab/scripts/release.go`). It authenticates with the job's own
   token, so there's no secret to keep.

The publisher checks each tag and release against the commit on the
first-parent history of `main` that introduced its current manifest
version. The library and `sqlstore` can have different release commits.
An existing tag must match before the job creates a release. After
creation the job verifies both the release response and the tag. Later
pipelines check existing releases against those same commits.

A version can be introduced more than once. Reverting a release merge
request brings the manifest back to the version before it, and
preparing that release again introduces its version a second time. A
release that exists is accepted at any commit that introduced its
version on the default branch. To create a missing release, the publisher
reads the current tip of that branch from `origin`. Its manifest must
still name the version for that component, and the job must belong to the
latest commit that introduced it. Unrelated commits and releases of the
other component leave that pipeline eligible. The publisher checks the
remote tip again immediately before creation. If it moved during
verification, retry the job to check the updated manifest.
Each remote tip lookup has a 30-second deadline. Fetching missing
history has a two-minute deadline. A transport failure stops publication
and the job log includes Git's diagnostic with URLs and the job token masked.

Run `go run .gitlab/scripts/release.go -dry-run` to preview the same
decision and the release notes. It reads the default branch advertised
by `origin` and needs full history. It makes no GitLab API requests.
On a release branch that isn't merged yet, it says the version isn't on
the default branch yet: the pipeline of the commit that merges it
creates the release.

If the release job fails, check the reported commit and the protected
tag before retrying. Retry the job in the pipeline for the commit that
introduced that version. A retry verifies a release GitLab already
created, including when the original job lost the response. A conflicting
tag or an unreadable commit keeps the job failed for investigation.

That pipeline may be unable to pass: a job before `release` fails at
its commit for a reason no retry cures, a vulnerability reported since
the merge request's pipeline ran, say. No later pipeline publishes the
version then, and `release-prep.sh` finds nothing to release, since the
manifest names the version already. If a release job is in flight when
withdrawing a version, cancel it, wait for it to stop, and check whether
the tag was already created. The branch check and GitLab's release
request are separate operations. Revert the release merge request,
merge the fix, and run `release-prep.sh` again. Once the revert is
merged the release job passes, verifying the version before. The
pipeline for the new release merge request's commit then publishes the
version, with the fix in its notes.

Two rarer cases leave a version that no pipeline publishes:

- **A later release of the same component is merged first.** The
  manifest then names the later version, and the earlier one's job is
  refused: `origin/main … names "1.2.1" …, cannot publish "1.2.0"`.
  `release-prep.sh` stops while the version the manifest names has no
  tag, so this takes a release made by hand. The earlier version stays
  unpublished, and the later one carries its changes. Move its
  `CHANGELOG.md` entries under the later version, and point that
  section's comparison link at the last version that was tagged.
- **A release of both components, and `main` moves while the job
  runs.** The job publishes the library, then stops before `sqlstore`:
  "default branch moved … Retry the job". A retry verifies the library
  and publishes `sqlstore`, unless what moved `main` changed
  `sqlstore`'s version as well. Then the retry is refused as above, and
  the library's release stands. A tag is never moved or deleted: to undo
  a published version, release another.

A version is worked out from the commits, except where it is a
decision:

- **1.0.0.** No commit makes it. Name it:
  `release-prep.sh --version sqlstore=1.0.0`, with or without commits to
  release since the last tag. The library's 1.0.0 was made this way.
- **A new major version after 1.0.0.** Go serves a v2 only from a
  module path ending in `/v2`, so a `v2.0.0` tag on this module would
  be one nobody can use, and later versions would be worked out from
  it. Once a component is 1.0.0, a commit marked as breaking stops
  `release-prep.sh`, and the `release` job refuses such a version too.
  Either give the module its `/v2` path, or, when what the commit
  changes is allowed within the major version, name the version to
  release it as (`--version fapigo=1.3.0`). The compatibility check
  still runs.
- **An apidiff finding after 1.0.0.** Release preparation stops on each
  finding, however the commits are marked. A v1 security fix can tighten
  a production check under the [compatibility policy](COMPATIBILITY.md#stricter-production-checks).
  Preserve covered Go signatures in v1. A fix that breaks one belongs
  in v2 under the `/v2` module path.

Use `--accept-incompatible <file>` only when every finding for a stable
component is a false positive or concerns an API the policy explicitly
excludes. Copy the package paths and change text from the report into
a JSON array. You can save it under `/tmp` to keep the checkout clean.
For example, a minor release that removes a conformance helper could
supply the following entry.

```json
[
  {
    "package": "go.idfoundry.dev/fapigo/serverconformance",
    "change": "OldHelper: removed",
    "basis": "excluded-api",
    "reason": "The serverconformance exclusion applies. The conformance helpers entry in UPGRADING.md describes the replacement."
  }
]
```

For `false-positive`, explain how callers using the old API still
compile and give the reviewer evidence to check, such as a downstream
compile test. For `excluded-api`, cite the [specific exclusion](COMPATIBILITY.md#what-isnt-covered)
and show that its release conditions are met. Changes to
`serverconformance` need a minor release and an entry in `UPGRADING.md`,
added in that release, that names what changed: the script refuses the
exclusion when no section the release added names it.
The Go signatures of draft-backed features, `fapitest` and the
`Test…Contract` suites are covered. The script copies each basis and
reason into the release merge request for the reviewer to verify.

When `sqlstore` needs a library change that's just been released,
raise its `go.mod` requirement in a follow-up commit, then release
`sqlstore`.

When `sqlstore` requires the library's next version (see "Commit
messages"), release the two with one run of `release-prep.sh`, which
puts both in one merge request. The script stops if `sqlstore` would be
released while the version it requires is neither released nor the one
that run releases, and the `release` job refuses such a `sqlstore` too,
after releasing the library first. If the library's commits work out
another version than the one `sqlstore` requires, name it
(`--version fapigo=<x.y.z>`) or change the requirement.
