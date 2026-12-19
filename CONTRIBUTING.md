# Contributing

FAPIgo implements FAPI 2.0 — a conformance-first library, not a
best-effort OAuth/OIDC implementation. Its design decisions trace back
to specific spec requirements (see `server/presets.go` for a direct
example: every value is labeled with exactly which FAPI 2.0 Security
Profile Final or RFC requirement it comes from, or that it doesn't),
and its real correctness bar is the OpenID Foundation conformance
suite, not just this repo's own unit tests.

**Open an issue before writing a PR**, for anything beyond a trivial
fix (a typo, an obviously-wrong comment). This isn't process for its
own sake: a change that looks reasonable in isolation can conflict
with a spec requirement, an existing design rule (see
[ARCHITECTURE.md](ARCHITECTURE.md)), or conformance-suite behavior
that isn't obvious from the code alone — discussing the approach first
avoids a PR, and the work behind it, being reworked or rejected after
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
  CI runs the full suite (`.github/workflows/conformance.yml`) daily on
  `main`, and a maintainer can run it against a PR's branch
  (`gh workflow run conformance.yml --ref <branch>`).
- [`interop/`](interop/README.md) runs independent clients,
  openid-client (Node.js) and huskarl (Rust), through complete flows against
  `cmd/conformance-as` (`./interop/run-openid-client.sh`,
  `./interop/run-huskarl.sh`; daily in
  `.github/workflows/interop-openid-client.yml` and
  `interop-huskarl.yml`, and on a PR touching the suite or the server
  it drives). When a leg fails, first establish with a
  spec citation whose interpretation is wrong before changing FAPIgo;
  if it's the other implementation's, report it upstream generically
  and note it in `interop/README.md`.
- `./interop/run-oidc-provider.sh` runs the other direction: FAPIgo's
  client package (`interop/fapigo-client`) through the same kinds of
  flows against oidc-provider (Node.js), daily in
  `interop-oidc-provider.yml`, and on a PR touching the suite, the
  client package or what it imports. The same triage
  rule applies.
- `./interop/run-keycloak.sh` runs FAPIgo's client package through the
  same flows against Keycloak (Java, in Docker), daily in
  `interop-keycloak.yml`, and on the same kinds of PRs. The same triage rule applies.

## Commit messages

This repo merges PRs as regular merge commits, not squash — every
commit lands in history exactly as written, so **every commit message,
not just the PR title,** must follow
[Conventional Commits](https://www.conventionalcommits.org/):
`fix: …`, `feat: …`, `feat!: …`/`fix!: …` for a breaking change, or
another standard type (`docs:`, `chore:`, `test:`, `refactor:`, `ci:`)
for anything that shouldn't bump the version at all.
The release tooling reads these to compute the next version and
`CHANGELOG.md` entry (see "Releasing" below). Only `feat`, `fix`,
`perf` and `revert` commits, and any breaking change, release anything
or appear in the changelog. FAPIgo is pre-1.0, so a breaking
`feat!:`/`fix!:` bumps `0.x.0`, not straight to `1.0.0` — that jump is
a deliberate, manual decision, not something a commit message alone
should trigger.

`sqlstore/` is a Go module of its own, released and tagged separately
(`sqlstore/vX.Y.Z`, its own `sqlstore/CHANGELOG.md`):
a commit touching only `sqlstore/` releases it and not the library,
so keep a change to `sqlstore/` in its own commit (`feat(sqlstore): …`),
apart from changes elsewhere. It builds against the FAPIgo release its
`go.mod` requires — CI tests it with the in-repo `replace` dropped — so
a change that needs new library API lands in the library first, and
`sqlstore` raises its requirement once that's released. Its tests need
PostgreSQL as well as SQLite: see [sqlstore/README.md](sqlstore/README.md).

## Before you open a PR

- `gofmt -l .`, `go vet ./...`, `go build ./...`, `go test -race ./...`,
  `golangci-lint run ./...` (config in `.golangci.yml`), and
  `govulncheck ./...` all need to be clean — this is what `ci.yml` and
  `govulncheck.yml` enforce on every PR. Run `govulncheck` under the Go
  version in `go.mod` (`GOTOOLCHAIN=go<version from go.mod> govulncheck
  ./...`), as CI does: that's the oldest Go this module may be built
  with. This module has no third-party dependencies, so a finding is
  almost always a standard-library CVE fixed in a newer Go patch
  release, not something to fix in this repo's own code — raise the
  `go` directive in `go.mod`, `sqlstore/go.mod` and every
  `examples/*/go.mod` instead.
- CI runs the tests under the minimum Go version in `go.mod` and again
  under the latest stable release, and the standard library can behave
  differently between them. If your local toolchain is newer than
  `go.mod`'s, also run the tests under the minimum:
  `GOTOOLCHAIN=go<version from go.mod> go test ./...`.
- CI also builds for 32-bit platforms, where `int` is 32 bits, so code
  that assumes a 64-bit `int` (comparing one with `math.MaxUint32`,
  say) doesn't compile: it vets every package, tests included, for
  `GOARCH=arm`, and runs the tests for `GOARCH=386`. Check the first
  anywhere with `GOOS=linux GOARCH=arm go vet ./...`; the second,
  `GOARCH=386 go test ./...`, runs only on an x86 Linux or Windows
  machine.
- Each demo under `examples/` (and `examples/internal/demokit`) is its
  own Go module, so the commands above, run at the repository root,
  don't cover them. The demos build against this checkout (a `replace`
  to the root module), so a change to the library can break one. CI
  vets, tests (`-race`) and lints every one; run `go vet ./...` and
  `go test -race ./...` in each demo your change could affect.
- [`.github/mutation/mutants.json`](.github/mutation/mutants.json)
  lists security checks together with a mutation of each (the check
  deleted, inverted or moved by one) and the tests that must fail
  under it. `mutation.yml` re-applies them weekly and fails if one
  survives. Each entry finds its check by a literal snippet of the
  source, so a change that moves or rewrites an anchored check updates
  its entry in the same PR. Run them locally from the repository root
  with `go run .github/scripts/mutation-check.go [mutant-id ...]`.
- A breaking change (`feat!:`/`fix!:`) adds its own section to
  [UPGRADING.md](UPGRADING.md), under the version it will ship in:
  who's affected, why, and what to change.
- Include tests for the behavior you're changing, not just the happy
  path — this codebase leans on tests as part of the actual
  specification (see e.g. `storage/contract.go`'s reusable contract
  test suite).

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
2. Review the changelog sections (edit them in the merge request if
   needed) and merge it.
3. The `release` job in that `main` pipeline, once everything else has
   passed, tags the merge commit with each new version and creates its
   GitLab release from the `CHANGELOG.md` section
   (`.gitlab/scripts/release.go`). It authenticates with the job's own
   token, so there's no secret to keep.

When `sqlstore` needs a library change that's just been released,
raise its `go.mod` requirement in a follow-up commit, then release
`sqlstore`.
