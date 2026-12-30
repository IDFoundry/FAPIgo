# Security Policy

FAPIgo implements FAPI 2.0 — protocol code intended to run in
financial-grade, security-critical deployments. If you believe you've
found a vulnerability (a protocol violation, a cryptographic weakness,
an authentication/authorization bypass, or anything else with security
impact), please report it privately rather than opening a public issue.

## Reporting a vulnerability

Report it in a confidential issue on the GitLab project,
[gitlab.com/idfoundry/fapigo](https://gitlab.com/idfoundry/fapigo).
You need a GitLab account.

1. Open
   [a new issue with the Security template](https://gitlab.com/idfoundry/fapigo/-/work_items/new?issuable_template=Security&issue[confidential]=true),
   or start a new issue on the project and choose **Security** as its
   description template.
2. Check that the confidentiality checkbox (**Turn on
   confidentiality**) is ticked before you create the issue. The link
   above ticks it for you, and the template's `/confidential` quick
   action sets it too, but check anyway. A confidential issue is
   visible only to you, anyone assigned to it, and the project's
   members — not to the public.
3. Fill in the template (see "What to include" below) and create the
   issue.

If you can't create a confidential issue for any reason, open a regular
issue asking a maintainer to get in touch — please don't include
vulnerability details in a public issue.

The project moved from GitHub to GitLab at v0.91.0 (see
[UPGRADING.md](UPGRADING.md#v0910)). The GitHub repository,
`github.com/IDFoundry/FAPIgo`, hasn't changed since v0.90.0 and isn't
where to report a vulnerability, even one in a release published from
it: report on GitLab as above.

## Supported versions

Security fixes land on `main` of the GitLab project and ship in the
next release; earlier releases aren't patched separately. Within v1 the
latest release of the library is a compatible upgrade from any other
([COMPATIBILITY.md](COMPATIBILITY.md)), so taking a fix means updating
the version you require. Releases are tags on the GitLab project, listed
on its [releases page](https://gitlab.com/idfoundry/fapigo/-/releases):
`vX.Y.Z` for the library, `go.idfoundry.dev/fapigo`, and
`sqlstore/vX.Y.Z` for `go.idfoundry.dev/fapigo/sqlstore`, which is
released separately and is still v0: [UPGRADING.md](UPGRADING.md) says
what each of its releases changes. So report against the latest release
of the module you use, or against `main` on GitLab, and upgrade to the
release that carries a fix.

Releases up to v0.90.0 (and `sqlstore` up to v0.14.1) were published
under the module path `github.com/idfoundry/fapigo`, and no fix is
released there: move to `go.idfoundry.dev/fapigo` as
[UPGRADING.md](UPGRADING.md#v0910) describes to receive one.

## What to include

- The affected package/file and, if possible, a minimal reproduction.
- The release (`vX.Y.Z` or `sqlstore/vX.Y.Z`) or `main` commit you
  tested against.
- The specific FAPI 2.0 / OAuth 2.0 / OIDC requirement or security
  property you believe is violated (a spec section reference helps).
- Whether the issue is exploitable against a default configuration or
  requires a specific, non-default setup.

## Response

We'll acknowledge reports in the confidential issue and work with you
on a fix and a coordinated disclosure timeline before anything about
the vulnerability is made public.
