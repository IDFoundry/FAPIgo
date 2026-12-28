#!/usr/bin/env bash
# Tests sqlstore against the FAPIgo release its go.mod requires, as a
# consumer of a released sqlstore gets it: a dependency's replace is
# ignored. Run from sqlstore/, last: it edits go.mod.
#
# While that release doesn't exist there is nothing to test against but
# this checkout, which the sqlstore job has done by then. sqlstore then
# requires the library's next release, and the two are released together
# (CONTRIBUTING.md, Releasing): release-prep.sh and the release job
# refuse a sqlstore release whose library isn't released with it or
# before it. That is accepted here only for a version at or after the
# one .release-manifest.json names: an earlier version without a tag was
# never released, and requiring it is a mistake.
#
# FAPIGO_REPOSITORY is the repository asked for the tag: the project's
# own, unless set.
set -euo pipefail

module=go.idfoundry.dev/fapigo
repository=${FAPIGO_REPOSITORY:-https://gitlab.com/idfoundry/fapigo.git}

# later A B: version A (vX.Y.Z) is later than version B.
later() {
	local version=${1#v} than=${2#v} a b i
	IFS=. read -r -a a <<<"$version"
	IFS=. read -r -a b <<<"$than"
	for i in 0 1 2; do
		((a[i] > b[i])) && return 0
		((a[i] < b[i])) && return 1
	done
	return 1
}

required=$(go list -m -f '{{.Version}}' "$module")
released=v$(sed -nE 's/^[[:space:]]*"fapigo":[[:space:]]*"([^"]+)".*/\1/p' ../.release-manifest.json)
if [[ ! "$required" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ || ! "$released" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
	echo "sqlstore requires FAPIgo \"$required\" and .release-manifest.json names \"$released\": each must be vX.Y.Z" >&2
	exit 1
fi

found=0
git ls-remote --exit-code --tags "$repository" "refs/tags/$required" >/dev/null || found=$?
case $found in
	0)
		echo "sqlstore requires FAPIgo $required, which is released: testing against it"
		go mod edit -dropreplace "$module"
		GOFLAGS=-mod=mod go test ./...
		;;
	2)
		if later "$released" "$required"; then
			echo "sqlstore requires FAPIgo $required, which has no tag though $released is released: require a version that was released" >&2
			exit 1
		fi
		echo "sqlstore requires FAPIgo $required, which isn't released yet (.release-manifest.json names $released): tested against this checkout only. The two are released together."
		;;
	*)
		echo "couldn't ask $repository whether FAPIgo $required is released (git ls-remote exited $found)" >&2
		exit 1
		;;
esac
