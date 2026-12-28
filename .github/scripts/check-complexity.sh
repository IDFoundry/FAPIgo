#!/usr/bin/env bash
# Checks that a change adds no function too complex to follow: one whose
# cognitive complexity is over 15 and that is new, or scores higher than
# it did before the change. A function already over 15 can stay as it is.
#
# SonarCloud reports the same thing (go:S3776), but it only analyses
# main, so a finding would otherwise show up after the merge. gocognit
# scores a function the same as Sonar or higher, mostly higher where it
# nests function literals (subtests). The files left out are the ones
# sonar-project.properties leaves out of go:S3776.
#
# gocognit's -exact-recursion is left off: it needs code that builds as one
# module, so it would skip sqlstore, the examples and these scripts. Without
# it, a function in a recursive cycle can score one point low.
#
# To fix one, move a step with a name of its own into a function: a
# subtest's body, or a repeated setup or run of assertions.
#
# Usage: check-complexity.sh [base-commit]
#   base-commit defaults to where HEAD left origin/main. Uncommitted
#   changes to tracked files count.
set -euo pipefail

limit=15
gocognit=github.com/uudashr/gocognit/cmd/gocognit@v1.3.0
files=(
	'*.go'
	':!cmd/conformance-*'
	':!conformance/'
	':!storage/storagetest/contract.go'
	':!pairwise/pairwisetest/contract.go'
)

cd "$(git rev-parse --show-toplevel)"
base=${1:-$(git merge-base origin/main HEAD)}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

git diff -z --name-only --no-renames --diff-filter=AM "$base" -- "${files[@]}" >"$tmp/changed"
if [[ ! -s "$tmp/changed" ]]; then
	echo "check-complexity: no Go files changed"
	exit 0
fi

GOBIN="$tmp/bin" GOFLAGS='' go install "$gocognit"

# score lists every function in the files named on stdin, as
# "<complexity> <directory> <function> <file:line>", tab-separated. The
# directory and function identify it even if it moves within its package.
score() {
	xargs -0 "$tmp/bin/gocognit" -f '{{.Complexity}}{{"\t"}}{{.FuncName}}{{"\t"}}{{.Pos.Filename}}{{"\t"}}{{.Pos.Line}}' \
		2> >(grep -v 'recursion may be under-counted' >&2) |
		awk -F '\t' -v OFS='\t' '{ sub(/^\.\//, "", $3); dir = $3; if (!sub(/\/[^\/]*$/, "", dir)) dir = "."; print $1, dir, $2, $3 ":" $4 }'
}

mkdir "$tmp/base"
git archive "$base" | tar -x -C "$tmp/base"
(cd "$tmp/base" && find . -name '*.go' -print0 | score) >"$tmp/before"
score <"$tmp/changed" >"$tmp/after"

awk -F '\t' -v limit="$limit" '
	{ key = $2 "\t" $3 }
	NR == FNR { if (!(key in before) || $1 > before[key]) before[key] = $1; next }
	$1 > limit && !(key in before) { print $4 ": " $3 " has cognitive complexity " $1; bad = 1 }
	$1 > limit && (key in before) && $1 > before[key] { print $4 ": " $3 " has cognitive complexity " $1 ", up from " before[key]; bad = 1 }
	END { exit bad }
' "$tmp/before" "$tmp/after" || {
	echo "check-complexity: keep a new or changed function at $limit or below (see .github/scripts/check-complexity.sh)"
	exit 1
}
echo "check-complexity: no function added or made more complex than $limit"
