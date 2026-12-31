#!/usr/bin/env bash
# Prepares a release merge request. For each component with releasable
# commits since its last tag (see cliff.toml), works out the next version,
# adds its section to the top of its CHANGELOG.md, and records the version
# in .release-manifest.json, then commits that on a new release/ branch.
# Merging the merge request releases: the release job on main tags each
# version .release-manifest.json names that isn't released yet, and
# creates its GitLab release from the CHANGELOG.md section.
#
# Components (tag, CHANGELOG, which commits count):
#   fapigo    vX.Y.Z           CHANGELOG.md           all but examples/, sqlstore/, interop/fapigo-client/
#   sqlstore  sqlstore/vX.Y.Z  sqlstore/CHANGELOG.md  sqlstore/ only
#
# Each component's section of the merge request's description is a
# compatibility report (.gitlab/scripts/releasecompat/report.py): the
# incompatible changes to its importable packages since its last tag,
# found with a pinned apidiff, and the commits marked as breaking, each
# with the UPGRADING.md section that covers it.
#
# A version is worked out from the commits, with three exceptions that
# are never worked out, since each is a decision:
#
#   - 1.0.0. While a component is 0.x a breaking commit makes the next
#     0.x release (cliff.toml), so 1.0.0 is named: --version fapigo=1.0.0.
#   - A new major version after 1.0.0. Go serves v2 only from a module
#     path ending in /v2, so a v2.0.0 tag on this module would be a tag
#     nobody can use. Commits marked as breaking after 1.0.0 stop the
#     script. Give the module its /v2 path, or, when what they change is
#     allowed within a major version (a stricter production check that
#     meets COMPATIBILITY.md's conditions, for example), name the
#     version to release them as: --version fapigo=1.3.0.
#   - An apidiff finding after 1.0.0 stops release preparation. A break
#     to a covered Go signature needs the next major module path, even
#     for a security fix. --accept-incompatible <file> records evidence
#     for individual false positives or APIs the policy explicitly excludes.
#
# sqlstore is released only with a library it can be built against: the
# fapigo version sqlstore/go.mod requires must be released already, or
# be the one this run releases. Otherwise the script stops.
#
# Run from a clean, up-to-date main. Needs git, curl, Go and Python 3;
# downloads the pinned git-cliff release for this platform into a cache
# directory and checks it against the hashes below (or set GIT_CLIFF to a
# git-cliff 2.14.2 binary), and builds the pinned apidiff. With --push,
# also pushes the branch and opens the merge request with glab.
#
# Usage: .gitlab/scripts/release-prep.sh [--push] [--version <component>=<x.y.z>]... [--accept-incompatible <file>]
set -euo pipefail

usage() {
	echo "usage: $0 [--push] [--version <component>=<x.y.z>]... [--accept-incompatible <file>]" >&2
	exit 2
}
die() {
	echo "release-prep: $*" >&2
	exit 1
}

push=false
review_args=()
overrides=()

# accept_review takes the file --accept-incompatible names, once, and
# makes its path absolute: the script works from the repository root.
accept_review() {
	local review_file=$1
	[[ ${#review_args[@]} -eq 0 ]] || die "--accept-incompatible is given more than once"
	[[ -n "$review_file" ]] || usage
	[[ -f "$review_file" && -r "$review_file" ]] || die "cannot read review file: $review_file"
	[[ "$review_file" == /* ]] || review_file="$PWD/$review_file"
	review_args=(--accept-incompatible "$review_file")
}

while [[ $# -gt 0 ]]; do
	case "$1" in
		--push) push=true ;;
		--accept-incompatible)
			[[ $# -ge 2 && "$2" != --* ]] || usage
			accept_review "$2"
			shift
			;;
		--accept-incompatible=*) accept_review "${1#--accept-incompatible=}" ;;
		--version)
			[[ $# -ge 2 ]] || usage
			overrides+=("$2")
			shift
			;;
		--version=*) overrides+=("${1#--version=}") ;;
		*) usage ;;
	esac
	shift
done

cd "$(git rev-parse --show-toplevel)"

if [[ -n "$(git status --porcelain)" ]]; then
	echo "release-prep: the working tree isn't clean" >&2
	exit 1
fi
git fetch --quiet origin main
if [[ "$(git rev-parse HEAD)" != "$(git rev-parse origin/main)" ]]; then
	echo "release-prep: HEAD isn't origin/main; check out an up-to-date main first" >&2
	exit 1
fi

cliff_version=2.14.2
git_cliff() {
	if [[ -n "${GIT_CLIFF:-}" ]]; then
		"$GIT_CLIFF" "$@"
		return
	fi
	local target sum
	case "$(uname -s)/$(uname -m)" in
		Darwin/x86_64) target=x86_64-apple-darwin sum=4e647d2deb152aca1e987f225cf42b080b991dd98f3bce4027ef95446d982ac3 ;;
		Darwin/arm64) target=aarch64-apple-darwin sum=a0be97e237d440d34c5e508ec21d070b2c85cbb8be48a46a56f9a4e8bd247f05 ;;
		Linux/x86_64) target=x86_64-unknown-linux-gnu sum=24f397c733add5390fdceee3a2088588ab0d5f944ce00d34cb7029b888cf2db4 ;;
		Linux/aarch64 | Linux/arm64) target=aarch64-unknown-linux-gnu sum=69e208f6e4baef3a0f9b759d5f44223aa9336b86c691072a3d0c98d35a816e69 ;;
		*) echo "release-prep: no pinned git-cliff for $(uname -s)/$(uname -m); set GIT_CLIFF" >&2; exit 1 ;;
	esac
	local dir="${XDG_CACHE_HOME:-$HOME/.cache}/fapigo-release/git-cliff-$cliff_version-$target"
	if [[ ! -x "$dir/git-cliff" ]]; then
		local tmp
		tmp=$(mktemp -d)
		curl --proto '=https' --proto-redir '=https' -fsSLo "$tmp/cliff.tar.gz" \
			"https://github.com/orhun/git-cliff/releases/download/v$cliff_version/git-cliff-$cliff_version-$target.tar.gz"
		if [[ "$(shasum -a 256 "$tmp/cliff.tar.gz" | cut -d' ' -f1)" != "$sum" ]]; then
			echo "release-prep: the downloaded git-cliff doesn't match its pinned SHA-256" >&2
			rm -rf "$tmp"
			exit 1
		fi
		tar -xzf "$tmp/cliff.tar.gz" -C "$tmp"
		mkdir -p "$dir"
		mv "$tmp/git-cliff-$cliff_version/git-cliff" "$dir/git-cliff"
		rm -rf "$tmp"
	fi
	"$dir/git-cliff" "$@"
}

# component|tag prefix|CHANGELOG|git-cliff path arguments
components=(
	"fapigo|v|CHANGELOG.md|--exclude-path examples/** --exclude-path sqlstore/** --exclude-path interop/fapigo-client/**"
	"sqlstore|sqlstore/v|sqlstore/CHANGELOG.md|--include-path sqlstore/**"
)

manifest_version() {
	local component=$1
	sed -nE "s/^[[:space:]]*\"$component\":[[:space:]]*\"([^\"]+)\".*/\\1/p" .release-manifest.json
}

# major prints a version's major number.
major() {
	local version=$1
	echo "${version%%.*}"
}

# later A B: version A is later than version B.
later() {
	local version=$1 than=$2 a b i
	IFS=. read -r -a a <<<"$version"
	IFS=. read -r -a b <<<"$than"
	for i in 0 1 2; do
		((a[i] > b[i])) && return 0
		((a[i] < b[i])) && return 1
	done
	return 1
}

# version_for prints the version --version named for a component, if any.
version_for() {
	local component=$1 o
	for o in ${overrides[@]+"${overrides[@]}"}; do
		if [[ "${o%%=*}" == "$component" ]]; then
			echo "${o#*=}"
			return
		fi
	done
}

for o in ${overrides[@]+"${overrides[@]}"}; do
	known=false
	for entry in "${components[@]}"; do
		[[ "${entry%%|*}" == "${o%%=*}" ]] && known=true
	done
	$known || die "--version $o names no component: use fapigo=<x.y.z> or sqlstore=<x.y.z>"
	[[ "${o#*=}" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || die "--version $o: ${o#*=} isn't a version of the form x.y.z"
done

# The pinned apidiff, built once, and what each component's release
# changes: its report, its CHANGELOG.md and the manifest. Nothing in the
# checkout changes until every component has passed, so that a refusal
# leaves it clean, to run again.
prepared=$(mktemp -d)
trap 'rm -rf "$prepared"' EXIT
cp .release-manifest.json "$prepared/manifest"

released=()
changelogs=()
stable_reports=()
for entry in "${components[@]}"; do
	IFS='|' read -r name prefix changelog paths <<<"$entry"
	# shellcheck disable=SC2206 # the path arguments split on spaces, unglobbed
	set -f; args=(--config cliff.toml --tag-pattern "^${prefix}[0-9]" $paths); set +f
	current=$(manifest_version "$name")
	computed=$(git_cliff "${args[@]}" --bumped-version 2>/dev/null)
	computed=${computed#"$prefix"}
	named=$(version_for "$name")
	if [[ -n "$named" ]] && ! later "$named" "$current"; then
		die "$name: --version $named isn't later than the released $current"
	fi
	[[ "$computed" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "$name: git-cliff worked out no version (it printed \"$computed\")"
	next=${named:-$computed}
	# With nothing to release git-cliff prints the last version it holds
	# commits for. That is the current one, or an earlier one when the
	# current release had no commits of its own: 1.0.0, the code of the
	# release before it. Neither is a version to release.
	if [[ -z "$named" ]] && ! later "$computed" "$current"; then
		echo "$name: nothing to release since $prefix$current"
		continue
	fi
	if [[ "$(major "$next")" != "$(major "$current")" ]]; then
		if [[ -z "$named" ]]; then
			die "$name: commits since $prefix$current are marked as breaking, which makes the next version $prefix$computed. Go serves a v$(major "$computed") only from a module path ending in /v$(major "$computed"), so that tag would be one nobody can use. Give the module that path first, or, if what they change is allowed within v$(major "$current"), name the version to release them as: --version $name=<x.y.z> (see CONTRIBUTING.md, Releasing)"
		fi
		if [[ "$(major "$current")" != 0 || "$next" != 1.0.0 ]]; then
			die "$name: --version takes a component from 0.x to 1.0.0, not from $current to $next: a v$(major "$next") needs a module path ending in /v$(major "$next") (see CONTRIBUTING.md, Releasing)"
		fi
	fi
	# The report is built before the checkout changes, so a failed
	# comparison can be retried.
	if [[ ! -x "$prepared/apidiff" ]]; then
		GOWORK=off GOFLAGS='' GOBIN="$prepared" go install golang.org/x/exp/cmd/apidiff@v0.0.0-20260908205506-85c1c2202aba
	fi
	git_cliff "${args[@]}" --unreleased --context >"$prepared/context.json"
	if ! python3 .gitlab/scripts/releasecompat/report.py "$prefix$current" "$(dirname "$changelog")" \
		"$prepared/context.json" "$prepared/apidiff" --findings "$prepared/$name.findings" >"$prepared/$name.report"; then
		die "$name: its compatibility report couldn't be made (see above): $prefix$current and this checkout must each build as a module another depends on"
	fi
	if [[ "$(major "$current")" != 0 ]]; then
		stable_reports+=(--release "$current" "$next" "$prepared/$name.findings")
	fi
	if [[ -n "$named" ]]; then
		section=$(git_cliff "${args[@]}" --unreleased --tag "$prefix$next" 2>/dev/null)
	else
		section=$(git_cliff "${args[@]}" --unreleased --bump 2>/dev/null)
	fi
	# A named version may have no commits of its own: the last release's
	# code, released again as 1.0.0, say.
	if ! grep -q '^\* ' <<<"$section"; then
		section+=$'\n\n'"No changes since $prefix$current: the same code, released as $next."
	fi
	# The new section goes right under the CHANGELOG's "# Changelog" title.
	{
		head -n 1 "$changelog"
		echo
		printf '%s\n' "$section" | sed '/./,$!d'
		tail -n +2 "$changelog"
	} >"$prepared/$name.changelog"
	sed -i.bak -E "s/(\"$name\":[[:space:]]*\")[^\"]+\"/\\1$next\"/" "$prepared/manifest"
	echo "$name: $prefix$current -> $prefix$next"
	released+=("$name $next")
	changelogs+=("$changelog")
done

if ! python3 .gitlab/scripts/releasecompat/review.py \
	${stable_reports[@]+"${stable_reports[@]}"} ${review_args[@]+"${review_args[@]}"} \
	>"$prepared/review" 2>"$prepared/review.error"; then
	for r in ${released[@]+"${released[@]}"}; do
		cat "$prepared/${r%% *}.report" >&2
	done
	cat "$prepared/review.error" >&2
	exit 1
fi

if [[ ${#released[@]} -eq 0 ]]; then
	echo "Nothing to release."
	exit 0
fi

# A sqlstore whose go.mod requires a library version nobody can fetch
# can't be built: that version is released already, or with it.
library_next=
releases_sqlstore=false
for r in "${released[@]}"; do
	[[ "${r%% *}" == fapigo ]] && library_next=${r#* }
	[[ "${r%% *}" == sqlstore ]] && releases_sqlstore=true
done
if $releases_sqlstore; then
	required=$(sed -nE 's/^[[:space:]]*(require[[:space:]]+)?go\.idfoundry\.dev\/fapigo[[:space:]]+v([0-9]+\.[0-9]+\.[0-9]+).*/\2/p' sqlstore/go.mod | head -n 1)
	[[ -n "$required" ]] || die "sqlstore: sqlstore/go.mod requires no version of go.idfoundry.dev/fapigo"
	if [[ "$required" != "$library_next" ]] && ! git rev-parse --quiet --verify "refs/tags/v$required" >/dev/null; then
		this_run="releases no fapigo"
		[[ -n "$library_next" ]] && this_run="releases fapigo as v$library_next"
		die "sqlstore: sqlstore/go.mod requires fapigo v$required, which isn't released, and this run $this_run: nobody could build this sqlstore. Release fapigo as v$required with it (--version fapigo=$required when its commits work out another version), or have sqlstore require a released version"
	fi
fi

title="chore: release $(IFS=,; echo "${released[*]}" | sed 's/,/, /g')"
branch="release/$(printf '%s\n' "${released[@]}" | tr ' ' '-' | paste -sd_ -)"
git switch --quiet -c "$branch"
description=$(git rev-parse --git-path "release-descriptions/${branch#release/}.md")
mkdir -p "$(dirname "$description")"
printf 'Releases %s. Merging tags each version and creates its GitLab release from the CHANGELOG section.\n' \
	"${title#chore: release }" >"$description"
cat "$prepared/review" >>"$description"
for i in "${!released[@]}"; do
	name=${released[$i]%% *}
	cp "$prepared/$name.changelog" "${changelogs[$i]}"
	printf '\n' >>"$description"
	cat "$prepared/$name.report" >>"$description"
done
cp "$prepared/manifest" .release-manifest.json
git add .release-manifest.json CHANGELOG.md sqlstore/CHANGELOG.md
git commit --quiet -m "$title"
echo
echo "Committed \"$title\" on $branch. Review the CHANGELOG sections and $description, then:"
if $push; then
	git push --quiet -u origin "$branch"
	glab mr create --source-branch "$branch" --target-branch main --title "$title" \
		--description "$(cat "$description")" --yes
else
	echo "  git push -u origin $branch"
	# shellcheck disable=SC2016 # the command substitution is for whoever runs the printed command
	printf '  glab mr create --source-branch %q --target-branch main --title %q --description "$(cat %q)" --yes\n' \
		"$branch" "$title" "$description"
fi
