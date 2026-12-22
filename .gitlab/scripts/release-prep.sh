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
# Run from a clean, up-to-date main. Needs git and curl; downloads the
# pinned git-cliff release for this platform into a cache directory and
# checks it against the hashes below (or set GIT_CLIFF to a git-cliff
# 2.14.2 binary). With --push, also pushes the branch and opens the merge
# request with glab.
#
# Usage: .gitlab/scripts/release-prep.sh [--push]
set -euo pipefail

push=false
case "${1:-}" in
	"") ;;
	--push) push=true ;;
	*) echo "usage: $0 [--push]" >&2; exit 2 ;;
esac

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

released=()
for entry in "${components[@]}"; do
	IFS='|' read -r name prefix changelog paths <<<"$entry"
	# shellcheck disable=SC2206 # the path arguments split on spaces, unglobbed
	set -f; args=(--config cliff.toml --tag-pattern "^${prefix}[0-9]" $paths); set +f
	current=$(manifest_version "$name")
	next=$(git_cliff "${args[@]}" --bumped-version 2>/dev/null)
	next=${next#"$prefix"}
	if [[ "$next" == "$current" ]]; then
		echo "$name: nothing to release since $prefix$current"
		continue
	fi
	section=$(git_cliff "${args[@]}" --unreleased --bump 2>/dev/null)
	# The new section goes right under the CHANGELOG's "# Changelog" title.
	{
		head -n 1 "$changelog"
		echo
		printf '%s\n' "$section" | sed '/./,$!d'
		tail -n +2 "$changelog"
	} >"$changelog.new"
	mv "$changelog.new" "$changelog"
	sed -i.bak -E "s/(\"$name\":[[:space:]]*\")[^\"]+\"/\\1$next\"/" .release-manifest.json && rm -f .release-manifest.json.bak
	echo "$name: $prefix$current -> $prefix$next"
	released+=("$name $next")
done

if [[ ${#released[@]} -eq 0 ]]; then
	echo "Nothing to release."
	exit 0
fi

title="chore: release $(IFS=,; echo "${released[*]}" | sed 's/,/, /g')"
branch="release/$(printf '%s\n' "${released[@]}" | tr ' ' '-' | paste -sd_ -)"
git switch --quiet -c "$branch"
git add .release-manifest.json CHANGELOG.md sqlstore/CHANGELOG.md
git commit --quiet -m "$title"
echo
echo "Committed \"$title\" on $branch. Review the CHANGELOG sections, then:"
if $push; then
	git push --quiet -u origin "$branch"
	glab mr create --source-branch "$branch" --target-branch main --title "$title" \
		--description "Releases $(IFS=,; echo "${released[*]}" | sed 's/,/, /g'). Merging tags each version and creates its GitLab release from the CHANGELOG section." --yes
else
	echo "  git push -u origin $branch"
	echo "  glab mr create --source-branch $branch --target-branch main --title \"$title\" --fill --yes"
fi
