#!/usr/bin/env bash
# Check that a release differs from the latest published one only in its
# dependencies, by content and not by commit title: a commit called "deps:" can
# still change what the app does. A dependency may also go back to an older
# version; that is not looked at.
#
#   scripts/deps-only.sh vX.Y.Z
#
# Exits 0 when everything that changed is a version or cannot reach a user's
# machine, 1 with the reasons when not.
set -euo pipefail

REPO="tiredithumans/azapptoolkit"

tag="${1:-}"
[[ $# = 1 && "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] ||
    { echo "usage: scripts/deps-only.sh vX.Y.Z" >&2; exit 2; }

# Asked and not taken as an argument. Compared with a draft that was never
# published, a release would pass without what that draft changed.
published=$(gh release view -R "$REPO" --json tagName --jq .tagName)
[ -n "$published" ] && [ "$published" != "$tag" ] ||
    { echo "the latest published release is ${published:-unknown}" >&2; exit 2; }

# The tags as GitHub has them. A local tag stays on its old commit when the
# tag is deleted and made again elsewhere, and then this would check one
# release while verify-draft.sh checks another. The process id and the empty
# refmap keep two checks in one clone apart.
refs="refs/deps-only/$$"
trap 'git update-ref -d "$refs/old"; git update-ref -d "$refs/new"' EXIT
git fetch --quiet --no-tags --refmap= origin \
    "+refs/tags/$published:$refs/old" "+refs/tags/$tag:$refs/new"
old=$(git rev-parse "$refs/old^{commit}")
new=$(git rev-parse "$refs/new^{commit}")

failed=0
bad() { echo "FAIL  $1"; failed=1; }

git merge-base --is-ancestor "$old" "$new" || bad "$published is not an ancestor of $tag"
# Installed copies only take a higher version.
[ "$(printf '%s\n' "$published" "$tag" | sort -V | tail -1)" = "$tag" ] ||
    bad "$tag is not newer than $published"

# $1: commit, $2: file. Prints what is left of the file without its versions.
# That has to be the same in both releases. A version is the only thing that may
# change, so nothing here looks for a dangerous line: there are too many ways to
# write one.
rest() {
    case "$2" in
        # Comments and blank lines go too: in TOML neither changes a build.
        *Cargo.toml) git show "$1:$2" | awk '
            /^[[:space:]]*(#|$)/ { next }
            /^\[/ { section = $0 }
            section ~ /^\[(workspace\.)?package\]$/ { sub(/^(version|rust-version) = "[^"]*"/, "VERSION") }
            section ~ /^\[(.*\.)?((dev|build)-)?dependencies\]$/ {
                sub(/^[A-Za-z0-9_-]+ = "[^"]*"/, "& VERSION")
                sub(/ = "[^"]*" VERSION/, " = VERSION")
            }
            # Also in a table of its own, [dependencies.NAME], where any other
            # key could name a different crate.
            section ~ /dependencies/ { sub(/version = "[^"]*"/, "version = VERSION") }
            { print }
        ' ;;
        # Only the version of the app, by its place at the top level. The key and
        # the address of the updater are in this file.
        *tauri.conf.json) git show "$1:$2" | sed -E \
            -e 's/^    "version": "[0-9]+\.[0-9]+\.[0-9]+",$/VERSION/' ;;
        rust-toolchain.toml) git show "$1:$2" | sed -E \
            -e 's/^channel = "[0-9]+\.[0-9]+\.[0-9]+"$/channel = VERSION/' ;;
        # It makes the published files. Comments stay in: inside a `run:` block a
        # line that starts with # can be part of a command. A new `trunk` or
        # `tauri-cli` is a change here on purpose: they write the installers, and
        # nothing before the release build runs what they make.
        .github/workflows/release.yml) git show "$1:$2" | sed -E \
            -e 's/(uses: [A-Za-z0-9_./-]+)@[0-9a-f]{40} # v?[0-9][0-9.]*$/\1@PIN/' ;;
        # The other workflows do not, but one with write access, or one that
        # starts when a release is published, could replace the files after they
        # were checked. They also name tools by version and checksum.
        .github/workflows/*) git show "$1:$2" | sed -E \
            -e 's/(uses: [A-Za-z0-9_./-]+)@[0-9a-f]{40} # [A-Za-z0-9.-]+$/\1@PIN/' \
            -e 's/[0-9]+\.[0-9]+\.[0-9]+/VERSION/g' \
            -e 's/[0-9a-f]{64}/CHECKSUM/g' ;;
    esac
}

# Each result goes into a variable first, because `set -e` does not see a
# command that fails inside an argument or inside `< <(...)`: a failed `git`
# would leave nothing to compare, and nothing to compare would pass.
same() {
    local before after
    if ! git cat-file -e "$old:$1" || ! git cat-file -e "$new:$1"; then
        bad "$1 was added or removed"
        return
    fi 2> /dev/null
    before=$(rest "$old" "$1")
    after=$(rest "$new" "$1")
    [ "$before" = "$after" ] && return
    bad "$1 changed in more than its versions:"
    diff <(echo "$before") <(echo "$after") || true
}

# `diff-tree`, because `diff` follows the git settings of the machine. In a
# `case`, * matches a / too, so the order of these lines counts.
files=$(git diff-tree -r --name-only --no-renames --ignore-submodules=none "$old" "$new")
while IFS= read -r file; do
    # The tests of a crate. Not a `tests` folder anywhere else in it: everything
    # under capabilities/, for one, is built into the app.
    [[ "$file" =~ ^(crates|apps/desktop)/[^/]+/tests/ ]] && continue
    case "$file" in
        '') ;;
        *Cargo.toml | *tauri.conf.json | rust-toolchain.toml | .github/workflows/*) same "$file" ;;
        Cargo.lock | apps/desktop/web-rs/Cargo.lock) ;;
        # Everything else in a crate is taken for part of the app, a test module
        # under `src` as well.
        */src/*) bad "$file changed" ;;
        crates/* | apps/* | .github/actions/*) bad "$file changed" ;;
        # Not part of the app, with one exception that passes on purpose: the
        # section of CHANGELOG.md for this version is built in, as "What's new",
        # and verify-draft.sh compares it with what the update window will show.
        *.md | docs/* | .claude/* | .github/* | .gitignore) ;;
        # Among these are the build recipes (justfile), and what decides whether
        # a release is safe (scripts, deny.toml, .cargo/audit.toml): whoever
        # changes that reads the release. A new `ignore` for an advisory is one.
        # A .env file is one too: build.rs builds its values in.
        *) bad "$file changed" ;;
    esac
done <<< "$files"

# A pin that moves while its version stays the same is no update.
pins() { git grep -hoE 'uses: [^ ]+@[0-9a-f]{40} # .+' "$1" -- ":(top).github/workflows"; }
before=$(pins "$old")
after=$(pins "$new")
moved=$(sort -u <<< "$before"$'\n'"$after" | awk '
    NF { split($2, pin, "@"); name = pin[1] " " $4 }
    NF && name in commit && commit[name] != pin[2] { print name }
    NF { commit[name] = pin[2] }
')
[ -z "$moved" ] || bad "another commit under the same version: ${moved//$'\n'/, }"

# A dependency from anywhere but crates.io is not a version bump.
for lock in Cargo.lock apps/desktop/web-rs/Cargo.lock; do
    sources=$(git show "$new:$lock" | sed -n '/^source/p' | sort -u)
    [ "$sources" = 'source = "registry+https://github.com/rust-lang/crates.io-index"' ] ||
        bad "$lock takes crates from: $sources"
done

# No test covers the install step of a new updater. It runs for the first time on
# a user's machine, and a copy that cannot install gets no later release either.
updater() {
    git show "$1:Cargo.lock" | sed -n '/^name = "tauri-plugin-updater"$/{n;s/^version = "\(.*\)"$/\1/p;}'
}
before=$(updater "$old")
after=$(updater "$new")
[ -n "$after" ] && [ "$before" = "$after" ] ||
    bad "tauri-plugin-updater went from ${before:-none} to ${after:-none}, and no test covers how it installs"

if [ "$failed" = 0 ]; then result=OK; else result=FAILED; fi
echo "deps-only $result: $published (${old:0:9}) to $tag (${new:0:9})"
exit "$failed"
