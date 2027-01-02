#!/usr/bin/env bash
# Did a pull request's own CI already pass on exactly what this push to main
# holds? ci.yml asks, so that a merge is not tested twice: `main` is strictly
# protected, so nearly every merge has the tree its PR was tested on.
#
#   REPO=owner/name BEFORE_SHA=<main before the push> scripts/pr-proved-push.sh
#
# Exits 0 only when that is certain. Every doubt is a 1, GitHub not answering
# included, and ci.yml then runs everything.
set -euo pipefail

no() { echo "Full run: $1."; exit 1; }

# One merge commit of two parents, and nothing else in the push.
read -r -a parents <<<"$(git log -1 --format=%P HEAD)"
[ "${#parents[@]}" -eq 2 ] || no "the commit is not a merge of one branch"
[ "${parents[0]}" = "${BEFORE_SHA:-}" ] || no "the push holds more than this merge"
branch=${parents[1]}
[ "$(git rev-parse 'HEAD^{tree}')" = "$(git rev-parse "$branch^{tree}")" ] ||
    no "the merge differs from the branch that was tested"

# main's runs are the only ones whose build caches every PR can use, and these
# files are what moves a cache. A changed ci.yml has to show itself on main.
git diff --quiet "$BEFORE_SHA" HEAD -- \
    ':(glob)**/Cargo.toml' ':(glob)**/Cargo.lock' rust-toolchain.toml .github/workflows/ci.yml ||
    no "a manifest, a lockfile, the toolchain or ci.yml changed"

# The checks branch protection requires. `skipped` satisfies GitHub, but it
# proved nothing, so only `success` counts. 15368 is GitHub Actions: another app
# could report a check under the same name.
checks=$(gh api "repos/$REPO/commits/$branch/check-runs?per_page=100" \
    --jq '.check_runs[] | select(.app.id == 15368) | "\(.conclusion)\t\(.name)"') ||
    no "GitHub did not answer"
for name in "Rust workspace (ubuntu-latest)" "Rust workspace (windows-latest)" \
    "Frontend (Leptos/WASM)" actionlint cargo-audit cargo-deny "secrets + hooks"; do
    found=$(awk -F '\t' -v name="$name" '$2 == name { print $1 }' <<<"$checks" | sort -u)
    [ "$found" = success ] || no "\"$name\" is \"${found:-missing}\" on the branch"
done
echo "The PR's own run passed on this exact tree ($branch)."
