#!/usr/bin/env bash
# Check that a release holds exactly what its tag built, and that installed
# copies will accept it as an update, before it is published. Afterwards it is
# too late: published releases here are immutable.
#
#   scripts/verify-draft.sh vX.Y.Z
#
# Works on a draft and on a published release, so it can be tried on any tag.
# It downloads every file and changes nothing. The downloaded files are never
# run.
#
# Every check reports, then the script exits 1 if any failed.
set -euo pipefail

# Either of these makes `gh` colour the JSON it writes to a file.
unset CLICOLOR_FORCE GH_FORCE_TTY

REPO="tiredithumans/azapptoolkit"
WORKFLOW=".github/workflows/release.yml"
CONF="apps/desktop/src-tauri/tauri.conf.json"

tag="${1:-}"
[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] ||
    { echo "usage: scripts/verify-draft.sh vX.Y.Z" >&2; exit 2; }
version="${tag#v}"

# The `openssl` that comes with macOS cannot check an Ed25519 signature.
[[ "$(openssl version)" =~ ^OpenSSL\ ([3-9]|[1-9][0-9])\. ]] ||
    { echo "needs OpenSSL 3 or newer: $(command -v openssl) is $(openssl version)" >&2; exit 2; }

# The process id and the empty refmap keep two checks in one clone apart.
refs="refs/verify-draft/$$"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"; git update-ref -d "$refs/main"; git update-ref -d "$refs/tag"
    git update-ref -d "$refs/published"' EXIT
failed=0
ok() { echo "ok    $1"; }
bad() { echo "FAIL  $1"; failed=1; }

[ "$(git rev-parse --is-shallow-repository)" = false ] ||
    { echo "needs a full clone: a shallow one cannot tell what is on main" >&2; exit 2; }

# What installed copies are, so its key is the one they trust.
published=$(gh release view -R "$REPO" --json tagName --jq .tagName)

# The tags and the branch as GitHub has them, by their full names: a local tag
# could be on another commit, and a tag called `main` would win over the branch.
git fetch --quiet --no-tags --refmap= origin "+refs/heads/main:$refs/main" \
    "+refs/tags/$tag:$refs/tag" "+refs/tags/$published:$refs/published"
commit=$(git rev-parse "$refs/tag^{commit}")
main=$(git rev-parse "$refs/main")
if git merge-base --is-ancestor "$commit" "$main"; then
    ok "$tag is commit ${commit:0:9}, which is on main"
else
    bad "$tag is commit ${commit:0:9}, which is not on main"
fi

# The app compares this version with the one in latest.json. release.yml holds
# the two Cargo.toml versions to the tag as well.
built=$(git show "$commit:$CONF" | jq -r .version)
if [ "$built" = "$version" ]; then ok "tauri.conf.json says $built"; else bad "tauri.conf.json says $built"; fi

# GitHub allows a draft and a published release on one tag, and `gh` then shows
# only one of them.
releases=$(gh api --paginate "repos/$REPO/releases?per_page=100" \
    --jq ".[] | select(.tag_name == \"$tag\") | if .draft then \"draft\" else \"published\" end")
case "$releases" in
    draft | published) ok "one release has this tag: $releases" ;;
    *) bad "releases with this tag: ${releases//$'\n'/, }" ;;
esac

gh release view "$tag" -R "$REPO" --json name,body,isPrerelease,assets > "$tmp/release.json"
if [ "$(jq -r '"\(.name) \(.isPrerelease)"' "$tmp/release.json")" = "$tag false" ]; then
    ok "titled $tag, not a pre-release"
else
    bad "title and pre-release flag: $(jq -r '"\(.name) \(.isPrerelease)"' "$tmp/release.json")"
fi

# What a person downloads, and what an installed copy downloads. The Windows and
# Linux files are both.
setup="azapptoolkit_${version}_x64-setup.exe"
appimage="azapptoolkit_${version}_amd64.AppImage"
app="azapptoolkit.app.tar.gz"
sort > "$tmp/installers" <<END
$setup
$appimage
azapptoolkit_${version}_x64_en-US.msi
azapptoolkit_${version}_aarch64.dmg
azapptoolkit_${version}_amd64.deb
END
{ cat "$tmp/installers"; printf '%s\n' "$app" "$setup.sig" "$appimage.sig" "$app.sig" latest.json; } |
    sort > "$tmp/files-built"
{ cat "$tmp/files-built"; echo SHA256SUMS; } | sort > "$tmp/expected"
jq -r '.assets[].name' "$tmp/release.json" | sort > "$tmp/actual"
if diff "$tmp/expected" "$tmp/actual" > "$tmp/assets.diff"; then
    ok "$(wc -l < "$tmp/expected" | tr -d ' ') files, nothing else"
else
    bad "files, < is expected and > is there:"
    cat "$tmp/assets.diff"
fi

# The rest of the page is the list of pull requests that GitHub writes. Every
# other link is one that somebody added, in any of the ways to write a link.
sed "s|^|https://github.com/$REPO/releases/download/$tag/|" "$tmp/installers" > "$tmp/links"
jq -r .body "$tmp/release.json" |
    { grep -oiE '(\]\(|\]: *|href=|https?:|//|www\.)[^[:space:])>]*' || true; } |
    sed 's/^](//' |
    { grep -vxE "https://github\.com/$REPO/(pull/[0-9]+|compare/v[0-9.]+v[0-9.]+)" || true; } |
    sort > "$tmp/linked"
if diff "$tmp/links" "$tmp/linked" > "$tmp/links.diff"; then
    ok "the page links to every installer and nowhere else"
else
    bad "links on the page, < is expected and > is there:"
    cat "$tmp/links.diff"
fi

mkdir "$tmp/files"
gh release download "$tag" -R "$REPO" --dir "$tmp/files"

if command -v sha256sum > /dev/null; then sha256=(sha256sum); else sha256=(shasum -a 256); fi
if [ ! -f "$tmp/files/SHA256SUMS" ]; then
    bad "no SHA256SUMS to check against"
else
    sed 's/^[0-9a-f]* [ *]//' "$tmp/files/SHA256SUMS" | sort > "$tmp/summed"
    if ! diff "$tmp/files-built" "$tmp/summed" > "$tmp/summed.diff"; then
        bad "SHA256SUMS, < is expected and > is listed:"
        cat "$tmp/summed.diff"
    elif (cd "$tmp/files" && "${sha256[@]}" --strict -c SHA256SUMS) > "$tmp/sums" 2>&1; then
        ok "every file matches its line in SHA256SUMS"
    else
        bad "checksums:"
        grep -v ': OK$' "$tmp/sums" || true
    fi
fi

# What an installed copy checks before it takes an update, with the key of the
# published release: the one in this tag may be new. A .sig file is base64 around
# four lines: a comment, the signature of the file's BLAKE2 hash, a second comment
# that holds the version, and a signature of the first signature together with
# that comment. The key and the first signature have 10 bytes in front of them
# that name the kind and the key.
git show "$refs/published:$CONF" | jq -r .plugins.updater.pubkey |
    base64 -d | sed -n 2p | base64 -d > "$tmp/key"
# An Ed25519 public key as OpenSSL reads it: a fixed start and the 32 bytes.
{ printf '\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00'; tail -c 32 "$tmp/key"; } > "$tmp/key.der"
signed() { # $1: what was signed, $2: the 64-byte signature
    openssl pkeyutl -verify -pubin -keyform DER -inkey "$tmp/key.der" \
        -rawin -in "$1" -sigfile "$2" > /dev/null 2>&1
}
# One chain, because `set -e` is off inside an `if`.
accepted() { # $1: file name
    base64 -d < "$tmp/files/$1.sig" > "$tmp/sig" &&
        sed -n 2p "$tmp/sig" | base64 -d > "$tmp/first" &&
        sed -n 4p "$tmp/sig" | base64 -d > "$tmp/second" &&
        sed -n '3s/^trusted comment: //p' "$tmp/sig" | tr -d '\n' > "$tmp/comment" &&
        tail -c +11 "$tmp/first" > "$tmp/signature" &&
        cat "$tmp/signature" "$tmp/comment" > "$tmp/both" &&
        openssl dgst -blake2b512 -binary "$tmp/files/$1" > "$tmp/hash" &&
        signed "$tmp/hash" "$tmp/signature" &&
        signed "$tmp/both" "$tmp/second" &&
        grep -qxF "version:$version" <<< "$(tr '\t' '\n' < "$tmp/comment")"
}
platforms='{}'
while read -r platform name; do
    if accepted "$name"; then
        ok "installed copies accept $name as $version"
    else
        bad "installed copies would refuse $name as $version"
    fi
    platforms=$(jq --arg platform "$platform" --arg signature "$(cat "$tmp/files/$name.sig")" \
        --arg url "https://github.com/$REPO/releases/download/$tag/$name" \
        '.[$platform] = { signature: $signature, url: $url }' <<< "$platforms")
done <<END
windows-x86_64 $setup
darwin-aarch64 $app
linux-x86_64 $appimage
END

# latest.json is what every installed copy asks for. Its signatures have to be the
# ones checked above, and its notes the changelog section, which the update window
# shows. Without a section release.yml writes a general line, a difference here.
notes=$(git show "$commit:CHANGELOG.md" | awk -v v="$version" '
    index($0, "## [" v "] - ") == 1 { inside = 1; next }
    /^## \[/                        { inside = 0 }
    inside && (text || NF)          { text = 1; print }
')
jq -nS --arg version "$version" --arg notes "$notes" --argjson platforms "$platforms" \
    '{ version: $version, notes: ($notes | sub("^\\s+"; "") | sub("\\s+$"; "")),
       platforms: $platforms }' > "$tmp/latest"
if jq -S 'del(.pub_date)' "$tmp/files/latest.json" | diff "$tmp/latest" - > "$tmp/latest.diff"; then
    ok "latest.json offers $version with the changelog section and these files"
else
    bad "latest.json, < is expected and > is there:"
    cat "$tmp/latest.diff"
fi

# The updater refuses the whole file for a date it cannot read or for a byte order
# mark in front, which `jq` skips.
if [ "$(head -c 1 "$tmp/files/latest.json")" = "{" ] && jq -e '.pub_date |
    test("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")' \
    "$tmp/files/latest.json" > /dev/null; then
    ok "the updater can read latest.json"
else
    bad "the updater cannot read latest.json: its first byte or its pub_date"
fi

# The attestation is the one proof that does not come from the release page: it
# is signed by the workflow run. For the .msi, .dmg and .deb it is the only one.
# `gh` prints nothing without a terminal, so only the exit code counts.
attested=0
for file in "$tmp/files"/*; do
    name=$(basename "$file")
    if gh attestation verify "$file" --repo "$REPO" \
        --signer-workflow "$REPO/$WORKFLOW" --deny-self-hosted-runners \
        --source-ref "refs/tags/$tag" --source-digest "$commit" > "$tmp/attest" 2>&1; then
        attested=$((attested + 1))
    else
        bad "attestation of $name: $(tail -1 "$tmp/attest")"
    fi
done
if [ "$attested" = "$(wc -l < "$tmp/expected" | tr -d ' ')" ]; then
    ok "all $attested files were built by $WORKFLOW from that commit"
else
    bad "$attested files have a valid attestation"
fi

# Last, so that a build which started during the checks is seen. A tag that was
# made twice has two push runs, and the slower one would replace the files.
runs=$(gh run list -R "$REPO" --workflow release.yml --branch "$tag" --limit 100 \
    --json databaseId,event,status,conclusion,headSha \
    --jq '.[] | "\(.event) \(.databaseId) \(.status) \(.conclusion) \(.headSha)"')
run=$(awk '$1 == "push" { print; exit }' <<< "$runs")
if [[ "$run" == *" completed success $commit" ]]; then
    ok "build run $(cut -d ' ' -f 2 <<< "$run") succeeded on that commit"
else
    bad "build run: ${run:-none found}"
fi
going=$(awk 'NF && $3 != "completed" { print $2 }' <<< "$runs")
if [ -z "$going" ]; then
    ok "no build is going for this tag"
else
    bad "still building for this tag: run ${going//$'\n'/, }"
fi

# No pull request waits for the macOS tests, and GitHub often has no machine for
# them: v0.37.1 went out without a result. A commit can have several, from a
# push and from the weekly run. One has to have passed and none may have failed.
macos=$(gh api -X GET "repos/$REPO/commits/$commit/check-runs" \
    -f check_name='Rust workspace (macos-latest)' -F per_page=100 \
    --jq '.check_runs[] | select(.app.slug == "github-actions") | "\(.status) \(.conclusion)"')
if grep -qE '^completed (failure|timed_out)$' <<< "$macos"; then
    bad "the macOS tests failed on that commit"
elif grep -qx 'completed success' <<< "$macos"; then
    ok "the macOS tests passed on that commit"
else
    bad "no macOS test result on that commit yet: ${macos:-never started}"
fi

if [ "$failed" = 0 ]; then echo "verify-draft OK: $tag"; else echo "verify-draft FAILED: $tag"; fi
exit "$failed"
