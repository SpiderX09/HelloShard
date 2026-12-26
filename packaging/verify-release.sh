#!/bin/bash
# Check a published release from the outside, the way a user gets it:
#
#   packaging/verify-release.sh 2.28.3
#
# Run it from a clone that has the release's tag. Needs gh (signed in), git,
# dpkg-deb, apt-get, gpg and flatpak. Changes nothing on this computer: apt and
# Flatpak use folders of their own. RELEASE_WAIT is how many seconds to keep
# trying while GitHub still serves the previous version, 0 by default.
set -u
cd "$(dirname "$0")/.." || exit 2
version="${1:?which version?}"
version="${version#v}"
project="$PWD"
repo="SpiderX09/HelloShard"
key="$project/packaging/apt/helloshard-archive-keyring.asc"
until=$((SECONDS + ${RELEASE_WAIT:-0}))
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cd "$work" || exit 2

# Try until it works or the time is up. What it says counts only at the end.
keep_trying() {
    while ! "$@" >attempt.log 2>&1; do
        if [ "$SECONDS" -ge "$until" ]; then
            tail -n 20 attempt.log
            return 1
        fi
        sleep 20
    done
}

latest() {
    test "$(gh api "repos/$repo/releases/latest" --jq .tag_name)" = "v$version"
}

download() {
    rm -rf release && mkdir release
    gh release download "v$version" -R "$repo" -D release || return 1
    gh release view "v$version" -R "$repo" --json body --jq .body > notes.md || return 1
    deb="$work/release/helloshard-linux_${version}_all.deb"
    bundle="$work/release/helloshard-linux_${version}_x86_64.flatpak"
    test -s "$deb" && test -s "$bundle"
}

checksums() {
    local file
    for file in "$deb" "$bundle"; do
        grep -qF -- "\`$(basename "$file")\`: \`$(sha256sum "$file" | cut -d' ' -f1)\`" notes.md \
            || { echo "The release notes give another checksum for $file"; return 1; }
    done
}

same_deb() {
    mkdir tagged built published || return 1
    git -C "$project" archive "v$version" | tar x -C tagged || return 1
    (cd tagged && bash packaging/build-deb.sh) || return 1
    dpkg-deb -R tagged/dist/*.deb built || return 1
    dpkg-deb -R "$deb" published || return 1
    test "$(dpkg-deb -f "$deb" Version)" = "$version" && diff -r built published
}

same_flatpak() {
    export FLATPAK_USER_DIR="$work/flatpak"
    local code
    flatpak install --user --no-deps --no-related --noninteractive --bundle "$bundle" || return 1
    code="$(dirname "$(find "$FLATPAK_USER_DIR/app" -name learned.py | head -n 1)")"
    diff -r -x __pycache__ "$code" tagged/src/helloshard
}

# apt as an installed copy uses it: with only our key, and nothing else set up.
from_apt() {
    local root="$work/apt-$1" uri="$2" suite="$3" options
    rm -rf "$root"
    mkdir -p "$root"/{lists/partial,cache/archives/partial,sources,download} || return 1
    : > "$root/status"
    printf 'Types: deb\nURIs: %s\nSuites: %b\nSigned-By: %s\n' "$uri" "$suite" "$key" \
        > "$root/sources/helloshard.sources"
    options=(-o Dir::Etc::SourceList=/dev/null -o "Dir::Etc::SourceParts=$root/sources"
             -o "Dir::State::Lists=$root/lists" -o "Dir::Cache=$root/cache"
             -o "Dir::State::status=$root/status" -o APT::Sandbox::User=
             -o APT::Update::Error-Mode=any)
    apt-get "${options[@]}" update || return 1
    (cd "$root/download" && apt-get "${options[@]}" download "helloshard-linux=$version") \
        || return 1
    cmp "$root"/download/*.deb "$deb"
}

failed=0
check() {
    local name="$1"
    shift
    if "$@" >check.log 2>&1; then
        echo "PASS  $name"
    else
        echo "FAIL  $name"
        sed 's/^/      /' check.log | tail -n 20
        failed=1
    fi
}

echo "HelloShard $version"
check "It is the latest release" keep_trying latest
# Everything after this needs the files.
keep_trying download || { echo "FAIL  Its files cannot be downloaded"; exit 1; }
echo "PASS  Its files can be downloaded"
check "The checksums in the release notes are right" checksums
check "The deb equals one built from the tag" same_deb
check "The Flatpak contains the code of the tag" same_flatpak
check "apt gets this deb from the apt release" \
    keep_trying from_apt release "https://github.com/$repo/releases/download/apt/" ./
check "apt gets this deb from GitHub Pages" \
    keep_trying from_apt pages "https://spiderx09.github.io/HelloShard/apt/" 'stable\nComponents: main'
exit "$failed"
