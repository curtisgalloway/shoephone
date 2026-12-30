#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Curtis Galloway
# SPDX-License-Identifier: Apache-2.0
#
# Check that third_party/webauthn-rs-core is the published crate plus the
# recorded patch and nothing else.
#
# The published .crate file is downloaded from static.crates.io, or taken from
# the file named by WEBAUTHN_RS_CORE_CRATE. Either way it must have the
# SHA-256 recorded in PATCH.md. Nothing in it is ever run.

set -euo pipefail
export LC_ALL=C

name=webauthn-rs-core
version=0.6.3
root=$(cd "$(dirname "$0")/.." && pwd)
copy=$root/third_party/$name
recorded=$root/third_party/$name.patch
# Ours, and no part of the published crate.
added=(PATCH.md LICENSE.md)

fail() {
    echo "check-vendored: $*" >&2
    exit 1
}

want=$(sed -n 's/^- SHA-256 of the \.crate file: `\([0-9a-f]\{64\}\)`$/\1/p' "$copy/PATCH.md")
[ -n "$want" ] || fail "PATCH.md records no SHA-256"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

crate=${WEBAUTHN_RS_CORE_CRATE:-}
if [ -z "$crate" ]; then
    crate=$tmp/$name-$version.crate
    curl --fail --silent --show-error --location --proto '=https' \
        --output "$crate" \
        "https://static.crates.io/crates/$name/$name-$version.crate"
fi

if command -v sha256sum >/dev/null; then
    got=$(sha256sum < "$crate")
else
    got=$(shasum -a 256 < "$crate")
fi
got=${got%% *}
[ "$got" = "$want" ] || fail "the crate's SHA-256 is $got, PATCH.md records $want"

mkdir "$tmp/published"
tar -xzf "$crate" -C "$tmp/published"
published=$tmp/published/$name-$version

# A link or any other special file could stand in for a source file.
odd=$(cd "$copy" && find . ! -type f ! -type d)
[ -z "$odd" ] || fail "not regular files: $odd"

(cd "$published" && find . -type f | sed 's|^\./||' | sort) > "$tmp/published.files"
(cd "$copy" && find . -type f | sed 's|^\./||' | sort) > "$tmp/copy.all"
printf '%s\n' "${added[@]}" > "$tmp/added.files"
grep -v -x -F -f "$tmp/added.files" "$tmp/copy.all" > "$tmp/copy.files" || true
diff "$tmp/published.files" "$tmp/copy.files" >&2 ||
    fail "files added to or missing from the copy (< published, > copy)"

: > "$tmp/actual.patch"
while IFS= read -r file; do
    cmp -s "$published/$file" "$copy/$file" && continue
    status=0
    diff -U3 -L "a/$file" -L "b/$file" "$published/$file" "$copy/$file" \
        >> "$tmp/actual.patch" || status=$?
    [ "$status" -eq 1 ] || fail "cannot compare $file as text"
done < "$tmp/published.files"

# The recorded file may open with a note; the diff starts at its first header.
sed -n '/^--- a\//,$p' "$recorded" > "$tmp/recorded.patch"
diff "$tmp/recorded.patch" "$tmp/actual.patch" >&2 ||
    fail "the difference is not the recorded one (< recorded, > actual)"

# A copy that cargo no longer uses would compile and then fail at run time on
# WebAssembly. A crate taken from a registry has a `source` line in the lock.
awk -v want="name = \"$name\"" '
    $0 == want { inside = 1; found++; next }
    inside && /^$/ { inside = 0 }
    inside && /^source = / { registry = 1 }
    END { exit !(found == 1 && !registry) }
' "$root/Cargo.lock" || fail "Cargo.lock does not build $name from third_party/"

echo "check-vendored: $name $version matches the published crate plus the recorded patch"
