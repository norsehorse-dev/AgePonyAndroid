#!/bin/bash
# Builds the folder-archive test fixtures shared by AgePony Android and iOS (5.3.0).
#
# It makes one fixed tree, then archives it with whatever tar is on the machine:
#   macOS (bsdtar):  bsdtar-ustar.tar  bsdtar-pax.tar
#   GNU tar:         gnutar-ustar.tar  gnutar-pax.tar  gnutar-gnu.tar
# and writes tar-tree-manifest.txt, which lists every folder (D) and every file (F, with its
# SHA-256 and size) that a reader has to find.
#
# The ustar archives leave out the three folders whose paths only fit in a pax record
# (tree/p300, tree/leaf, tree/longdir): plain ustar cannot hold them.
#
# The outputs are committed. Run this again only to add a fixture, and copy the results into
# the iOS test folder too, so both apps test against the same bytes.
#
# Usage: tools/make-tar-fixtures.sh [output folder]
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="${1:-$HERE/../agepony-core/src/test/resources/fixtures/tar}"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

rep() {
    printf "%${2}s" "" | tr ' ' "$1"
}

FULL="$WORK/full/tree"
mkdir -p "$FULL"
printf 'hello folder\n' > "$FULL/a.txt"
: > "$FULL/empty.bin"
rep b 512 > "$FULL/block.bin"
rep c 513 > "$FULL/block1.bin"
mkdir -p "$FULL/dup/one" "$FULL/dup/two"
printf 'one\n' > "$FULL/dup/one/same.txt"
printf 'two\n' > "$FULL/dup/two/same.txt"
mkdir -p "$FULL/empty-dir" "$FULL/nested/empty-inner"
mkdir -p "$FULL/папка"
printf 'unicode\n' > "$FULL/папка/名前.txt"

# tree/p100/<90 bytes>: 100 bytes, the last path that fits the name field.
mkdir -p "$FULL/p100"
printf '100\n' > "$FULL/p100/$(rep x 86).txt"
# tree/p101/<91 bytes>: 101 bytes, the first that needs the prefix field.
mkdir -p "$FULL/p101"
printf '101\n' > "$FULL/p101/$(rep x 87).txt"
# 154-byte folder path + / + 100-byte name: 255 bytes, the longest prefix split.
mkdir -p "$FULL/p255/$(rep d 72)/$(rep d 71)"
printf '255\n' > "$FULL/p255/$(rep d 72)/$(rep d 71)/$(rep y 96).txt"
# 300 bytes with a 139-byte name: no split fits, pax only.
mkdir -p "$FULL/p300/$(rep e 150)"
printf '300\n' > "$FULL/p300/$(rep e 150)/$(rep f 135).txt"
# A short path whose name alone is 120 bytes: pax only.
mkdir -p "$FULL/leaf"
printf 'leaf\n' > "$FULL/leaf/$(rep n 116).txt"
# An empty folder whose own name is 120 bytes: a pax record for a folder.
mkdir -p "$FULL/longdir/$(rep g 120)"

# The same tree without the pax-only folders, for the ustar archives.
mkdir -p "$WORK/short"
cp -R "$WORK/full/tree" "$WORK/short/tree"
rm -rf "$WORK/short/tree/p300" "$WORK/short/tree/leaf" "$WORK/short/tree/longdir"

sha() {
    if command -v sha256sum > /dev/null 2>&1; then
        sha256sum "$1" | cut -d' ' -f1
    else
        shasum -a 256 "$1" | cut -d' ' -f1
    fi
}

MANIFEST="$OUT/tar-tree-manifest.txt"
: > "$MANIFEST"
(
    cd "$WORK/full"
    find tree -type d | LC_ALL=C sort | while IFS= read -r d; do
        printf 'D %s\n' "$d"
    done
    find tree -type f | LC_ALL=C sort | while IFS= read -r f; do
        printf 'F %s %s %s\n' "$(sha "$f")" "$(wc -c < "$f" | tr -d ' ')" "$f"
    done
) >> "$MANIFEST"

if tar --version 2>/dev/null | grep -qi bsdtar; then
    export COPYFILE_DISABLE=1
    tar --format ustar --no-mac-metadata --no-xattrs -cf "$OUT/bsdtar-ustar.tar" -C "$WORK/short" tree
    tar --format pax --no-mac-metadata --no-xattrs -cf "$OUT/bsdtar-pax.tar" -C "$WORK/full" tree
    echo "wrote bsdtar-ustar.tar bsdtar-pax.tar"
else
    tar --format=ustar -cf "$OUT/gnutar-ustar.tar" -C "$WORK/short" tree
    tar --format=pax -cf "$OUT/gnutar-pax.tar" -C "$WORK/full" tree
    tar --format=gnu -cf "$OUT/gnutar-gnu.tar" -C "$WORK/full" tree
    echo "wrote gnutar-ustar.tar gnutar-pax.tar gnutar-gnu.tar"
fi
echo "wrote tar-tree-manifest.txt"
