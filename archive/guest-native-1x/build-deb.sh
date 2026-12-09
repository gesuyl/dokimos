#!/bin/sh
# Build one golden-image package from guest/pkgs/<name>/.
#
#   ./guest/build.sh                 # binaries + every package
#   ./guest/build-deb.sh re.dokimos.config
#   DOKIMOS_VERSION=0.2.0 ./guest/build-deb.sh re.dokimos.guestd
#
# A package dir holds `control`, `postinst`, and optionally `files/` (a static
# tree copied to the rootless filesystem) and/or `payload.sh <data-dir>` (to
# stage build products). Assembled by hand in Python: macOS has no dpkg-deb and
# its `ar` drops non-object members; bsdtar must not emit AppleDouble/xattrs.
set -eu

pkg=${1:-}
[ -n "$pkg" ] || { echo "usage: build-deb.sh <package> (a dir under guest/pkgs/)" >&2; exit 2; }

here=$(cd "$(dirname "$0")" && pwd)
out="$here/build"
version=${DOKIMOS_VERSION:-0.1.0}
pkgdir="$here/pkgs/$pkg"
deb="$out/${pkg}_${version}_iphoneos-arm64.deb"

[ -d "$pkgdir" ] || { echo "no such package: $pkgdir" >&2; exit 1; }
[ -f "$pkgdir/control" ] || { echo "missing $pkgdir/control" >&2; exit 1; }
[ -f "$pkgdir/postinst" ] || { echo "missing $pkgdir/postinst" >&2; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo "python3 is required to assemble the .deb" >&2; exit 1; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/data" "$work/control"
[ -d "$pkgdir/files" ] && cp -R "$pkgdir/files/." "$work/data/"
[ -f "$pkgdir/payload.sh" ] && sh "$pkgdir/payload.sh" "$work/data"

sed "s/@VERSION@/$version/" "$pkgdir/control" > "$work/control/control"
sed "s/@VERSION@/$version/" "$pkgdir/postinst" > "$work/control/postinst"
chmod 755 "$work/control/postinst"

printf '2.0\n' > "$work/debian-binary"
COPYFILE_DISABLE=1 tar --uid 0 --gid 0 --no-mac-metadata --no-xattrs \
  -czf "$work/control.tar.gz" -C "$work/control" .
COPYFILE_DISABLE=1 tar --uid 0 --gid 0 --no-mac-metadata --no-xattrs \
  -czf "$work/data.tar.gz" -C "$work/data" .

python3 - "$deb" "$work/debian-binary" "$work/control.tar.gz" "$work/data.tar.gz" <<'PY'
import pathlib
import sys

out, *members = sys.argv[1:]
with open(out, "wb") as archive:
    archive.write(b"!<arch>\n")
    for name in members:
        path = pathlib.Path(name)
        data = path.read_bytes()
        header = f"{path.name:<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{len(data):<10}`\n"
        assert len(header) == 60, len(header)
        archive.write(header.encode("ascii"))
        archive.write(data)
        if len(data) % 2:
            archive.write(b"\n")
PY

echo "built: $deb"
