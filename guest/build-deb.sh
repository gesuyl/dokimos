#!/bin/sh
# Package the built supervisor + agent as a .deb for the golden VM's first-boot
# debs drop-in (~/.vphone/debs). Requires guest/build.sh to have run first.
#
#   ./guest/build.sh                 # binaries + this .deb
#   ./guest/build-deb.sh             # just the .deb
#   DOKIMOS_VERSION=0.2.0 ./guest/build-deb.sh
set -eu

here=$(cd "$(dirname "$0")" && pwd)
out="$here/build"
version=${DOKIMOS_VERSION:-0.1.0}
deb="$out/re.dokimos.guestd_${version}_iphoneos-arm64.deb"

for artifact in dokimos-guestd dokimos-agent.dylib; do
  [ -f "$out/$artifact" ] || { echo "missing $out/$artifact; run guest/build.sh first" >&2; exit 1; }
done
command -v python3 >/dev/null 2>&1 || { echo "python3 is required to assemble the .deb" >&2; exit 1; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# data.tar — rootless paths carry the /var/jb prefix (Procursus convention).
mkdir -p "$work/data/var/jb/usr/libexec" "$work/data/var/jb/usr/lib" \
         "$work/data/var/jb/Library/LaunchDaemons"
cp "$out/dokimos-guestd" "$work/data/var/jb/usr/libexec/dokimos-guestd"
cp "$out/dokimos-agent.dylib" "$work/data/var/jb/usr/lib/dokimos-agent.dylib"
cp "$here/launchd/re.dokimos.guestd.plist" \
   "$work/data/var/jb/Library/LaunchDaemons/re.dokimos.guestd.plist"
chmod 755 "$work/data/var/jb/usr/libexec/dokimos-guestd" \
          "$work/data/var/jb/usr/lib/dokimos-agent.dylib"
chmod 644 "$work/data/var/jb/Library/LaunchDaemons/re.dokimos.guestd.plist"

# control.tar
mkdir -p "$work/control"
sed "s/@VERSION@/$version/" "$here/deb/control" > "$work/control/control"
sed "s/@VERSION@/$version/" "$here/deb/postinst" > "$work/control/postinst"
chmod 755 "$work/control/postinst"

printf '2.0\n' > "$work/debian-binary"
# COPYFILE_DISABLE / --no-mac-metadata / --no-xattrs: keep macOS AppleDouble (._)
# entries and xattr headers out of the archive, or dpkg refuses the unpack.
COPYFILE_DISABLE=1 tar --uid 0 --gid 0 --no-mac-metadata --no-xattrs \
  -czf "$work/control.tar.gz" -C "$work/control" .
COPYFILE_DISABLE=1 tar --uid 0 --gid 0 --no-mac-metadata --no-xattrs \
  -czf "$work/data.tar.gz" -C "$work/data" .

# Assemble the ar archive in Python: macOS ships no dpkg-deb, and its `ar` will
# not pack non-object members (it emits a __.SYMDEF symbol table and drops them).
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
