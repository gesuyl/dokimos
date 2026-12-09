#!/bin/sh
# Populate the data tree ($1) with the built supervisor binaries + the plist.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
guest=$(cd "$here/../.." && pwd)
out="$guest/build"
data=$1

mkdir -p "$data/var/jb/usr/libexec" "$data/var/jb/usr/lib" "$data/var/jb/Library/LaunchDaemons"
cp "$out/dokimos-guestd" "$data/var/jb/usr/libexec/dokimos-guestd"
cp "$out/dokimos-agent.dylib" "$data/var/jb/usr/lib/dokimos-agent.dylib"
cp "$guest/launchd/re.dokimos.guestd.plist" \
   "$data/var/jb/Library/LaunchDaemons/re.dokimos.guestd.plist"
chmod 755 "$data/var/jb/usr/libexec/dokimos-guestd" "$data/var/jb/usr/lib/dokimos-agent.dylib"
chmod 644 "$data/var/jb/Library/LaunchDaemons/re.dokimos.guestd.plist"
