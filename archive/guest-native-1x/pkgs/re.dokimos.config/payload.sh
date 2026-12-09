#!/bin/sh
# Ship the guest-side preference merger used by postinst.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
guest=$(cd "$here/../.." && pwd)
data=$1

mkdir -p "$data/var/jb/usr/libexec"
cp "$guest/build/dokimos-pref" "$data/var/jb/usr/libexec/dokimos-pref"
chmod 755 "$data/var/jb/usr/libexec/dokimos-pref"
