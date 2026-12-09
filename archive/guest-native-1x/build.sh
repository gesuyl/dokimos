#!/bin/sh
# Build the Dokimos guest supervisor + injected agent for arm64 iOS, and ad-hoc
# sign them (mandatory: dlopen rejects an unsigned dylib — spec §16-B2).
#
#   ./guest/build.sh            # -> guest/build/dokimos-guestd + dokimos-agent.dylib
#   DOKIMOS_MIN_IOS=16.0 ./guest/build.sh
set -eu

here=$(cd "$(dirname "$0")" && pwd)
out="$here/build"
min_ios=${DOKIMOS_MIN_IOS:-15.0}
sdk=$(xcrun --sdk iphoneos --show-sdk-path)

mkdir -p "$out"
flags="-isysroot $sdk -target arm64-apple-ios$min_ios -std=c++17 -O2 -Wall -Wextra"

# The injected agent: no Foundation, plain C, small and load-fast.
# shellcheck disable=SC2086
clang $flags -dynamiclib -o "$out/dokimos-agent.dylib" "$here/agent/agent.mm"

# The supervisor: ObjC++ / Foundation (JSON), libc++ (concurrency).
# shellcheck disable=SC2086
clang++ $flags -fobjc-arc -o "$out/dokimos-guestd" \
  "$here/supervisor/main.mm" "$here/supervisor/daemon.mm" \
  -framework Foundation -framework CoreFoundation

# The preference merger the config package's postinst uses (no guest defaults).
# shellcheck disable=SC2086
clang++ $flags -fobjc-arc -o "$out/dokimos-pref" "$here/tools/pref.mm" -framework Foundation

codesign --force --sign - "$out/dokimos-agent.dylib"
codesign --force --sign - "$out/dokimos-guestd"
codesign --force --sign - "$out/dokimos-pref"

echo "built:"
echo "  $out/dokimos-guestd"
echo "  $out/dokimos-agent.dylib"
echo "  $out/dokimos-pref"

# Package the golden-image debs (binaries are now present).
"$here/build-deb.sh" re.dokimos.guestd
"$here/build-deb.sh" re.dokimos.config
