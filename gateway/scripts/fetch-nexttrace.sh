#!/bin/sh
# Stage an empty tree for opt-out builds. Never execute the target binary here.
set -eu
out=${NEXTTRACE_OUTPUT:-/out}
mkdir -p "$out"
if [ "$INCLUDE_NEXTTRACE" = 0 ]; then exit 0; fi
test "$INCLUDE_NEXTTRACE" = 1

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
asset="nexttrace-tiny_linux_${TARGETARCH}"
awk -v name="$asset" '$2 == name { print }' "${CHECKSUM_DIR:-/tmp}/nexttrace-checksums.txt" > pins
test -s pins
if [ -n "${NEXTTRACE_SOURCE:-}" ]; then
    cp "$NEXTTRACE_SOURCE" "$asset"
else
    curl -q -fsSL --proto "=https" --retry 3 "https://github.com/nxtrace/NTrace-core/releases/download/v${NEXTTRACE_VERSION}/${asset}" -o "$asset"
fi
sha256sum --strict -c pins
install -D -m 0755 "$asset" "$out/bin/nexttrace"
install -D -m 0644 /usr/share/common-licenses/GPL-3 "$out/share/licenses/nexttrace/LICENSE"
