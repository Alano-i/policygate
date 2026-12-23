#!/bin/sh
# Stage an empty tree for opt-out builds. Never execute the target binary here.
set -eu
mkdir -p /out
if [ "$INCLUDE_NEXTTRACE" = 0 ]; then exit 0; fi
test "$INCLUDE_NEXTTRACE" = 1

cd "$(mktemp -d)"
asset="nexttrace-tiny_linux_${TARGETARCH}"
awk -v name="$asset" '$2 == name { print }' /tmp/nexttrace-checksums.txt > pins
test -s pins
curl -fsSL --retry 3 "https://github.com/nxtrace/NTrace-core/releases/download/v${NEXTTRACE_VERSION}/${asset}" -o "$asset"
sha256sum --strict -c pins
install -D -m 0755 "$asset" /out/bin/nexttrace
install -D -m 0644 /usr/share/common-licenses/GPL-3 /out/share/licenses/nexttrace/LICENSE
