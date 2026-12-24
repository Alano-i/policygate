#!/bin/sh
# Run on the build platform. Never execute an unverified target binary.
set -eu
release="sing-box-${SINGBOX_VERSION}-linux-${TARGETARCH}"
checksums="${CHECKSUM_DIR:-/tmp}/singbox-checksums.txt"
# Prefer pinned musl builds. Unlisted releases from 1.14 also need musl.
pin() {
    awk -v file="$1" '$1 !~ /^#/ && $2 == file {print tolower($1)}' "$checksums"
}
expected="$(pin "${release}-musl.tar.gz")"
if [ -n "$expected" ]; then
    release="${release}-musl"
else
    expected="$(pin "${release}.tar.gz")"
    if [ -z "$expected" ] && printf '%s\n' "$SINGBOX_VERSION" | awk -F. '{exit !($1+0 > 1 || ($1+0 == 1 && $2+0 >= 14))}'; then
        release="${release}-musl"
    fi
fi
archive="${release}.tar.gz"
SINGBOX_SHA256="$(printf '%s' "${SINGBOX_SHA256:-}" | tr 'A-F' 'a-f')"
# Preserve the standalone/stack option for an unlisted release. An explicit
# checksum can never replace a repository pin.
if [ -z "$expected" ]; then
    expected="${SINGBOX_SHA256:-}"
elif [ "${SINGBOX_SHA256:-$expected}" != "$expected" ]; then
    echo "Checksum conflicts with pin for $archive" >&2
    exit 1
fi
if [ "${#expected}" != 64 ] || ! printf '%s' "$expected" | grep -Eq '^[0-9a-fA-F]{64}$'; then
    echo "Missing or invalid SHA256 for $archive" >&2
    exit 1
fi
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
if [ -n "${SINGBOX_ARCHIVE:-}" ]; then
    cp "$SINGBOX_ARCHIVE" release.tar.gz
else
    curl -q -fsSL --proto "=https" --retry 3 "https://github.com/SagerNet/sing-box/releases/download/v${SINGBOX_VERSION}/${archive}" -o release.tar.gz
fi
printf '%s  release.tar.gz\n' "$expected" | sha256sum -c -
tar -xzf release.tar.gz "$release/sing-box"
readelf -l "$release/sing-box" > headers
if grep -q INTERP headers; then
    echo "Expected a static binary in $archive" >&2
    exit 1
fi
install -m 0755 "$release/sing-box" "${SINGBOX_OUTPUT:-/out-sing-box}"
