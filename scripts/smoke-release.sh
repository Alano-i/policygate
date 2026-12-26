#!/usr/bin/env bash
set -euo pipefail
cd "${OUT_DIR:-dist}"
case $(uname -m) in
    x86_64) arch=amd64 ;;
    aarch64) arch=arm64 ;;
    *) echo "Run on a native Linux release runner" >&2; exit 1 ;;
esac
[[ $(uname -s) == Linux && $arch == "$TARGETARCH" ]]
pkg="policygate-v${VERSION#v}-linux-$arch.tar.gz"
sha256sum --strict -c SHA256SUMS
grep -Fq "  $pkg" SHA256SUMS
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
tar -xzf "$pkg" -C "$dir"
cd "$dir"
for file in bin/policygate libexec/{policygate-dataplane,fetch-singbox,fetch-nexttrace}.sh scripts/{policygate-systemd,policygate-updater}.sh; do
    test -x "$file"
done
for file in frontend/dist/index.html etc/{bootstrap-config.json,policygate.env.example} \
    checksums/{versions,singbox-checksums.txt,nexttrace-checksums.txt} systemd/policygate-{panel,gateway,aio,updater}.service systemd/policygate-updater.path; do
    test -s "$file"
done
readelf -l bin/policygate > headers
if grep -q INTERP headers; then echo 'Expected static binary' >&2; exit 1; fi
bin/policygate --version | grep -F "policygate ${VERSION#v} (linux/$arch) role=aio commit=$COMMIT "
scripts/policygate-systemd.sh --help
