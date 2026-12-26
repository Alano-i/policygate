#!/usr/bin/env bash
# Build from the same sources, version pins and frontend as the container targets.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
out=${OUT_DIR:-"$root/dist"}
arch=${TARGETARCH:-$(go env GOARCH)}
version=${VERSION:?set VERSION to the release tag}
version=${version#v}
[[ $arch == amd64 || $arch == arm64 ]] || { echo "Unsupported TARGETARCH=$arch" >&2; exit 1; }
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || { echo "Invalid VERSION" >&2; exit 1; }
mkdir -p "$out"
out=$(cd "$out" && pwd)
cd "$root"
commit=${COMMIT:-$(git rev-parse HEAD)}
built=${BUILD_TIME:-$(date -u +%FT%TZ)}
pkg=$(mktemp -d)
trap 'rm -rf "$pkg"' EXIT
mkdir -p "$pkg"/{bin,frontend,libexec,etc,checksums,scripts,systemd}
if [[ -z ${FRONTEND_DIST:-} ]]; then
    (cd frontend && npm ci --no-audit --no-fund && npm run build)
    FRONTEND_DIST=frontend/dist
fi
test -s "$FRONTEND_DIST/index.html"
cp -R "$FRONTEND_DIST" "$pkg/frontend/dist"
(cd gateway && CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath \
    -ldflags="-s -w -X main.version=$version -X main.commit=$commit -X main.buildTime=$built" \
    -o "$pkg/bin/policygate" ./cmd/policygate)
install -m 755 gateway/scripts/{policygate-dataplane,fetch-singbox,fetch-nexttrace}.sh "$pkg/libexec/"
install -m 755 scripts/policygate-systemd.sh scripts/policygate-updater.sh "$pkg/scripts/"
cp gateway/bootstrap-config.json scripts/systemd/policygate.env.example "$pkg/etc/"
cp scripts/systemd/*.service scripts/systemd/*.path "$pkg/systemd/"
cp gateway/{singbox,nexttrace}-checksums.txt "$pkg/checksums/"
for dep in SINGBOX_VERSION NEXTTRACE_VERSION; do
    pin=$(awk -v key="$dep" '$1=="ARG" && index($2,key"=")==1 {print $2}' Dockerfile | sort -u)
    [[ $pin =~ ^[A-Z_]+=[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Check Dockerfile $dep pins" >&2; exit 1; }
    echo "$pin" >> "$pkg/checksums/versions"
done
cp LICENSE "$pkg/"
export COPYFILE_DISABLE=1
name="policygate-v$version-linux-$arch.tar.gz"
tar --format=ustar -czf "$out/$name" -C "$pkg" bin frontend libexec etc checksums scripts systemd LICENSE
cd "$out"
if command -v sha256sum >/dev/null; then
    sha256sum policygate-v"$version"-linux-*.tar.gz > SHA256SUMS
else
    shasum -a 256 policygate-v"$version"-linux-*.tar.gz > SHA256SUMS
fi
cat SHA256SUMS
