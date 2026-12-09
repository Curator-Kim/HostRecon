#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

GO_BIN="${GO_BIN:-go}"
VERSION="$(sed -n 's/.*ToolVersion = "\([^"]*\)".*/\1/p' internal/model/model.go | head -1)"
if [[ -z "${VERSION}" ]]; then
  echo "cannot determine tool version" >&2
  exit 1
fi
mkdir -p dist

echo "== format check =="
unformatted="$(gofmt -l cmd internal tests)"
if [[ -n "${unformatted}" ]]; then
  echo "unformatted files:" >&2
  echo "${unformatted}" >&2
  exit 1
fi

echo "== vet =="
${GO_BIN} vet ./...

echo "== test =="
${GO_BIN} test ./... -count=1

BUILD_TIME="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
GO_VERSION="$(${GO_BIN} version)"
HOST="$(${GO_BIN} env GOOS)/$(${GO_BIN} env GOARCH)"

build_one() {
  local goos="$1" arch="$2" ext="$3"
  local out="dist/hostrecon-${goos}-${arch}${ext}"
  echo "== build ${goos}/${arch} =="
  CGO_ENABLED=0 GOOS="${goos}" GOARCH="${arch}" ${GO_BIN} build -trimpath -buildvcs=false -mod=vendor -o "${out}" ./cmd/hostrecon
}

build_one linux amd64 ""
build_one linux arm64 ""
build_one windows amd64 ".exe"
build_one windows arm64 ".exe"

chmod 0755 dist/hostrecon-linux-amd64 dist/hostrecon-linux-arm64

echo "== execute amd64 =="
AMD64_VERSION="$(dist/hostrecon-linux-amd64 --version)"
ARM64_EXEC="not executed: arm64 target requires an arm64 runtime or qemu"
if command -v qemu-aarch64-static >/dev/null 2>&1; then
  if ARM64_VERSION="$(qemu-aarch64-static dist/hostrecon-linux-arm64 --version 2>/dev/null)"; then
    ARM64_EXEC="verified via qemu-aarch64-static: ${ARM64_VERSION}"
  fi
elif command -v qemu-aarch64 >/dev/null 2>&1; then
  if ARM64_VERSION="$(qemu-aarch64 dist/hostrecon-linux-arm64 --version 2>/dev/null)"; then
    ARM64_EXEC="verified via qemu-aarch64: ${ARM64_VERSION}"
  fi
fi

(cd dist && sha256sum   hostrecon-linux-amd64   hostrecon-linux-arm64   hostrecon-windows-amd64.exe   hostrecon-windows-arm64.exe > SHA256SUMS)

AMD64_SHA="$(sha256sum dist/hostrecon-linux-amd64 | awk '{print $1}')"
ARM64_SHA="$(sha256sum dist/hostrecon-linux-arm64 | awk '{print $1}')"
WIN_AMD64_SHA="$(sha256sum dist/hostrecon-windows-amd64.exe | awk '{print $1}')"
WIN_ARM64_SHA="$(sha256sum dist/hostrecon-windows-arm64.exe | awk '{print $1}')"

cat > dist/build-info.txt <<INFO
HostRecon build record
version=${VERSION}
build_time_utc=${BUILD_TIME}
compiler=${GO_VERSION}
build_host=${HOST}
module=hostrecon
dependency=go.yaml.in/yaml/v3 v3.0.5 (vendored)
target=linux/amd64
artifact=dist/hostrecon-linux-amd64
sha256=${AMD64_SHA}
execution=verified: ${AMD64_VERSION}
target=linux/arm64
artifact=dist/hostrecon-linux-arm64
sha256=${ARM64_SHA}
execution=${ARM64_EXEC}
target=windows/amd64
artifact=dist/hostrecon-windows-amd64.exe
sha256=${WIN_AMD64_SHA}
execution=not executed: requires a Windows host or Wine
target=windows/arm64
artifact=dist/hostrecon-windows-arm64.exe
sha256=${WIN_ARM64_SHA}
execution=not executed: requires a Windows on ARM host
note=Cross-compilation success does not establish execution compatibility on arm64 or Windows hardware.
INFO

echo "== artifacts =="
ls -lh dist
cat dist/SHA256SUMS
cat dist/build-info.txt
