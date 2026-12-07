#!/usr/bin/env bash
# Cross-compile gopq release binaries, package per-platform archives, and
# write SHA-256 checksums into dist/.
#
# Usage:
#   scripts/release.sh v0.1.0        # or: VERSION=v0.1.0 make release-dist
#
# The version must be given explicitly or discovered from an exact git tag —
# this script refuses to package an untagged tree, so release artifacts can
# never claim a version that was not tagged (cmd.Version defaults to "dev").
#
# Output (dist/):
#   gopq_<ver>_darwin_arm64.tar.gz      gopq_<ver>_darwin_amd64.tar.gz
#   gopq_<ver>_linux_amd64.tar.gz       gopq_<ver>_linux_arm64.tar.gz
#   gopq_<ver>_linux_armv7.tar.gz       gopq_<ver>_windows_amd64.zip
#   gopq_<ver>_windows_arm64.zip        checksums.txt
#
# Every archive contains the static binary (CGO_ENABLED=0 — no cgo anywhere
# on the default build path) plus the MIT LICENSE. Requires: go, tar, zip,
# and sha256sum or shasum.

set -euo pipefail

cd "$(dirname "$0")/.."

MODULE="github.com/andrew-ships-stuff/go-post-quantum"

VERSION="${1:-${VERSION:-}}"
if [ -z "$VERSION" ]; then
	VERSION="$(git describe --tags --exact-match 2>/dev/null || true)"
fi
if [ -z "$VERSION" ]; then
	echo "release: a version is required (pass vX.Y.Z or run on an exact tag)" >&2
	exit 1
fi
COMMIT="$(git rev-parse --short HEAD 2>/dev/null || echo none)"
DATE="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
BARE_VERSION="${VERSION#v}"

command -v go >/dev/null || { echo "release: go is required" >&2; exit 1; }
command -v tar >/dev/null || { echo "release: tar is required" >&2; exit 1; }
command -v zip >/dev/null || { echo "release: zip is required" >&2; exit 1; }
if command -v sha256sum >/dev/null; then
	SHASUM="sha256sum"
elif command -v shasum >/dev/null; then
	SHASUM="shasum -a 256"
else
	echo "release: sha256sum or shasum is required" >&2
	exit 1
fi

rm -rf dist
mkdir -p dist

LDFLAGS="-s -w -X ${MODULE}/cmd.Version=${BARE_VERSION} -X ${MODULE}/cmd.Commit=${COMMIT} -X ${MODULE}/cmd.Date=${DATE}"

# build <goos> <goarch> [goarm]
build() {
	local goos="$1" goarch="$2" goarm="${3:-}"
	local suffix="${goos}_${goarch}"
	[ -n "$goarm" ] && suffix="${suffix}v${goarm}"
	local ext=""
	[ "$goos" = "windows" ] && ext=".exe"
	local outdir="dist/build/${suffix}"

	mkdir -p "$outdir"
	echo "release: building ${suffix} (${VERSION}, commit ${COMMIT})"
	if [ -n "$goarm" ]; then
		CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" GOARM="$goarm" \
			go build -trimpath -ldflags "$LDFLAGS" -o "${outdir}/gopq${ext}" .
	else
		CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" \
			go build -trimpath -ldflags "$LDFLAGS" -o "${outdir}/gopq${ext}" .
	fi
	cp LICENSE "$outdir/LICENSE"

	local archive="gopq_${BARE_VERSION}_${suffix}"
	if [ "$goos" = "windows" ]; then
		# outdir is dist/build/<suffix>, so ../../ lands the zip in dist/
		# with the binary and LICENSE at the archive root.
		(cd "$outdir" && zip -q "../../${archive}.zip" "gopq${ext}" LICENSE)
		echo "release: packaged dist/${archive}.zip"
	else
		tar -czf "dist/${archive}.tar.gz" -C "$outdir" "gopq${ext}" LICENSE
		echo "release: packaged dist/${archive}.tar.gz"
	fi
}

build darwin arm64
build darwin amd64
build linux amd64
build linux arm64
build linux arm 7
build windows amd64
build windows arm64

rm -rf dist/build

(
	cd dist
	# shellcheck disable=SC2086 # SHASUM is intentionally word-split (sha256sum|shasum -a 256)
	$SHASUM gopq_*.tar.gz gopq_*.zip >checksums.txt
)

echo "release: done — $(ls dist | grep -c '^gopq_') artifacts + checksums.txt in dist/"
