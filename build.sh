#!/usr/bin/env bash
# build.sh - reproducible release build for gretls.
#
# Reads VERSION, syncs version strings, runs vet+tests (unless --skip-tests),
# cross-compiles the Go core for linux/amd64 and linux/arm64, embeds both
# binaries (xz + base64) into greinstall.sh, records their SHA-256 in the
# script (PAYLOAD_SHA256_*), syncs greinstall-beta.sh, writes
# greinstall.sh.sha256 and verifies everything by re-extracting the payloads.
#
# Usage:
#   ./build.sh                 full build (vet + tests + embed + verify)
#   ./build.sh --skip-tests    build without running the test suite
#   ./build.sh --verify-only   only verify committed scripts/payloads/hashes
#   ./build.sh --set-version X write X to VERSION, then build
set -euo pipefail
cd "$(dirname "$0")"

SKIP_TESTS=0
VERIFY_ONLY=0
SET_VERSION=""
while [ $# -gt 0 ]; do
  case "$1" in
    --skip-tests) SKIP_TESTS=1 ;;
    --verify-only) VERIFY_ONLY=1 ;;
    --set-version) SET_VERSION="${2:?--set-version needs a version}"; shift ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

GO="${GO:-go}"
command -v "$GO" >/dev/null 2>&1 || GO="$HOME/workspace/tools/go/bin/go"
for c in xz base64 sha256sum awk sed; do
  command -v "$c" >/dev/null 2>&1 || { echo "missing required command: $c" >&2; exit 1; }
done

if [ -n "$SET_VERSION" ]; then
  printf '%s\n' "$SET_VERSION" > VERSION
fi
VERSION="$(tr -d '[:space:]' < VERSION)"
case "$VERSION" in
  [0-9]*.[0-9]*.[0-9]*) ;;
  *) echo "bad VERSION: $VERSION" >&2; exit 1 ;;
esac

script_var() { grep -m1 "^$1=" greinstall.sh | cut -d'"' -f2; }

extract_payload() { # extract_payload MARKER OUTFILE
  awk -v s="__GRETLS_PAYLOAD_$1__" -v e="__GRETLS_END_$1__" \
    '$0==s{f=1;next} $0==e{f=0} f' greinstall.sh | base64 -d | xz -dc > "$2"
}

verify() {
  local fail=0 marker expected actual tmp
  bash -n greinstall.sh || fail=1
  bash -n greinstall-beta.sh || fail=1
  cmp -s greinstall.sh greinstall-beta.sh || { echo "verify: greinstall-beta.sh differs from greinstall.sh" >&2; fail=1; }
  [ "$(script_var SCRIPT_VERSION)" = "$VERSION" ] || { echo "verify: SCRIPT_VERSION != VERSION ($VERSION)" >&2; fail=1; }
  [ "$(script_var CORE_VERSION)" = "$VERSION" ] || { echo "verify: CORE_VERSION != VERSION ($VERSION)" >&2; fail=1; }
  grep -q "version     = \"$VERSION\"" src/main.go || { echo "verify: src/main.go version != VERSION ($VERSION)" >&2; fail=1; }
  tmp="$(mktemp -d)"
  for marker in AMD64 ARM64; do
    expected="$(script_var "PAYLOAD_SHA256_$marker")"
    if [ -z "$expected" ]; then
      echo "verify: PAYLOAD_SHA256_$marker is empty" >&2; fail=1; continue
    fi
    if ! extract_payload "$marker" "$tmp/core-$marker" 2>/dev/null || [ ! -s "$tmp/core-$marker" ]; then
      echo "verify: payload $marker does not extract" >&2; fail=1; continue
    fi
    actual="$(sha256sum "$tmp/core-$marker" | awk '{print $1}')"
    [ "$actual" = "$expected" ] || { echo "verify: payload $marker sha256 mismatch" >&2; fail=1; }
  done
  rm -rf "$tmp"
  if [ -f greinstall.sh.sha256 ]; then
    expected="$(awk '{print $1}' greinstall.sh.sha256)"
    actual="$(sha256sum greinstall.sh | awk '{print $1}')"
    [ "$actual" = "$expected" ] || { echo "verify: greinstall.sh.sha256 mismatch" >&2; fail=1; }
  else
    echo "verify: greinstall.sh.sha256 missing" >&2; fail=1
  fi
  [ "$fail" = 0 ] && echo "verify: OK (version $VERSION, payloads and checksums match)"
  return "$fail"
}

if [ "$VERIFY_ONLY" = 1 ]; then
  verify
  exit $?
fi

command -v "$GO" >/dev/null 2>&1 || { echo "Go toolchain not found (set GO=/path/to/go)" >&2; exit 1; }
echo "building gretls $VERSION with $("$GO" version)"

# sync version strings
sed -i -E "s/^([[:space:]]*version[[:space:]]*=[[:space:]]*\")[^\"]*(\")/\1$VERSION\2/" src/main.go
sed -i -E "s/^SCRIPT_VERSION=\"[^\"]*\"/SCRIPT_VERSION=\"$VERSION\"/" greinstall.sh
sed -i -E "s/^CORE_VERSION=\"[^\"]*\"/CORE_VERSION=\"$VERSION\"/" greinstall.sh

if [ "$SKIP_TESTS" = 0 ]; then
  (cd src && "$GO" vet ./... && "$GO" test -count=1 -timeout 300s ./...)
else
  (cd src && "$GO" vet ./...)
fi

mkdir -p dist
for arch in amd64 arm64; do
  echo "compiling linux/$arch"
  (cd src && CGO_ENABLED=0 GOOS=linux GOARCH="$arch" "$GO" build -trimpath -buildvcs=false \
    -ldflags "-s -w" -o "../dist/gretls-linux-$arch" .)
  xz -9 -c "dist/gretls-linux-$arch" | base64 -w 76 > "dist/payload-$arch.b64"
done

# re-embed payloads between the markers
awk '
  /^__GRETLS_PAYLOAD_AMD64__$/ { print; while ((getline line < "dist/payload-amd64.b64") > 0) print line; skip=1; next }
  /^__GRETLS_END_AMD64__$/     { skip=0 }
  /^__GRETLS_PAYLOAD_ARM64__$/ { print; while ((getline line < "dist/payload-arm64.b64") > 0) print line; skip=1; next }
  /^__GRETLS_END_ARM64__$/     { skip=0 }
  !skip { print }
' greinstall.sh > greinstall.sh.new
mv greinstall.sh.new greinstall.sh

for arch in amd64 arm64; do
  marker="$(echo "$arch" | tr '[:lower:]' '[:upper:]')"
  hash="$(sha256sum "dist/gretls-linux-$arch" | awk '{print $1}')"
  sed -i -E "s/^PAYLOAD_SHA256_$marker=\"[^\"]*\"/PAYLOAD_SHA256_$marker=\"$hash\"/" greinstall.sh
  echo "payload $marker sha256 $hash"
done

chmod +x greinstall.sh
cp -f greinstall.sh greinstall-beta.sh
chmod +x greinstall-beta.sh
sha256sum greinstall.sh > greinstall.sh.sha256

verify
echo "build: OK - greinstall.sh + greinstall-beta.sh embed core $VERSION (amd64+arm64)"
