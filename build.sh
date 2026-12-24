#!/usr/bin/env bash
# ARCANE cross-platform release builder.
#
# The default mode builds one target and embeds the already-exported frontend.
# `./build.sh --release` builds and packages all supported desktop/server targets.
#
# Environment variables:
#   ARCANE_TARGET_OS=linux             One target OS in single-target mode.
#   ARCANE_TARGET_ARCH=amd64           One target arch in single-target mode.
#   ARCANE_TARGETS=linux/amd64,...     Comma-separated targets for multi-target mode.
#   ARCANE_BUILD_VERSION=v0.3.3        Version embedded in the binary and archive name.
#   ARCANE_OUTPUT=/path/to/arcane       Explicit binary path in single-target mode.
#   ARCANE_OUTPUT_DIR=dist             Directory for default binary paths.
#   ARCANE_PACKAGE=1                   Create a zip archive for each target.
#   ARCANE_PACKAGE_DIR=dist            Directory for release archives.
#   ARCANE_COMPRESS=off                UPX mode: off, auto, or required.
#   ARCANE_UPX_ARGS="--best --lzma"    Arguments passed to UPX.
#   ARCANE_SKIP_FRONTEND=1             Reuse server/webui/dist (for CI artifact builds).
#   ARCANE_SKIP_NPM_CI=1               Skip npm ci while rebuilding the frontend.
#   ARCANE_GOSUMDB=sum.golang.org      Go checksum database.
set -euo pipefail

cd "$(cd "$(dirname "$0")" && pwd)"

info() { printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok() { printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn() { printf '\033[33m[!]\033[0m %s\n' "$*" >&2; }
die() { printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Usage:
  ./build.sh                         build for the current OS and architecture
  ./build.sh --target linux/amd64   build one specific target
  ./build.sh --release               build and package all supported targets

Options:
  --release              build Linux, macOS, and Windows amd64/arm64 targets and create zips
  --target OS/ARCH       set a single target, e.g. windows/amd64
  --upx                  force UPX compression of binaries (may hurt compatibility on some Linux systems)
  --no-compress          skip UPX; only use Go linker stripping and zip compression
  --help                 show help

The multi-target list can be overridden with ARCANE_TARGETS, e.g.:
  ARCANE_TARGETS=linux/amd64,windows/amd64 ./build.sh --release
EOF
}

RELEASE_TARGETS_DEFAULT="linux/amd64,linux/arm64,darwin/amd64,darwin/arm64,windows/amd64"
ARCANE_RELEASE="${ARCANE_RELEASE:-0}"
ARCANE_COMPRESS="${ARCANE_COMPRESS:-off}"
ARCANE_PACKAGE="${ARCANE_PACKAGE:-0}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --release)
      ARCANE_RELEASE=1
      ARCANE_PACKAGE=1
      shift
      ;;
    --target)
      [ "$#" -ge 2 ] || die "--target requires an OS/ARCH argument"
      target_arg="$2"
      case "$target_arg" in
        */*)
          ARCANE_TARGET_OS="${target_arg%%/*}"
          ARCANE_TARGET_ARCH="${target_arg##*/}"
          ARCANE_TARGETS="$target_arg"
          ;;
        *) die "target must be OS/ARCH, e.g. linux/amd64" ;;
      esac
      shift 2
      ;;
    --no-compress)
      ARCANE_COMPRESS=0
      shift
      ;;
    --upx)
      ARCANE_COMPRESS=required
      shift
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *) die "unknown argument: $1 (use --help to see usage)" ;;
  esac
done

command -v go >/dev/null 2>&1 || die "Go not found (the project requires Go 1.26 or later)"

ARCANE_GOSUMDB="${ARCANE_GOSUMDB:-sum.golang.org}"
if [ -z "${ARCANE_BUILD_VERSION:-}" ]; then
  if command -v git >/dev/null 2>&1 && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    ARCANE_BUILD_VERSION="$(git describe --tags --always --dirty)"
  else
    ARCANE_BUILD_VERSION="dev"
  fi
fi
# Release tags are commonly passed as v0.3.3; keep the binary version consistent.
ARCANE_BUILD_VERSION="${ARCANE_BUILD_VERSION#v}"
ARCANE_OUTPUT_DIR="${ARCANE_OUTPUT_DIR:-dist}"
ARCANE_PACKAGE_DIR="${ARCANE_PACKAGE_DIR:-$ARCANE_OUTPUT_DIR}"
ARCANE_UPX_ARGS="${ARCANE_UPX_ARGS:---best --lzma}"

if [ "${ARCANE_RELEASE}" = "1" ]; then
  ARCANE_TARGETS="${ARCANE_TARGETS:-$RELEASE_TARGETS_DEFAULT}"
else
  ARCANE_TARGET_OS="${ARCANE_TARGET_OS:-$(GOSUMDB="$ARCANE_GOSUMDB" go env GOOS)}"
  ARCANE_TARGET_ARCH="${ARCANE_TARGET_ARCH:-$(GOSUMDB="$ARCANE_GOSUMDB" go env GOARCH)}"
  ARCANE_TARGETS="${ARCANE_TARGETS:-${ARCANE_TARGET_OS}/${ARCANE_TARGET_ARCH}}"
fi

if [ "${ARCANE_SKIP_FRONTEND:-0}" = "1" ]; then
  [ -d server/webui/dist ] || die "ARCANE_SKIP_FRONTEND=1 but server/webui/dist does not exist"
else
  command -v npm >/dev/null 2>&1 || die "npm not found (the static frontend build requires Node.js/npm)"
  command -v rsync >/dev/null 2>&1 || die "rsync not found"
  info "Building static frontend assets"
  if [ "${ARCANE_SKIP_NPM_CI:-0}" != "1" ]; then
    (cd web && npm ci)
  fi
  (cd web && npm run build:static)
  info "Syncing frontend assets to server/webui/dist"
  mkdir -p server/webui/dist
  rsync -a --delete web/out/ server/webui/dist/
fi

compress_binary() {
  binary="$1"
  goos="$2"
  case "$ARCANE_COMPRESS" in
    0|off|false|none)
      info "Skipping UPX: $binary"
      return 0
      ;;
    auto|required|true|1) ;;
    *) die "ARCANE_COMPRESS must be off, auto, or required" ;;
  esac

  if ! command -v upx >/dev/null 2>&1; then
    if [ "$ARCANE_COMPRESS" = "required" ]; then
      die "ARCANE_COMPRESS=required but upx was not found"
    fi
    warn "upx not found, keeping the linker-compressed result: $binary"
    return 0
  fi

  before=$(wc -c < "$binary" | tr -d ' ')
  upx_args="$ARCANE_UPX_ARGS"
  [ "$goos" = "darwin" ] && upx_args="$upx_args --force-macos"
  # shellcheck disable=SC2086
  if ! upx $upx_args -- "$binary"; then
    if [ "$ARCANE_COMPRESS" = "required" ]; then
      die "UPX compression failed: $binary"
    fi
    warn "UPX does not support this target format, keeping the uncompressed binary: $binary"
    return 0
  fi
  after=$(wc -c < "$binary" | tr -d ' ')
  ok "UPX compression done: $binary (${before} -> ${after} bytes)"
}

package_binary() {
  binary="$1"
  goos="$2"
  goarch="$3"
  package_name="arcane-${ARCANE_BUILD_VERSION}-${goos}-${goarch}"
  package_root="${ARCANE_PACKAGE_DIR}/${package_name}"
  archive="${ARCANE_PACKAGE_DIR}/${package_name}.zip"

  command -v zip >/dev/null 2>&1 || die "packaging requires zip"
  rm -rf "$package_root" "$archive"
  mkdir -p "$package_root"
  cp "$binary" "$package_root/"
  # The supervisor start script is the official entry point: one-click update from the web page relies on it to restart the process after exit;
  # running the arcane binary directly means it never comes back up after an update. Only include the one for the target OS.
  if [ "$goos" = "windows" ]; then
    cp start.bat "$package_root/"
  else
    cp start.sh "$package_root/"
    chmod +x "$package_root/start.sh"
    cp reset-password.sh "$package_root/"
    chmod +x "$package_root/reset-password.sh"
  fi
  cp -R skills "$package_root/"
  cp config.example.json "$package_root/"
  if [ -f README.md ]; then cp README.md "$package_root/"; fi
  (cd "$ARCANE_PACKAGE_DIR" && zip -q -r -9 "$(basename "$archive")" "$(basename "$package_root")")
  rm -rf "$package_root"
  ok "Release archive: $archive"
}

build_target() {
  target="$1"
  case "$target" in
    */*) ;;
    *) die "invalid target: $target (must be OS/ARCH)" ;;
  esac
  goos="${target%%/*}"
  goarch="${target##*/}"
  case "$goos" in
    linux|darwin|windows) ;;
    *) die "unsupported OS: $goos (supported: linux, darwin, windows)" ;;
  esac

  binary_name="arcane"
  [ "$goos" = "windows" ] && binary_name="arcane.exe"
  if [ -n "${ARCANE_OUTPUT:-}" ] && [ "$ARCANE_RELEASE" != "1" ]; then
    output="$ARCANE_OUTPUT"
  else
    output="${ARCANE_OUTPUT_DIR}/arcane-${goos}-${goarch}/${binary_name}"
  fi
  mkdir -p "$(dirname "$output")"

  info "Building ${goos}/${goarch}, version ${ARCANE_BUILD_VERSION}"
  GOSUMDB="$ARCANE_GOSUMDB" \
  CGO_ENABLED=0 \
  GOOS="$goos" \
  GOARCH="$goarch" \
  go build \
    -tags embedui \
    -trimpath \
    -ldflags "-s -w -buildid= -X main.version=${ARCANE_BUILD_VERSION}" \
    -o "$output" \
    ./cmd/arcane

  compress_binary "$output" "$goos"
  if command -v file >/dev/null 2>&1; then file "$output"; fi
  if [ "$ARCANE_PACKAGE" = "1" ]; then package_binary "$output" "$goos" "$goarch"; fi
  ok "Build complete: $output"
}

write_checksums() {
  [ "$ARCANE_PACKAGE" = "1" ] || return 0
  checksum_file="$ARCANE_PACKAGE_DIR/SHA256SUMS"
  if command -v sha256sum >/dev/null 2>&1; then
    (cd "$ARCANE_PACKAGE_DIR" && for archive in *.zip; do sha256sum "$archive"; done > "$(basename "$checksum_file")")
  elif command -v shasum >/dev/null 2>&1; then
    (cd "$ARCANE_PACKAGE_DIR" && for archive in *.zip; do shasum -a 256 "$archive"; done > "$(basename "$checksum_file")")
  else
    warn "sha256sum or shasum not found, skipping SHA256SUMS"
    return 0
  fi
  ok "Checksum file: $checksum_file"
}

mkdir -p "$ARCANE_OUTPUT_DIR"
if [ "$ARCANE_PACKAGE" = "1" ]; then mkdir -p "$ARCANE_PACKAGE_DIR"; fi

old_ifs="$IFS"
IFS=','
read -r -a targets <<< "$ARCANE_TARGETS"
IFS="$old_ifs"
[ "${#targets[@]}" -gt 0 ] || die "ARCANE_TARGETS must not be empty"
for target in "${targets[@]}"; do
  target="${target//[[:space:]]/}"
  [ -n "$target" ] || continue
  build_target "$target"
done

if [ "$ARCANE_PACKAGE" = "1" ]; then
  write_checksums
  info "Release packages created in: $ARCANE_PACKAGE_DIR"
fi
