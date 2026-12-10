#!/usr/bin/env bash
# Build authman-ffi as a static library and generate the Swift bindings and
# AuthmanFFI.xcframework under apps/macos/Generated (ADR 0004).
set -euo pipefail

root="$(cd "$(dirname "$0")/../../.." && pwd)"
core="$root/core"
out="$root/apps/macos/Generated"
profile="${PROFILE:-release}"
# Match the app's deployment target (project.yml) so C code such as SQLite links cleanly.
export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-14.0}"

cd "$core"
cargo build -p authman-ffi --profile "$profile"
lib="$core/target/$profile/libauthman_ffi.a"
dylib="$core/target/$profile/libauthman_ffi.dylib"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cargo run -q -p authman-ffi --features bindgen --bin uniffi-bindgen -- \
  generate --library "$dylib" --language swift --out-dir "$work/bindings"

mkdir -p "$work/headers"
cp "$work/bindings/authman_ffiFFI.h" "$work/headers/"
cp "$work/bindings/authman_ffiFFI.modulemap" "$work/headers/module.modulemap"

rm -rf "$out"
mkdir -p "$out"
cp "$work/bindings/authman_ffi.swift" "$out/"
xcodebuild -create-xcframework -library "$lib" -headers "$work/headers" \
  -output "$out/AuthmanFFI.xcframework" >/dev/null
echo "generated $out"
