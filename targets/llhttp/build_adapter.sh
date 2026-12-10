#!/bin/bash
# Build the llhttp framer against the library that the OSS-Fuzz build.sh just
# produced ($SRC/llhttp/build/libllhttp.a). The OSS-Fuzz `compile` script sets
# sanitizer flags only for its own process, so they are rebuilt here to match
# the instrumentation of libllhttp.a.
# Usage: build_adapter.sh <output_dir>
set -euo pipefail
OUT_DIR="${1:?usage: build_adapter.sh <output_dir>}"
SRC_DIR="${SRC:-/src}/llhttp"
HERE="$(cd "$(dirname "$0")" && pwd)"
CC="${CC:-clang}"
FLAGS=(-O1 -g -fno-omit-frame-pointer -Wall -Wextra -fsanitize=fuzzer-no-link)
case "${SANITIZER:-address}" in
  address)   FLAGS+=(-fsanitize=address -fsanitize-address-use-after-scope) ;;
  undefined) FLAGS+=(-fsanitize=undefined) ;;
  memory)    FLAGS+=(-fsanitize=memory -fsanitize-memory-track-origins) ;;
  *) echo "build_adapter.sh: unsupported SANITIZER=${SANITIZER}" >&2; exit 1 ;;
esac
[ -f "$SRC_DIR/build/libllhttp.a" ] || {
  echo "build_adapter.sh: $SRC_DIR/build/libllhttp.a not found; run compile first" >&2
  exit 1
}
mkdir -p "$OUT_DIR"
"$CC" "${FLAGS[@]}" -I"$SRC_DIR/build" "$HERE/framer.c" "$SRC_DIR/build/libllhttp.a" \
  -o "$OUT_DIR/framer"
git -c safe.directory='*' -C "$SRC_DIR" rev-parse HEAD > "$OUT_DIR/target_commit" 2>/dev/null \
  || echo unknown > "$OUT_DIR/target_commit"
