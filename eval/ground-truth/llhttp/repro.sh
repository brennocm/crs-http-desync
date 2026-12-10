#!/bin/bash
# Rebuild llhttp at the parent of each fix commit ("vuln") and at the fix
# commit ("fixed"), run the framer on the trigger stream, and write
# results.json. The control stream must frame identically everywhere.
#
# Usage: IMAGE=<llhttp builder image> repro.sh <llhttp git clone> [out_dir]
#   IMAGE: an image with the OSS-Fuzz llhttp toolchain (clang + node), e.g.
#   the one built by `python3 infra/helper.py build_image llhttp` in oss-fuzz,
#   or the builder image OSS-CRS made in build-target.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$HERE/../../.." && pwd)"
LLHTTP="$(cd "${1:?usage: repro.sh <llhttp clone> [out_dir]}" && pwd)"
OUT="${2:-$HERE/out}"
: "${IMAGE:?set IMAGE to an llhttp OSS-Fuzz builder image}"
mkdir -p "$OUT/bin"
# Cached binaries are reused only if they were built from the same adapter.
STAMP="$(cat "$REPO_ROOT/targets/llhttp/framer.c" "$REPO_ROOT/targets/llhttp/build_adapter.sh" | sha256sum | cut -c1-16)"
WORK="$(mktemp -d)"
cleanup() {
  local w
  for w in "$WORK"/*/; do
    [ -d "$w" ] && git -C "$LLHTTP" worktree remove --force "$w" 2>/dev/null || true
  done
  rm -rf "$WORK"
  git -C "$LLHTTP" worktree prune
}
trap cleanup EXIT

build() { # <commit> <name>
  local commit="$1" name="$2"
  # The cache key is the adapter stamp plus the commit: "head" moves with the clone.
  if [ -x "$OUT/bin/framer-$name" ] && [ "$(cat "$OUT/bin/framer-$name.stamp" 2>/dev/null)" = "$STAMP" ] \
    && [ "$(cat "$OUT/bin/framer-$name.commit" 2>/dev/null)" = "$commit" ]; then
    return 0
  fi
  rm -f "$OUT/bin/framer-$name" "$OUT/bin/framer-$name".*
  git -C "$LLHTTP" worktree add -q --detach "$WORK/$name" "$commit"
  # Source is mounted read-only and copied, so the container never writes
  # root-owned files into the host checkout.
  docker run --rm --network bridge \
    -v "$WORK/$name:/in:ro" -v "$REPO_ROOT/targets/llhttp:/adapter:ro" \
    -v "$OUT/bin:/gtbin" -e SANITIZER=address -e HOST_UID="$(id -u)" \
    -e HOST_GID="$(id -g)" -e NAME="$name" -e COMMIT="$commit" \
    --entrypoint bash "$IMAGE" -c '
      set -e; rm -rf /src/llhttp; cp -a /in /src/llhttp; cd /src/llhttp
      npm ci >/tmp/b.log 2>&1 && make build/libllhttp.a >>/tmp/b.log 2>&1 \
        || { tail -20 /tmp/b.log; exit 1; }
      SRC=/src /adapter/build_adapter.sh /tmp/a
      cp /tmp/a/framer "/gtbin/framer-$NAME"; echo "$COMMIT" > "/gtbin/framer-$NAME.commit"
      chown "$HOST_UID:$HOST_GID" /gtbin/framer-"$NAME"*'
  echo "$STAMP" > "$OUT/bin/framer-$name.stamp"
}

# id | cve | fix commit | stream
CASES=(
  "GT-LLHTTP-01|CVE-2022-32214|4b9b57d|cve-2022-32214.bin"
  "GT-LLHTTP-02|CVE-2022-32213|4b9b57d|cve-2022-32213.bin"
  "GT-LLHTTP-03|CVE-2023-30589|7e18596|cve-2023-30589.bin"
  "GT-LLHTTP-04|CVE-2024-27982|8f45024|cve-2024-27982.bin"
)
HEAD_COMMIT="$(git -C "$LLHTTP" rev-parse --short HEAD)"
build "$HEAD_COMMIT" head
for c in "${CASES[@]}"; do
  IFS='|' read -r _ _ fix _ <<<"$c"
  build "$(git -C "$LLHTTP" rev-parse --short "$fix^")" "vuln-$fix"
  build "$fix" "fixed-$fix"
done

{
  for c in "${CASES[@]}"; do
    IFS='|' read -r id cve fix stream <<<"$c"
    for v in "vuln-$fix" "fixed-$fix" head; do
      printf '%s\t%s\t%s\t%s\t%s\t' "$id" "$cve" "$v" "$(cat "$OUT/bin/framer-$v.commit")" "$stream"
      "$OUT/bin/framer-$v" "$HERE/streams/$stream"
    done
  done
  for v in head $(for c in "${CASES[@]}"; do IFS='|' read -r _ _ fix _ <<<"$c"; echo "vuln-$fix"; done | sort -u); do
    printf 'CONTROL\t-\t%s\t%s\tcontrol.bin\t' "$v" "$(cat "$OUT/bin/framer-$v.commit")"
    "$OUT/bin/framer-$v" "$HERE/streams/control.bin"
  done
} > "$OUT/raw.tsv"
python3 -I "$HERE/summarize.py" "$OUT/raw.tsv" > "$OUT/results.json"
python3 -I "$HERE/summarize.py" --table "$OUT/raw.tsv"
