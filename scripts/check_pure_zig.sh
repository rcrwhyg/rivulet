#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

failed=0
scan_paths=(apps libs tests scripts build.zig)
native_paths=(apps libs tests scripts)

if [[ -d packages ]]; then
  scan_paths+=(packages)
  native_paths+=(packages)
fi

for pattern in '@cImport' 'linkLibC' 'linkSystemLibrary'; do
  if grep -RIn --include='*.zig' --include='*.zon' -E "$pattern" "${scan_paths[@]}"; then
    echo "forbidden pattern found: $pattern" >&2
    failed=1
  fi
done

while IFS= read -r file; do
  echo "forbidden native source file: $file" >&2
  failed=1
done < <(
  find "${native_paths[@]}" -type f \
    \( -name '*.c' -o -name '*.cpp' -o -name '*.cc' -o -name '*.cxx' \
    -o -name '*.h' -o -name '*.hpp' -o -name '*.S' -o -name '*.asm' \)
)

if [[ "$failed" -ne 0 ]]; then
  echo 'pure-Zig policy failed.' >&2
  exit 1
fi

echo 'pure-Zig policy passed.'
