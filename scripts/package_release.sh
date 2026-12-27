#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

package=""
version=""
tag=""
commit=""
out_dir="dist"
dry_run=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --package)
      package="${2:-}"
      shift 2
      ;;
    --version)
      version="${2:-}"
      shift 2
      ;;
    --tag)
      tag="${2:-}"
      shift 2
      ;;
    --commit)
      commit="${2:-}"
      shift 2
      ;;
    --out)
      out_dir="${2:-}"
      shift 2
      ;;
    --dry-run)
      dry_run=1
      shift
      ;;
    *)
      echo "unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

shopt -s nullglob
package_manifests=(packages/rivulet-*/build.zig.zon)
if [[ -z "$package" && ${#package_manifests[@]} -eq 0 ]]; then
  echo "no packages discovered; package release packaging skipped."
  exit 0
fi
if [[ -z "$package" || -z "$version" ]]; then
  echo "usage: $0 --package <name> --version <0.x.y> [--tag <tag> --commit <sha>] [--out <dir>] [--dry-run]" >&2
  exit 2
fi
if [[ ! "$package" =~ ^rivulet-[a-z0-9]+(-[a-z0-9]+)*$ ]]; then
  echo "invalid package name: $package" >&2
  exit 2
fi
if [[ ! -d "packages/$package" ]]; then
  echo "package directory not found: packages/$package" >&2
  exit 2
fi
if [[ -z "$tag" ]]; then
  tag="${package}-v${version}"
  dry_run=1
fi
if [[ -z "$commit" ]]; then
  if [[ $dry_run -eq 0 ]]; then
    echo "--commit is required for a non-dry-run package build" >&2
    exit 2
  fi
  commit="local-dry-run"
fi
if [[ "$tag" != "${package}-v${version}" ]]; then
  echo "tag $tag does not match ${package}-v${version}" >&2
  exit 2
fi

archive_name="${package}-${version}.tar.gz"
archive_path="${out_dir}/${archive_name}"
checksums_path="${out_dir}/SHA256SUMS"
manifest_path="${out_dir}/release-manifest.json"
notes_path="${out_dir}/release-notes.md"
archive_entries=(
  build.zig
  build.zig.zon
  README.md
  CHANGELOG.md
  LICENSE-APACHE
  LICENSE-MIT
  NOTICE
  PROVENANCE.md
  src
  tests
)

for entry in "${archive_entries[@]}"; do
  if [[ ! -e "packages/$package/$entry" ]]; then
    echo "required package entry missing: packages/$package/$entry" >&2
    exit 1
  fi
done

zig run scripts/check_repository.zig -- \
  deny --release-package "$package"

mkdir -p "$out_dir"
archive_abs="$(cd "$out_dir" && pwd)/${archive_name}"
for path in "$archive_path" "$checksums_path" "$manifest_path" "$notes_path"; do
  if [[ -e "$path" ]]; then
    echo "refusing to overwrite existing release output: $path" >&2
    exit 1
  fi
done

if tar --version 2>/dev/null | grep -qi 'GNU tar'; then
  (
    cd "packages/$package"
    COPYFILE_DISABLE=1 tar \
      --sort=name \
      --mtime='UTC 1980-01-01' \
      --owner=0 \
      --group=0 \
      --numeric-owner \
      -czf "$archive_abs" \
      "${archive_entries[@]}"
  )
else
  (
    cd "packages/$package"
    COPYFILE_DISABLE=1 tar -czf "$archive_abs" "${archive_entries[@]}"
  )
fi

if command -v sha256sum >/dev/null 2>&1; then
  archive_sha256="$(sha256sum "$archive_path" | cut -d' ' -f1)"
else
  archive_sha256="$(shasum -a 256 "$archive_path" | cut -d' ' -f1)"
fi
if [[ ! "$archive_sha256" =~ ^[0-9a-f]{64}$ ]]; then
  echo "failed to compute SHA-256 for $archive_path" >&2
  exit 1
fi

tmp_dir="$(mktemp -d "${TMPDIR:-/tmp}/rivulet-release.XXXXXX")"
server_pid=""
cleanup() {
  if [[ -n "$server_pid" ]]; then
    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
  fi
  rm -rf "$tmp_dir"
}
trap cleanup EXIT

port_file="$tmp_dir/port"
python3 - "$out_dir" "$port_file" >"$tmp_dir/http.log" 2>&1 <<'PY' &
import functools
import http.server
import pathlib
import sys

directory = sys.argv[1]
port_file = pathlib.Path(sys.argv[2])

class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format, *args):
        return

handler = functools.partial(QuietHandler, directory=directory)
server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
port_file.write_text(str(server.server_address[1]), encoding="utf-8")
server.serve_forever()
PY
server_pid=$!

for _ in {1..100}; do
  if [[ -s "$port_file" ]]; then
    break
  fi
  sleep 0.1
done
if [[ ! -s "$port_file" ]]; then
  echo "local release archive server did not start" >&2
  exit 1
fi
port="$(cat "$port_file")"
archive_url="http://127.0.0.1:${port}/${archive_name}"

zig_hash="$(
  zig fetch --cache-dir "$tmp_dir/zig-local" "$archive_url" \
    2>"$tmp_dir/zig-fetch.err" | tr -d '\r\n'
)"
if [[ ! "$zig_hash" =~ ^[A-Za-z0-9._+-]{20,160}$ ]]; then
  echo "zig fetch did not return a valid package hash" >&2
  cat "$tmp_dir/zig-fetch.err" >&2
  exit 1
fi

package_suffix="${package#rivulet-}"
module_name="rivulet_${package_suffix//-/_}"
consumer_dir="$tmp_dir/consumer"
mkdir -p "$consumer_dir"
cat >"$consumer_dir/build.zig.zon" <<EOF
.{
    .name = .rivulet_release_smoke,
    .version = "0.0.0-dev",
    .fingerprint = 0x0fc38eb500000001,
    .minimum_zig_version = "0.17.1",
    .dependencies = .{
        .${module_name} = .{
            .url = "${archive_url}",
            .hash = "${zig_hash}",
        },
    },
    .paths = .{ "build.zig", "build.zig.zon", "smoke.zig" },
}
EOF
cat >"$consumer_dir/build.zig" <<EOF
const std = @import("std");

pub fn build(b: *std.Build) void {
    const dependency = b.dependency("${module_name}", .{});
    const package_module = dependency.module("${module_name}");
    const smoke_module = b.createModule(.{
        .root_source_file = b.path("smoke.zig"),
        .target = b.standardTargetOptions(.{}),
        .optimize = b.standardOptimizeOption(.{}),
        .imports = &.{
            .{ .name = "${module_name}", .module = package_module },
        },
    });
    const tests = b.addTest(.{ .root_module = smoke_module });
    const run_tests = b.addRunArtifact(tests);
    b.getInstallStep().dependOn(&run_tests.step);
}
EOF
cat >"$consumer_dir/smoke.zig" <<EOF
const package = @import("${module_name}");

test "published package imports through URL and fixed hash" {
    _ = package;
}
EOF

(
  cd "$consumer_dir"
  zig build
)

printf '%s  %s\n' "$archive_sha256" "$archive_name" >"$checksums_path"

python3 - "$notes_path" "packages/$package/CHANGELOG.md" "$version" <<'PY'
import pathlib
import sys

out_path = pathlib.Path(sys.argv[1])
changelog_path = pathlib.Path(sys.argv[2])
version = sys.argv[3]
lines = changelog_path.read_text(encoding="utf-8").splitlines()
section = []
inside = False
for line in lines:
    if line.startswith("## "):
        heading = line[3:].strip()
        if heading.startswith("["):
            close = heading.find("]")
            token = heading[1:close] if close > 0 else ""
        else:
            token = heading.split(maxsplit=1)[0] if heading else ""
        if token == version:
            inside = True
        elif inside:
            break
    if inside:
        section.append(line)
if not section:
    raise SystemExit(f"CHANGELOG.md lacks section for {version}")
out_path.write_text("\n".join(section) + "\n", encoding="utf-8")
PY

zig_version="$(zig version)"
dry_run_json="false"
if [[ $dry_run -eq 1 ]]; then
  dry_run_json="true"
fi
python3 - "$manifest_path" "$package" "$version" "$tag" "$commit" \
  "$archive_name" "$archive_sha256" "$zig_hash" "$zig_version" \
  "$dry_run_json" <<'PY'
import json
import pathlib
import sys

out_path = pathlib.Path(sys.argv[1])
manifest = {
    "schema_version": 1,
    "package": sys.argv[2],
    "version": sys.argv[3],
    "tag": sys.argv[4],
    "commit": sys.argv[5],
    "archive": sys.argv[6],
    "sha256": sys.argv[7],
    "zig_package_hash": sys.argv[8],
    "zig_version": sys.argv[9],
    "license": "Apache-2.0 OR MIT",
    "dry_run": sys.argv[10] == "true",
}
out_path.write_text(
    json.dumps(manifest, indent=2, sort_keys=True) + "\n",
    encoding="utf-8",
)
PY

echo "package archive prepared: $archive_path"
echo "SHA-256: $archive_sha256"
echo "Zig package hash: $zig_hash"
if [[ $dry_run -eq 1 ]]; then
  echo "dry-run package build complete; no release was created."
else
  echo "release package build complete; no release was uploaded by this script."
fi
