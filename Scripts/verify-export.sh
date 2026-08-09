#!/usr/bin/env bash
set -euo pipefail

REPOSITORY_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly REPOSITORY_ROOT
allow_development_export=0
skip_tests=0
skip_format=0

fail() {
  printf 'error: %s\n' "$1" >&2
  exit 1
}

is_safe_relative_path() {
  local path="$1"
  case "$path" in
    ""|/*|.|..|../*|*/../*|*/..)
      return 1
      ;;
  esac
  [[ "$path" =~ ^[A-Za-z0-9._/-]+$ ]]
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --allow-development-export)
      allow_development_export=1
      ;;
    --skip-tests)
      skip_tests=1
      ;;
    --skip-format)
      skip_format=1
      ;;
    *)
      fail "unknown option: $1"
      ;;
  esac
  shift
done

cd "$REPOSITORY_ROOT"

if [[ -z "${DEVELOPER_DIR:-}" && -d /Applications/Xcode.app/Contents/Developer ]]; then
  export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
fi

for required_file in \
  .radish-core-export \
  EXPORT_MANIFEST.sha256 \
  EXPORT_SCOPE.txt \
  SOURCE_REVISION \
  SOURCE_TREE_STATE \
  VERSION; do
  [[ -f "$required_file" && ! -L "$required_file" ]] || fail "missing regular file: $required_file"
done

grep -qx 'radish-core-export:v1' .radish-core-export || fail "invalid export marker"
if [[ "$(wc -c < SOURCE_REVISION)" -ne 41 || "$(wc -l < SOURCE_REVISION)" -ne 1 ]] \
  || ! grep -qxE '[0-9a-f]{40}' SOURCE_REVISION; then
  fail "SOURCE_REVISION is not exactly one full Git commit"
fi
grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' VERSION || fail "VERSION is not semantic"

source_tree_state="$(tr -d '\r\n' < SOURCE_TREE_STATE)"
if [[ "$source_tree_state" != "clean" ]]; then
  [[ "$allow_development_export" == "1" && "$source_tree_state" == "dirty" ]] \
    || fail "publishable exports must record a clean source tree"
fi

if ! symlink_path="$(find . \
  \( -path './.build' -o -path './.swiftpm' \) -type d -prune -o \
  -type l -print -quit)"; then
  fail "failed to inspect symbolic links"
fi
[[ -z "$symlink_path" ]] \
  || fail "symbolic links are not allowed outside generated SwiftPM state"

verification_tmp="$(mktemp -d)"
cleanup() {
  find "$verification_tmp" -depth -delete
}
trap cleanup EXIT INT TERM

actual_scope="$verification_tmp/actual-scope"
if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  git ls-files | LC_ALL=C sort > "$actual_scope"
else
  find . -type f \
    ! -path './.build/*' \
    ! -path './.swiftpm/*' \
    -print | sed 's#^./##' | LC_ALL=C sort > "$actual_scope"
fi
diff -u EXPORT_SCOPE.txt "$actual_scope" || fail "repository files differ from the approved export scope"

expected_manifest_paths="$verification_tmp/expected-manifest-paths"
actual_manifest_paths="$verification_tmp/actual-manifest-paths"
manifest_paths_unsorted="$verification_tmp/manifest-paths-unsorted"
sed '/^EXPORT_MANIFEST\.sha256$/d' EXPORT_SCOPE.txt > "$expected_manifest_paths"
: > "$manifest_paths_unsorted"

while IFS= read -r manifest_line || [[ -n "$manifest_line" ]]; do
  if [[ ! "$manifest_line" =~ ^[0-9a-f]{64}[[:space:]][[:space:]]([A-Za-z0-9._/-]+)$ ]]; then
    fail "malformed export manifest entry"
  fi
  manifest_path="${BASH_REMATCH[1]}"
  is_safe_relative_path "$manifest_path" \
    || fail "unsafe path in export manifest: $manifest_path"
  [[ "$manifest_path" != "EXPORT_MANIFEST.sha256" ]] \
    || fail "export manifest cannot hash itself"
  printf '%s\n' "$manifest_path" >> "$manifest_paths_unsorted"
done < EXPORT_MANIFEST.sha256

LC_ALL=C sort "$manifest_paths_unsorted" > "$actual_manifest_paths"
diff -u "$expected_manifest_paths" "$actual_manifest_paths" \
  || fail "export manifest paths differ from the approved export scope"

shasum -a 256 -c EXPORT_MANIFEST.sha256

bash Scripts/check-export-content.sh "$REPOSITORY_ROOT" "$REPOSITORY_ROOT/EXPORT_SCOPE.txt"

while IFS= read -r swift_file; do
  head -n 1 "$swift_file" | grep -qx '// SPDX-License-Identifier: Apache-2.0' \
    || fail "missing SPDX header: $swift_file"
done < <(find Sources Tests -type f -name '*.swift' | LC_ALL=C sort)

declared_version="$(sed -n 's/.*public static let version = "\([0-9][0-9.]*\)".*/\1/p' \
  Sources/RadishPrivacyKit/RadishPrivacyKit.swift)"
[[ "$declared_version" == "$(tr -d '\r\n' < VERSION)" ]] \
  || fail "VERSION does not match RadishPrivacyKit.version"

if [[ "$skip_format" != "1" ]]; then
  command -v xcrun >/dev/null 2>&1 || fail "xcrun is required for the format check"
  xcrun swift-format lint \
    --configuration .swift-format \
    --strict \
    --recursive \
    Sources Tests Package.swift
fi

if [[ "$skip_tests" != "1" ]]; then
  swift test
fi

printf 'Radish Core verification passed.\n'
