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
grep -Eq '^[0-9a-f]{40}$' SOURCE_REVISION || fail "SOURCE_REVISION is not a full Git commit"
grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' VERSION || fail "VERSION is not semantic"

source_tree_state="$(tr -d '\r\n' < SOURCE_TREE_STATE)"
if [[ "$source_tree_state" != "clean" ]]; then
  [[ "$allow_development_export" == "1" && "$source_tree_state" == "dirty" ]] \
    || fail "publishable exports must record a clean source tree"
fi

if find . \
  \( -path './.build' -o -path './.swiftpm' \) -type d -prune -o \
  -type l -print -quit \
  | grep -q .; then
  fail "symbolic links are not allowed outside generated SwiftPM state"
fi

actual_scope="$(mktemp)"
trap 'unlink "$actual_scope"' EXIT INT TERM
if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  git ls-files | LC_ALL=C sort > "$actual_scope"
else
  find . -type f \
    ! -path './.build/*' \
    ! -path './.swiftpm/*' \
    -print | sed 's#^./##' | LC_ALL=C sort > "$actual_scope"
fi
diff -u EXPORT_SCOPE.txt "$actual_scope" || fail "repository files differ from the approved export scope"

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
  swift test --disable-sandbox
fi

printf 'Radish Core verification passed.\n'
