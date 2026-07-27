#!/usr/bin/env bash
set -euo pipefail

readonly PRIVATE_MARKER_PATTERN='LicenseRef-Radish-''Proprietary|OpenAIReceipt''Secrets|ReceiptProxy''Configuration|RADISH_RECEIPT_PROXY_''TOKEN|OPENAI_API_''KEY|RadishOpen''AI|RadishNorm''alize|RadishProduct''Knowledge|services/receipt-''proxy'
readonly CYRILLIC_RANGE=$'\u0410-\u042f\u0430-\u044f\u0401\u0451'

root="${1:-.}"
scope_file="${2:-"$root/EXPORT_SCOPE.txt"}"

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
  return 0
}

command -v rg >/dev/null 2>&1 || fail "rg is required for content verification"
[[ -d "$root" && ! -L "$root" ]] || fail "export root is not a regular directory: $root"
[[ -f "$scope_file" && ! -L "$scope_file" ]] || fail "missing regular export scope: $scope_file"

while IFS= read -r file_path; do
  is_safe_relative_path "$file_path" || fail "unsafe path in export scope: $file_path"
  candidate="$root/$file_path"
  [[ -f "$candidate" && ! -L "$candidate" ]] || fail "scope entry is not a regular file: $file_path"

  if rg --text -n "$PRIVATE_MARKER_PATTERN" -- "$candidate"; then
    fail "private, proprietary, or secret marker found in: $file_path"
  fi
  if rg --text -n "[$CYRILLIC_RANGE]" -- "$candidate"; then
    fail "Cyrillic text found in: $file_path"
  fi
done < "$scope_file"
