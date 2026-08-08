#!/usr/bin/env bash
set -euo pipefail

readonly SENSITIVE_PATTERN='LicenseRef-Radish-''Proprietary|OpenAIReceipt''Secrets|ReceiptProxy''Configuration|RADISH_RECEIPT_PROXY_''TOKEN|OPENAI_API_''KEY|RadishOpen''AI|RadishNorm''alize|RadishProduct''Knowledge|services/receipt-''proxy|-----BEGIN ([A-Z0-9 ]+ )?PRIVATE KEY-----|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk_live_[A-Za-z0-9]{16,}|sk-(proj-)?[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{30,}'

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

command -v grep >/dev/null 2>&1 || fail "grep is required for content verification"
[[ -d "$root" && ! -L "$root" ]] || fail "export root is not a regular directory: $root"
[[ -f "$scope_file" && ! -L "$scope_file" ]] || fail "missing regular export scope: $scope_file"

while IFS= read -r file_path; do
  is_safe_relative_path "$file_path" || fail "unsafe path in export scope: $file_path"
  candidate="$root/$file_path"
  [[ -f "$candidate" && ! -L "$candidate" ]] || fail "scope entry is not a regular file: $file_path"

  if grep -aEiq "$SENSITIVE_PATTERN" -- "$candidate"; then
    fail "private, proprietary, or secret marker found in: $file_path"
  else
    grep_status=$?
    [[ "$grep_status" == "1" ]] \
      || fail "content scanner failed for: $file_path"
  fi
done < "$scope_file"
