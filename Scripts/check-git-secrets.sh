#!/usr/bin/env bash
set -euo pipefail

REPOSITORY_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly REPOSITORY_ROOT
readonly GITLEAKS_COMMAND="${GITLEAKS_BIN:-gitleaks}"

fail() {
  printf 'error: %s\n' "$1" >&2
  exit 1
}

if [[ "$GITLEAKS_COMMAND" == */* ]]; then
  [[ -x "$GITLEAKS_COMMAND" ]] || fail "Gitleaks executable is unavailable: $GITLEAKS_COMMAND"
else
  command -v "$GITLEAKS_COMMAND" >/dev/null 2>&1 \
    || fail "Gitleaks is required; install version 8.30.1 or newer, or set GITLEAKS_BIN"
fi

git -C "$REPOSITORY_ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1 \
  || fail "complete history scanning requires a Git working tree"
[[ "$(git -C "$REPOSITORY_ROOT" rev-parse --is-shallow-repository)" == "false" ]] \
  || fail "complete history scanning requires a non-shallow checkout"

scan_root="$(mktemp -d)"
cleanup() {
  find "$scan_root" -depth -delete
}
trap cleanup EXIT INT TERM

while IFS= read -r -d '' file_path; do
  case "$file_path" in
    ""|/*|.|..|../*|*/../*|*/..)
      fail "unsafe repository path while staging secret scan"
      ;;
  esac
  source_path="$REPOSITORY_ROOT/$file_path"
  if [[ ! -e "$source_path" && ! -L "$source_path" ]]; then
    continue
  fi
  [[ -f "$source_path" && ! -L "$source_path" ]] \
    || fail "secret scan input is not a regular file: $file_path"
  mkdir -p "$scan_root/$(dirname "$file_path")"
  cp -p "$source_path" "$scan_root/$file_path"
done < <(git -C "$REPOSITORY_ROOT" ls-files --cached --others --exclude-standard -z)

"$GITLEAKS_COMMAND" dir \
  --no-banner \
  --no-color \
  --redact=100 \
  --exit-code 1 \
  "$scan_root"

"$GITLEAKS_COMMAND" git \
  --no-banner \
  --no-color \
  --redact=100 \
  --exit-code 1 \
  --log-opts=--all \
  "$REPOSITORY_ROOT"
