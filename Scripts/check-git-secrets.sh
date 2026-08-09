#!/usr/bin/env bash
set -euo pipefail

readonly GITLEAKS_COMMAND="${GITLEAKS_BIN:-gitleaks}"
readonly GITLEAKS_MIN_VERSION="8.30.1"
repository_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

fail() {
  printf 'error: %s\n' "$1" >&2
  exit 1
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --repository-root)
      [[ $# -ge 2 ]] || fail "missing value for --repository-root"
      repository_root="$2"
      shift
      ;;
    *)
      fail "unknown option: $1"
      ;;
  esac
  shift
done

[[ -d "$repository_root" && ! -L "$repository_root" ]] \
  || fail "repository root is not a regular directory: $repository_root"
REPOSITORY_ROOT="$(cd "$repository_root" && pwd -P)"
readonly REPOSITORY_ROOT

if [[ "$GITLEAKS_COMMAND" == */* ]]; then
  [[ -x "$GITLEAKS_COMMAND" ]] || fail "Gitleaks executable is unavailable: $GITLEAKS_COMMAND"
else
  command -v "$GITLEAKS_COMMAND" >/dev/null 2>&1 \
    || fail "Gitleaks is required; install version 8.30.1 or newer, or set GITLEAKS_BIN"
fi

gitleaks_version="$("$GITLEAKS_COMMAND" version 2>/dev/null)" \
  || fail "unable to determine Gitleaks version"
if [[ ! "$gitleaks_version" =~ ^v?([0-9]+)\.([0-9]+)\.([0-9]+)$ ]]; then
  fail "unable to determine Gitleaks version"
fi
gitleaks_major=$((10#${BASH_REMATCH[1]}))
gitleaks_minor=$((10#${BASH_REMATCH[2]}))
gitleaks_patch=$((10#${BASH_REMATCH[3]}))
if ((
  gitleaks_major < 8
  || (gitleaks_major == 8 && gitleaks_minor < 30)
  || (gitleaks_major == 8 && gitleaks_minor == 30 && gitleaks_patch < 1)
)); then
  fail "Gitleaks $GITLEAKS_MIN_VERSION or newer is required; found $gitleaks_version"
fi

git -C "$REPOSITORY_ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1 \
  || fail "complete history scanning requires a Git working tree"
[[ "$(git -C "$REPOSITORY_ROOT" rev-parse --is-shallow-repository)" == "false" ]] \
  || fail "complete history scanning requires a non-shallow checkout"

temporary_root="$(mktemp -d)"
scan_root="$temporary_root/current-tree"
repository_paths="$temporary_root/repository-paths"
trusted_config="$temporary_root/gitleaks.toml"
trusted_ignore="$temporary_root/gitleaksignore"
mkdir "$scan_root"
printf '[extend]\nuseDefault = true\n' > "$trusted_config"
: > "$trusted_ignore"
cleanup() {
  find "$temporary_root" -depth -delete
}
trap cleanup EXIT INT TERM

git -C "$REPOSITORY_ROOT" ls-files --cached --others --exclude-standard -z \
  > "$repository_paths" \
  || fail "failed to enumerate repository files for secret scanning"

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
done < "$repository_paths"

"$GITLEAKS_COMMAND" dir \
  --config "$trusted_config" \
  --gitleaks-ignore-path "$trusted_ignore" \
  --ignore-gitleaks-allow \
  --no-banner \
  --no-color \
  --redact=100 \
  --exit-code 1 \
  "$scan_root"

"$GITLEAKS_COMMAND" git \
  --config "$trusted_config" \
  --gitleaks-ignore-path "$trusted_ignore" \
  --ignore-gitleaks-allow \
  --no-banner \
  --no-color \
  --redact=100 \
  --exit-code 1 \
  --log-opts=--all \
  "$REPOSITORY_ROOT"
