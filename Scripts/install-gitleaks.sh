#!/usr/bin/env bash
set -euo pipefail

readonly GITLEAKS_VERSION="8.30.1"
destination_directory="${1:-}"

fail() {
  printf 'error: %s\n' "$1" >&2
  exit 1
}

[[ -n "$destination_directory" ]] || fail "usage: Scripts/install-gitleaks.sh DESTINATION_DIRECTORY"
for command_name in awk curl grep install tar uname; do
  command -v "$command_name" >/dev/null 2>&1 || fail "required command not found: $command_name"
done

case "$(uname -s):$(uname -m)" in
  Darwin:arm64)
    platform="darwin_arm64"
    expected_sha256="b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5"
    ;;
  Darwin:x86_64)
    platform="darwin_x64"
    expected_sha256="dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709"
    ;;
  Linux:aarch64|Linux:arm64)
    platform="linux_arm64"
    expected_sha256="e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080"
    ;;
  Linux:x86_64)
    platform="linux_x64"
    expected_sha256="551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb"
    ;;
  *)
    fail "unsupported platform for pinned Gitleaks: $(uname -s) $(uname -m)"
    ;;
esac

[[ ! -L "$destination_directory" ]] || fail "destination directory must not be a symbolic link"
mkdir -p "$destination_directory"
[[ -d "$destination_directory" && ! -L "$destination_directory" ]] \
  || fail "destination is not a regular directory: $destination_directory"
[[ ! -L "$destination_directory/gitleaks" ]] \
  || fail "refusing to replace a symbolic-link destination"

temporary_directory="$(mktemp -d)"
cleanup() {
  find "$temporary_directory" -depth -delete
}
trap cleanup EXIT INT TERM

archive="$temporary_directory/gitleaks.tar.gz"
download_url="https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_${platform}.tar.gz"
curl --fail --location --proto '=https' --tlsv1.2 --silent --show-error \
  --output "$archive" \
  "$download_url"

if command -v shasum >/dev/null 2>&1; then
  actual_sha256="$(shasum -a 256 "$archive" | awk '{print $1}')"
elif command -v sha256sum >/dev/null 2>&1; then
  actual_sha256="$(sha256sum "$archive" | awk '{print $1}')"
else
  fail "shasum or sha256sum is required"
fi
[[ "$actual_sha256" == "$expected_sha256" ]] || fail "Gitleaks archive checksum mismatch"

tar -xzf "$archive" -C "$temporary_directory" gitleaks
[[ -f "$temporary_directory/gitleaks" && ! -L "$temporary_directory/gitleaks" ]] \
  || fail "Gitleaks archive did not contain a regular executable"
install -m 0755 "$temporary_directory/gitleaks" "$destination_directory/gitleaks"
"$destination_directory/gitleaks" version | grep -qx "$GITLEAKS_VERSION" \
  || fail "installed Gitleaks version mismatch"
