#!/usr/bin/env bash
set -euo pipefail

version=${1:?Expected npm version}
checksum=${2:?Expected npm tarball SHA-512}
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ || ! "$checksum" =~ ^[0-9a-f]{128}$ ]]; then
  echo "Expected a stable npm version and a lowercase SHA-512 hash." >&2
  exit 1
fi

: "${GITHUB_PATH:?Expected a GitHub Actions path file}"
install_dir=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/crawlcheck-release-npm.XXXXXXXX")
archive="$install_dir/npm.tgz"
curl --fail --silent --show-error --location --proto '=https' --retry 2 \
  "https://registry.npmjs.org/npm/-/npm-$version.tgz" --output "$archive"
printf '%s  %s\n' "$checksum" "$archive" | sha512sum --check --status

# The npm distribution bundles its dependencies. Keep it isolated from the
# runner's global npm and expose the verified executable to subsequent steps.
tar -xzf "$archive" -C "$install_dir"
mkdir "$install_dir/bin"
ln -s ../package/bin/npm-cli.js "$install_dir/bin/npm"
test "$("$install_dir/bin/npm" --version)" = "$version"
printf '%s\n' "$install_dir/bin" >> "$GITHUB_PATH"
