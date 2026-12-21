#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
builder="${OCB:-$(go env GOPATH)/bin/builder}"
targets_dir="${BEACON_COLLECTOR_TARGETS_DIR:-/tmp/beacon-otelcol-targets}"

cd "$script_dir"

rm -rf "$targets_dir"
mkdir -p "$targets_dir" dist

# The collector's build info names the Beacon release, as `beacon version` does (the tag without
# its v): the beaconjson exporter writes it as endpoint.agent_version on every event. Taken from
# BEACON_COLLECTOR_VERSION, else the v* tag at HEAD; neither leaves builder.yaml's dev.
version="${BEACON_COLLECTOR_VERSION:-$(git describe --tags --exact-match --match 'v*' 2>/dev/null || true)}"
version="${version#v}"
config="builder.yaml"
if [ -n "$version" ]; then
  case "$version" in
    *[!0-9A-Za-z.+-]*)
      echo "collector version ${version} is not a release version" >&2
      exit 1
      ;;
  esac
  # Beside builder.yaml, so the relative paths in it (output_path, replaces) mean the same.
  config=".builder-release.yaml"
  trap 'rm -f "$config"' EXIT
  sed "s/^  version: dev\$/  version: ${version}/" builder.yaml > "$config"
  if ! grep -q "^  version: ${version}\$" "$config"; then
    echo "builder.yaml has no 'version: dev' line to set the collector version in" >&2
    exit 1
  fi
fi

while read -r goos goarch; do
  target="${goos}_${goarch}"
  echo "Building collector for ${goos}/${goarch}"
  rm -rf dist/beacon-otelcol
  GOOS="$goos" GOARCH="$goarch" CGO_ENABLED=0 "$builder" --config "$config"

  # Detected rather than assumed. The builder names its output from dist.name verbatim and does
  # not append .exe for windows, even though what it produces there is a PE binary -- an earlier
  # version of this script asserted the .exe name and failed the build immediately after a
  # successful compile. Both spellings are accepted so a future builder version that does append
  # it keeps working.
  produced="dist/beacon-otelcol/beacon-otelcol"
  if [ ! -f "$produced" ] && [ -f "${produced}.exe" ]; then
    produced="${produced}.exe"
  fi
  if [ ! -f "$produced" ]; then
    echo "collector build for ${goos}/${goarch} produced no binary at dist/beacon-otelcol/" >&2
    ls -la dist/beacon-otelcol/ >&2 || true
    exit 1
  fi

  # Staged with the extension the *target* needs, which is not the same question as what the
  # builder emitted: Windows requires .exe to execute the file, so the release artifact carries it
  # regardless of how it arrived.
  staged="beacon-otelcol"
  if [ "$goos" = "windows" ]; then
    staged="beacon-otelcol.exe"
  fi
  mkdir -p "$targets_dir/$target"
  cp "$produced" "$targets_dir/$target/$staged"
done <<'TARGETS'
darwin amd64
darwin arm64
linux amd64
linux arm64
windows amd64
TARGETS

rm -rf dist/beacon-otelcol
mkdir -p dist/beacon-otelcol
cp -R "$targets_dir"/. dist/beacon-otelcol/
