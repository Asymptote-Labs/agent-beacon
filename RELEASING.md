# Releasing agent-beacon

Homebrew releases are published by GoReleaser from `cli/beacon/.goreleaser.yaml`.
Prefer a CI-based release workflow triggered by an annotated version tag. Use a
local GoReleaser publish only as a fallback when CI release automation is not
available or the maintainer explicitly asks for a local release.

A pushed `v*` tag runs the whole release through `.github/workflows/release.yml`; its header and
per-job comments explain each job, the signing, the attestations and the apt repository's trust
checks. Read them before changing the release.

Every third-party action in `release.yml`, `release-extension.yml` and
`npm-publish-sdk.yml` is pinned to a full commit SHA with the version in a
trailing comment, because these jobs hold the signing secrets or, for the SDK,
the `id-token` npm's trusted publisher accepts. Bump them by SHA, never back to
a tag.

Required `release`-environment secrets: `HOMEBREW_TAP_TOKEN`,
`DEVELOPER_ID_APP_CERT_P12`, `DEVELOPER_ID_APP_CERT_PASSWORD`,
`DEVELOPER_ID_INSTALLER_CERT_P12`, `DEVELOPER_ID_INSTALLER_CERT_PASSWORD`,
`NOTARY_API_KEY_P8`, `NOTARY_API_KEY_ID`, `NOTARY_API_ISSUER`; plus Variables
`DEVELOPER_ID_APP_IDENTITY`, `DEVELOPER_ID_INSTALLER_IDENTITY`, `APPLE_TEAM_ID`.
The apt repository adds secrets `APT_GPG_PRIVATE_KEY` (armored, no passphrase; both keys during a rotation),
`APT_S3_ACCESS_KEY_ID`, `APT_S3_SECRET_ACCESS_KEY` and Variables `APT_S3_BUCKET`,
`APT_REPO_URL` (https), plus optional `APT_S3_ENDPOINT` (R2/GCS) and `APT_S3_REGION`.
Optional: `BEACON_LINUX_SIGNING_KEY` (ASCII-armored OpenPGP secret key) and
`BEACON_LINUX_SIGNING_KEY_PASSPHRASE`, which turn on Linux signing.

Linux signing is trusted only through the fingerprints, one per line, in
`cli/beacon/internal/endpoint/selfupdate/release-key.fingerprint`. The
self-updater embeds that file and the goreleaser before-hook stamps it into the
released `install.sh`, so pinning is a change to that file alone. It pins
`07BEA34ED6A411F4C066D98322F94195DCDC8F45` (Beacon Linux Release Signing, RSA 4096),
the key that has signed releases since v1.3.57 and the apt repository; that same key's
public half is `packaging/linux/apt/beacon-archive-keyring.asc`. `install.sh` and
`beacon endpoint update --apply` on Linux refuse a package unless a `checksums.txt`
signed by a pinned key lists it, so every release must be signed (a release without
`BEACON_LINUX_SIGNING_KEY` fails in the goreleaser job), and the installer refuses the
unsigned releases before v1.3.57. The fingerprint is published in
`docs/platforms/linux.mdx#release-signing`; change both together.
To rotate, add the new fingerprint in a release still signed by the old key. Then
sign `checksums.txt` with both keys and ship both in `beacon-release-key.gpg` (the
GoReleaser `signs` entry and the `finalize` step sign with one key today, so extend
both first; `gpgv` and
`validSigFrom` accept either pinned key), and keep the old fingerprint pinned until
the fleet has moved. A host that skipped the transition pins only the old key, cannot
verify a new-key-only release, and must reinstall.

Keep one-time Apple-side onboarding steps out of the repo and share them with
the release maintainer directly. Never use `pull_request_target` or build
untrusted PR code in the signing job.

Use the next semver tag requested by the maintainer, usually the next `v0.0.x`
tag unless they explicitly decide Beacon is ready for `v1.0.0`.

Before tagging:

```bash
git fetch --tags origin
git status -sb --untracked-files=all
git tag --sort=-v:refname | sed -n '1,8p'
git log --oneline <previous-tag>..HEAD
gh release view <new-tag> --json tagName,url,isDraft,isPrerelease 2>/dev/null || true
git ls-remote --tags origin "refs/tags/<new-tag>"
```

Run the release gates before publishing:

```bash
cd cli/beacon && go test ./...
cd ../beacon-hooks && go test ./...
cd ../../collector-builder/exporter/beaconjsonexporter && go test ./...
cd ../../../pkg/asymptoteobserve && go test ./...
cd ../../packages/asymptote-sdk-js && npm test && npm run check && npm run build && npm run pack:dry-run
cd ../..
sh packaging/macos/test-endpoint-scripts.sh
```

When building macOS `.pkg` artifacts, always include the Vector binary by
setting `BEACON_VECTOR_BIN` (or `VECTOR_BIN`) to the release Vector executable
before running `packaging/macos/build-pkg.sh` or
`packaging/macos/build-signed-notarized-pkg.sh`. The package should install
`/opt/beacon/bin/vector` so packaged Jamf/Fleet forwarder helpers work without a
separate Vector install.

The Linux `.deb`, `.rpm`, and release archives carry Vector too. Run
`sh packaging/linux/fetch-vector.sh` before GoReleaser: it downloads the static
(musl) build for both arches, checks it against the checksums pinned in `packaging/vector/` (never a file from the download host) and
for a program interpreter, and stages it under `cli/beacon/release-vector/`. The
GoReleaser before-hook fails without it. The packages install it as
`/opt/beacon/bin/vector`; the archives carry it as `beacon-vector`, which the
Homebrew formula installs on Linux. The version is pinned in that script at
0.56.0, the same as the macOS package. Vector 0.57 and 0.58 stop expanding the
`${VAR}` references the generated packs rely on, so bump it only together with
`packaging/linux/validate-vector-packs.sh` passing against the new version.

## Preferred CI Release

CI release automation should:

- Trigger only on pushed tags matching `v*`.
- Check out the tagged commit with full history (`fetch-depth: 0`) so GoReleaser
  can compute changelogs from the previous tag.
- Name that previous tag for GoReleaser (`GORELEASER_PREVIOUS_TAG`, the nearest
  `v*` tag before this one). Left to itself, GoReleaser takes the nearest tag of
  any kind, so an `ext-v*` or `sdk-js-v*` tag between two CLI releases cuts the
  changelog short; v1.3.47's started at `sdk-js-v0.2.0`.
- Build or restore the collector binaries expected by `.goreleaser.yaml` under
  `collector-builder/dist/beacon-otelcol/<goos>_<goarch>/beacon-otelcol`.
- Run `goreleaser check` before publishing.
- Run `goreleaser release --clean --parallelism 1` from `cli/beacon` because
  the release pre-hook writes target-specific `beacon-hooks` binaries to a
  shared embedded path.
- Provide `GITHUB_TOKEN` for the GitHub release and `HOMEBREW_TAP_TOKEN` with
  write access to `asymptote-labs/homebrew-tap`.

The normal deployment flow is:

```bash
git fetch --tags origin
git status -sb --untracked-files=all
git tag -a <tag> -m "<tag>"
git push origin <tag>
gh run list --workflow release.yml --limit 5
```

After the workflow succeeds, verify the GitHub release assets and the Homebrew
tap:

```bash
gh release view <tag> --json url,tagName,assets --jq '.tagName + " " + .url + " assets=" + (.assets | map(.name) | join(","))'
gh api repos/Asymptote-Labs/homebrew-tap/contents/Formula/beacon.rb --jq '.content' | base64 --decode | sed -n '1,70p'
gh api repos/Asymptote-Labs/homebrew-tap/commits/main --jq '.sha + " " + .commit.message'
```

Check Homebrew on Linux with a real install, since formula changes only take effect
once a release publishes them. It should print a Vector version:

```bash
docker run --rm --platform linux/amd64 homebrew/brew sh -c \
  'brew install asymptote-labs/tap/beacon && "$(brew --prefix)/bin/beacon-vector" --version'
```

The release should include the five GoReleaser CLI archives (four `.tar.gz` plus
`beacon_<version>_windows_amd64.zip`), `checksums.txt`, `threat-rules.tar.gz`, `install.sh` (the Linux one-line installer from `packaging/linux/install.sh`),
`BeaconEndpointAgent-<version>-arm64.pkg`, its `.sha256`, `update-manifest.json`,
and `BeaconEndpointAgent-<version>-x64.msi` with its `.sha256`. `checksums.txt` lists
the archives, the Linux packages, the `.pkg`, the `.msi` and `install.sh`, and each of those has a
build-provenance attestation. Once Linux signing is on, the release also carries
`checksums.txt.sig` and `beacon-release-key.{asc,gpg}`.

The MSI is unsigned, so `pkgutil`/`stapler`/`spctl` have no Windows counterpart to
run. Its `.sha256` is therefore the only integrity check it has, and the release
job proves the package works by installing it on a runner before attaching it —
verification by execution rather than by signature. Both change when Authenticode
signing is added. Verify the package before announcing the release:

```bash
tmpdir="$(mktemp -d)"
cd "$tmpdir"
gh release download <tag> --repo Asymptote-Labs/agent-beacon --pattern 'BeaconEndpointAgent-*-arm64.pkg*' --pattern update-manifest.json
shasum -a 256 -c BeaconEndpointAgent-*-arm64.pkg.sha256
gh attestation verify BeaconEndpointAgent-*-arm64.pkg --repo Asymptote-Labs/agent-beacon
pkgutil --check-signature BeaconEndpointAgent-*-arm64.pkg
xcrun stapler validate BeaconEndpointAgent-*-arm64.pkg
spctl --assess --type install -vv BeaconEndpointAgent-*-arm64.pkg
jq . update-manifest.json
```

For releases that include endpoint self-update changes, validate the manual apply
path from the prior installed package on an Apple Silicon Mac:

```bash
/opt/beacon/bin/beacon version
sudo /opt/beacon/bin/beacon endpoint update --apply
/opt/beacon/bin/beacon version
/opt/beacon/bin/beacon endpoint status --system
sudo tail -n 20 /var/log/beacon-agent/system.jsonl
```

If the workflow fails after the tag is pushed, do not create a second tag until
the failure is understood. Fix the release workflow or source issue, then rerun
the failed workflow for the same tag when possible. Delete and recreate a pushed
tag only with maintainer approval.

## Local Fallback Release

Do not publish locally from a dirty checkout unless the maintainer explicitly
wants those uncommitted changes in the release archive. If unrelated local
changes are present, create a temporary clean worktree at `HEAD` and copy the
prebuilt collector binaries into it before running GoReleaser:

```bash
rm -rf .tmp/release-<tag>
git worktree add .tmp/release-<tag> HEAD
mkdir -p .tmp/release-<tag>/collector-builder/dist/beacon-otelcol/{darwin_amd64,darwin_arm64,linux_amd64,linux_arm64}
cp collector-builder/dist/beacon-otelcol/darwin_amd64/beacon-otelcol .tmp/release-<tag>/collector-builder/dist/beacon-otelcol/darwin_amd64/beacon-otelcol
cp collector-builder/dist/beacon-otelcol/darwin_arm64/beacon-otelcol .tmp/release-<tag>/collector-builder/dist/beacon-otelcol/darwin_arm64/beacon-otelcol
cp collector-builder/dist/beacon-otelcol/linux_amd64/beacon-otelcol .tmp/release-<tag>/collector-builder/dist/beacon-otelcol/linux_amd64/beacon-otelcol
cp collector-builder/dist/beacon-otelcol/linux_arm64/beacon-otelcol .tmp/release-<tag>/collector-builder/dist/beacon-otelcol/linux_arm64/beacon-otelcol
sh packaging/linux/fetch-vector.sh "$PWD/.tmp/release-<tag>/cli/beacon/release-vector"
```

Tag and publish from the clean release checkout. Prefer explicitly exported
tokens; use `gh auth token` only as a local fallback:

```bash
git -C .tmp/release-<tag> tag -a <tag> -m "<tag>"
git -C .tmp/release-<tag> push origin <tag>
cd .tmp/release-<tag>/cli/beacon
goreleaser check
GITHUB_TOKEN="${GITHUB_TOKEN:-$(gh auth token)}" HOMEBREW_TAP_TOKEN="${HOMEBREW_TAP_TOKEN:-$(gh auth token)}" goreleaser release --clean --parallelism 1 $([ -n "${BEACON_LINUX_SIGNING_KEY_FPR:-}" ] || echo --skip=sign)
```

The `signs` entry signs `checksums.txt` with the key named by `BEACON_LINUX_SIGNING_KEY_FPR` (and `GNUPGHOME`
holding it, as `release.yml` sets up). The command above adds `--skip=sign` when the variable is unset, which
publishes an unsigned `checksums.txt`; once `release-key.fingerprint` pins a key, installers refuse that release,
so a pinned fallback release must export both. Run without either, the entry fails closed at the sign step (gpg
is asked for a key named `BEACON_LINUX_SIGNING_KEY_FPR-unset`, never a default key) before anything is published.
GoReleaser OSS has no `if`/`skip` on `signs`, so every snapshot invocation passes `--skip=sign` itself.

After GoReleaser succeeds, verify both the GitHub release and the Homebrew tap:

```bash
gh release view <tag> --json url,tagName,assets --jq '.tagName + " " + .url + " assets=" + (.assets | length | tostring)'
gh api repos/Asymptote-Labs/homebrew-tap/contents/Formula/beacon.rb --jq '.content' | base64 --decode | sed -n '1,70p'
gh api repos/Asymptote-Labs/homebrew-tap/commits/main --jq '.sha + " " + .commit.message'
```

Clean up the temporary worktree after verification:

```bash
git worktree remove --force .tmp/release-<tag>
```

## TypeScript SDK Release

Publish `@asymptote/sdk` from GitHub Actions instead of a local shell when
possible so npm provenance remains enabled.

Before tagging:

```bash
cd packages/asymptote-sdk-js
npm test
npm run check
npm run pack:dry-run
```

Publish with an annotated SDK tag that matches `package.json` exactly:

```bash
git tag -a sdk-js-v<version> -m "sdk-js-v<version>"
git push origin sdk-js-v<version>
gh run list --workflow npm-publish-sdk.yml --limit 5
```

The `.github/workflows/npm-publish-sdk.yml` workflow validates that the pushed
`sdk-js-v<version>` tag matches `packages/asymptote-sdk-js/package.json`, reruns
the SDK checks, and publishes to npm with provenance.

Trusted publishing must be configured in npm for this repository/workflow before
the first CI publish. If trusted publishing is unavailable and the maintainer
explicitly requests a local fallback, disable provenance for that one publish
instead of changing the package defaults.

Use these npm trusted publisher values:

- Package: `@asymptote/sdk`
- Publisher: GitHub Actions
- Organization or owner: `asymptote-labs`
- Repository: `agent-beacon`
- Workflow filename: `npm-publish-sdk.yml`
- Environment: `npm-publish`

The workflow runs in the `npm-publish` GitHub environment, which must allow deployments only from
`sdk-js-v*` tags. npm accepts a publish only from that environment, so the tag restriction is what
keeps a branch from publishing.

## Browser Extension Release

The browser extension versions independently of the CLI. A pushed `ext-v*` tag
runs `.github/workflows/release-extension.yml`, which creates its own GitHub
release carrying the unpacked Chromium-family build as a zip plus a `.sha256`.
The zip keeps its `-chrome.zip` name: `chrome` names the Chromium extension
target family, and the same archive loads in Edge, Brave, Opera, Vivaldi and Arc.

`ext-v*` and the CLI's `v*` trigger cannot collide: GitHub tag patterns anchor at
the start, so `v*` does not match `ext-v0.1.0`.

The extension release is created with `--latest=false`, so GitHub's "Latest" release
stays the CLI's. The self-updater's `update-manifest.json`, the Linux `install.sh`
one-liner, the update notice and the README's download links all resolve
`releases/latest`; when `ext-v0.1.0` took the label they returned 404 until
`gh release edit <cli-tag> --latest` gave it back.

Bump the version in **both** `browser-extension/package.json` and
`browser-extension/src/manifest.json` before tagging. The workflow requires the
tag and both files to agree and fails otherwise.

```bash
cd browser-extension
npm run check && npm run test:unit && npm run build
cd ../
git tag -a ext-v<version> -m "ext-v<version>"
git push origin ext-v<version>
gh run list --workflow release-extension.yml --limit 5
```

The `firefox`, `sign` and `feed` jobs in `release-extension.yml` sign the Firefox build through AMO,
sign the CRX with the key that fixes the extension ID (never rotated; a copy is in the company
password manager), and publish `updates.xml` on the fixed `ext-updates` release; their comments
explain the ordering and rollback guards.

The zip is unsigned, so its `.sha256` is its integrity check, the same posture as
the Windows MSI; Chrome checks the CRX's signature against its ID when it installs
it. The workflow proves the zip works by unzipping the published bytes and
asserting they are a loadable MV3 extension with the pinned `update_url`. Verify
after the run:

```bash
gh release download ext-v<version> --repo Asymptote-Labs/agent-beacon \
  --pattern 'agent-beacon-browser-extension-*-chrome.*'
shasum -a 256 -c agent-beacon-browser-extension-<version>-chrome.zip.sha256
shasum -a 256 -c agent-beacon-browser-extension-<version>-chrome.crx.sha256
node browser-extension/tools/pack-crx.mjs verify \
  --crx agent-beacon-browser-extension-<version>-chrome.crx \
  --zip agent-beacon-browser-extension-<version>-chrome.zip
curl -fsSL https://github.com/Asymptote-Labs/agent-beacon/releases/download/ext-updates/updates.xml
```

The feed must name `<version>`, the CRX's release URL and its SHA-256. Chrome Web
Store publication is not wired; unmanaged machines load the zip unpacked through
developer mode.
