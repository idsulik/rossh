# Contributing to rossh

## Toolchain

rossh is built with [Wails v3](https://v3.wails.io/) (`github.com/wailsapp/wails/v3`).
v3 was chosen because a stable (non-prerelease) v3 release exists; the project
started on v3.1.0.

Prerequisites:

- Go (version from `go.mod`)
- Node.js 24 and npm
- The Wails v3 CLI:

  ```sh
  go install github.com/wailsapp/wails/v3/cmd/wails3@v3.1.0
  ```

- On Linux, the GTK 4 and WebKitGTK 6 development packages
  (`libgtk-4-dev libwebkitgtk-6.0-dev` on Debian/Ubuntu). Run `wails3 doctor`
  to check your system.

## Common tasks

```sh
make test              # Go unit tests
make test-integration  # Docker-based integration tests
make lint              # gofmt, go vet, TypeScript type check
make build             # wails3 build; the binary is written to bin/
wails3 dev             # run the app with frontend hot reload
```

`main.go` embeds `frontend/dist`, so Go commands that compile the main package
need that directory to exist. Build the frontend once (`wails3 build`, or
`npm --prefix frontend run build`), or create an empty placeholder with
`mkdir -p frontend/dist && touch frontend/dist/.gitkeep`.

## Releasing

Releases are built by `.github/workflows/release.yml` when a tag matching `v*`
is pushed (for example `v1.0.0`, or `v1.1.0-rc.1` for a pre-release). The tag
must be a semantic version; `scripts/set-version.sh` stamps it into the build
assets under `build/` during the run. The workflow:

1. builds a universal macOS app, signs it with the Developer ID certificate
   (hardened runtime, secure timestamp), notarises and staples the app and the
   `.dmg` (`scripts/macos-sign-notarize.sh`);
2. builds the Windows NSIS installer (it installs WebView2 when it is missing)
   and a portable `.exe`, and signs both when signing is enabled;
3. builds the Linux AppImage and a `.deb` on Ubuntu 24.04 (GTK 4 and
   WebKitGTK 6.0);
4. generates `SHA256SUMS` and creates a **draft** GitHub Release with every
   artifact and auto-generated notes.

Review the draft, edit the notes, and publish it by hand. Re-running the
workflow for the same tag replaces the assets of the draft; it refuses to
touch a release that has already been published.

Artifacts: `rossh-<version>-macos-universal.dmg`,
`rossh-<version>-windows-amd64-installer.exe`,
`rossh-<version>-windows-amd64-portable.exe`,
`rossh-<version>-linux-x86_64.AppImage`, `rossh_<version>_amd64.deb` and
`SHA256SUMS`.

### Required secrets (macOS)

Configure these under *Settings → Secrets and variables → Actions → Secrets*
before pushing the first tag. The macOS job fails if any is missing.

| Secret | Value |
| --- | --- |
| `MACOS_CERT_P12_BASE64` | The "Developer ID Application" certificate **with its private key**, exported from Keychain Access as `.p12`, then `base64 -i cert.p12 \| pbcopy` |
| `MACOS_CERT_PASSWORD` | The password chosen when exporting the `.p12` |
| `APPLE_API_KEY_ID` | Key ID of an App Store Connect API key (*Users and Access → Integrations → App Store Connect API*; the "Developer" role is sufficient for notarisation) |
| `APPLE_API_ISSUER_ID` | Issuer ID shown on the same page |
| `APPLE_API_KEY_P8_BASE64` | The downloaded `AuthKey_<KEYID>.p8`, base64-encoded |
| `APPLE_TEAM_ID` | Your 10-character Apple Developer team ID; it selects the signing identity in the certificate |

The certificate is imported into a temporary keychain that the script deletes
when it exits; secret values are never printed.

### Optional Windows code signing

Windows builds are unsigned by default. To sign `rossh.exe` and the installer
with an Authenticode certificate:

1. add the secrets `WINDOWS_CERT_PFX_BASE64` (the `.pfx` file, base64-encoded)
   and `WINDOWS_CERT_PASSWORD`;
2. add the repository **variable** `WINDOWS_SIGNING_ENABLED` with the value
   `true` (*Settings → Secrets and variables → Actions → Variables*).

The signing steps run only when `WINDOWS_SIGNING_ENABLED` is `true`. They use
`signtool` with a SHA-256 digest and an RFC 3161 timestamp. A certificate kept
in a cloud HSM (for example Azure Trusted Signing) needs those steps swapped for
the provider's signing action; nothing else in the workflow changes.

### Linux packages

The `.deb` depends on `libgtk-4-1` and `libwebkitgtk-6.0-4`, so it installs on
Ubuntu 24.04+, Debian 13+ and derivatives. The AppImage is assembled by
linuxdeploy with its GTK plugin, which bundles GTK 4 and WebKitGTK; because it
is built on Ubuntu 24.04 it needs a system glibc of 2.39 or newer.
