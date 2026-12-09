#!/usr/bin/env bash
# Signs, notarises and staples the macOS release of rossh.
#
# Usage: scripts/macos-sign-notarize.sh
#
# Input:  bin/rossh.app, as produced by `wails3 task darwin:package:universal`.
# Output: bin/rossh.app, signed with the Developer ID certificate, notarised and
#         stapled; bin/rossh.dmg containing it, signed, notarised and stapled.
#
# Required environment variables (GitHub Actions secrets):
#   MACOS_CERT_P12_BASE64    Developer ID Application certificate and private
#                            key, exported as .p12 and base64-encoded
#   MACOS_CERT_PASSWORD      password of the .p12 file
#   APPLE_API_KEY_ID         App Store Connect API key ID
#   APPLE_API_ISSUER_ID      App Store Connect API issuer ID
#   APPLE_API_KEY_P8_BASE64  App Store Connect API private key (.p8), base64
#   APPLE_TEAM_ID            Apple Developer team ID; selects the signing identity
#
# The certificate is imported into a temporary keychain that is deleted on
# exit, together with the decoded key files. Secret values are never printed:
# this script must not be run with `set -x`.
set -euo pipefail

app_name="rossh"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
bin_dir="$root/bin"
app="$bin_dir/$app_name.app"
dmg="$bin_dir/$app_name.dmg"

log() { printf '==> %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

missing=()
for var in MACOS_CERT_P12_BASE64 MACOS_CERT_PASSWORD APPLE_API_KEY_ID \
	APPLE_API_ISSUER_ID APPLE_API_KEY_P8_BASE64 APPLE_TEAM_ID; do
	if [[ -z "${!var:-}" ]]; then
		missing+=("$var")
	fi
done
if [[ ${#missing[@]} -gt 0 ]]; then
	die "missing required environment variables: ${missing[*]}"
fi
[[ -d "$app" ]] || die "$app not found; run 'wails3 task darwin:package:universal' first"

work="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/rossh-sign.XXXXXX")"
keychain="$work/signing.keychain-db"
keychain_password="$(openssl rand -base64 32)"
original_keychains=()
while IFS= read -r line; do
	line="${line#"${line%%[![:space:]]*}"}" # trim leading whitespace
	line="${line%\"}"
	line="${line#\"}"
	[[ -n "$line" ]] && original_keychains+=("$line")
done < <(security list-keychains -d user)

cleanup() {
	set +e
	if [[ ${#original_keychains[@]} -gt 0 ]]; then
		security list-keychains -d user -s "${original_keychains[@]}" >/dev/null 2>&1
	fi
	security delete-keychain "$keychain" >/dev/null 2>&1
	rm -rf "$work"
}
trap cleanup EXIT

# --- Temporary keychain with the Developer ID certificate --------------------

log "Creating temporary keychain"
umask 077
printf '%s' "$MACOS_CERT_P12_BASE64" | base64 --decode >"$work/cert.p12"
printf '%s' "$APPLE_API_KEY_P8_BASE64" | base64 --decode >"$work/AuthKey.p8"

security create-keychain -p "$keychain_password" "$keychain"
security set-keychain-settings -lut 21600 "$keychain"
security unlock-keychain -p "$keychain_password" "$keychain"
security import "$work/cert.p12" -k "$keychain" -f pkcs12 \
	-P "$MACOS_CERT_PASSWORD" -T /usr/bin/codesign -T /usr/bin/security >/dev/null

# The Developer ID intermediate is normally present on macOS, but importing it
# into the temporary keychain makes chain building independent of the host.
if curl -fsSL --retry 3 -o "$work/DeveloperIDG2CA.cer" \
	https://www.apple.com/certificateauthority/DeveloperIDG2CA.cer; then
	security import "$work/DeveloperIDG2CA.cer" -k "$keychain" >/dev/null 2>&1 || true
else
	log "warning: could not download the Developer ID G2 intermediate; relying on the system keychain"
fi

security set-key-partition-list -S apple-tool:,apple:,codesign: -s \
	-k "$keychain_password" "$keychain" >/dev/null
# The ${arr[@]+...} form keeps an empty array safe under `set -u` in bash 3.2.
security list-keychains -d user -s "$keychain" ${original_keychains[@]+"${original_keychains[@]}"}

identity="$(security find-identity -v -p codesigning "$keychain" |
	awk -v team="($APPLE_TEAM_ID)" '/"Developer ID Application: / && index($0, team) { print $2; exit }')"
[[ -n "$identity" ]] || die "no valid 'Developer ID Application' identity for team $APPLE_TEAM_ID in the certificate"
log "Using Developer ID Application identity for team $APPLE_TEAM_ID ($identity)"

# --- Helpers -----------------------------------------------------------------

sign() {
	codesign --deep --force --options runtime --timestamp \
		--keychain "$keychain" --sign "$identity" "$1"
}

notarize() {
	local file="$1" result status id
	log "Submitting $(basename "$file") for notarisation (this can take several minutes)"
	# notarytool's exit code alone does not reliably reflect an Invalid result,
	# so the status is read from its JSON output.
	result="$(xcrun notarytool submit "$file" \
		--key "$work/AuthKey.p8" --key-id "$APPLE_API_KEY_ID" --issuer "$APPLE_API_ISSUER_ID" \
		--wait --output-format json)" || true
	status="$(plutil -extract status raw -o - - <<<"$result" 2>/dev/null)" || status=""
	id="$(plutil -extract id raw -o - - <<<"$result" 2>/dev/null)" || id=""
	if [[ -z "$status" || -z "$id" ]]; then
		printf '%s\n' "$result" >&2
		die "notarytool submit failed for $file"
	fi
	log "Notarisation $id finished with status: $status"
	if [[ "$status" != "Accepted" ]]; then
		xcrun notarytool log "$id" \
			--key "$work/AuthKey.p8" --key-id "$APPLE_API_KEY_ID" --issuer "$APPLE_API_ISSUER_ID" >&2 || true
		die "notarisation of $file was not accepted"
	fi
}

# --- App bundle --------------------------------------------------------------

log "Signing $app_name.app"
xattr -cr "$app"
sign "$app"
codesign --verify --deep --strict --verbose=2 "$app"

# Notarise and staple the app itself so it also passes Gatekeeper offline after
# it has been copied out of the disk image.
ditto -c -k --keepParent "$app" "$work/$app_name.zip"
notarize "$work/$app_name.zip"
xcrun stapler staple "$app"
xcrun stapler validate "$app"

# --- Disk image --------------------------------------------------------------

log "Building $app_name.dmg"
rm -f "$dmg"
(cd "$root" && wails3 task darwin:create:dmg)
[[ -f "$dmg" ]] || die "expected $dmg after darwin:create:dmg"

log "Signing $app_name.dmg"
codesign --force --timestamp --keychain "$keychain" --sign "$identity" "$dmg"
codesign --verify --strict --verbose=2 "$dmg"
notarize "$dmg"
xcrun stapler staple "$dmg"
xcrun stapler validate "$dmg"

log "Gatekeeper assessment"
spctl --assess --type execute --verbose=2 "$app"
spctl --assess --type open --context context:primary-signature --verbose=2 "$dmg"

log "Done: $dmg"
