#!/usr/bin/env bash
# Stamps a release version into the platform build assets under build/.
#
# Usage: scripts/set-version.sh <version>
#
# <version> is a semantic version without the leading "v", for example 1.2.0
# or 1.2.0-rc.1. Fields that platforms require to be purely numeric (the
# macOS bundle version, Windows file/product versions and the NSIS installer
# version) receive only the MAJOR.MINOR.PATCH part. The Linux package and the
# display-only Windows ProductVersion string receive the full version.
#
# `wails3 update build-assets` is not used for this because it regenerates the
# assets from templates and discards local customisations (for example in
# build/linux/nfpm/nfpm.yaml).
set -euo pipefail

if [[ $# -ne 1 ]]; then
	echo "usage: $0 <version>" >&2
	exit 2
fi

version="${1#v}"
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
	echo "error: '$version' is not a semantic version (expected MAJOR.MINOR.PATCH[-PRERELEASE])" >&2
	exit 2
fi
numeric="${version%%-*}"

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
build="$root/build"

export VERSION="$version" NUMERIC="$numeric"

# build/config.yml: only the indented info.version, never the top-level
# Taskfile-style `version: '3'`.
perl -pi -e 's/^(\s+version:\s*)"[^"]*"/$1"$ENV{VERSION}"/' "$build/config.yml"

# macOS bundle: CFBundleVersion and CFBundleShortVersionString.
perl -0pi -e 's{(<key>CFBundle(?:Short)?Version(?:String)?</key>\s*<string>)[^<]*(</string>)}{$1$ENV{NUMERIC}$2}g' \
	"$build/darwin/Info.plist" "$build/darwin/Info.dev.plist"

# Windows version resource.
perl -pi -e '
	s/("(?:file_version|product_version|FileVersion)"\s*:\s*)"[^"]*"/$1"$ENV{NUMERIC}"/;
	s/("ProductVersion"\s*:\s*)"[^"]*"/$1"$ENV{VERSION}"/;
' "$build/windows/info.json"

# NSIS installer (VIProductVersion requires a numeric version).
perl -pi -e 's/(!define INFO_PRODUCTVERSION\s+)"[^"]*"/$1"$ENV{NUMERIC}"/' "$build/windows/nsis/wails_tools.nsh"

# Linux packages (nfpm converts pre-release suffixes per package format).
perl -pi -e 's/^version:\s*"[^"]*"/version: "$ENV{VERSION}"/' "$build/linux/nfpm/nfpm.yaml"

echo "Stamped version $version (numeric $numeric) into build assets."
