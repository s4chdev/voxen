#!/bin/sh
# voxen one-line installer.
#
#   curl -fsSL https://raw.githubusercontent.com/s4chdev/voxen/main/scripts/get.sh | sh
#
# It downloads the latest release for this machine, verifies the published
# SHA-256, and hands the archive to the same installer it contains. Nothing is
# written outside the install prefix, and your shell profile is never edited.
#
# Prefer to read before you run? Download it first:
#
#   curl -fsSLO https://raw.githubusercontent.com/s4chdev/voxen/main/scripts/get.sh
#   less get.sh && sh get.sh
#
# Options (also work after "sh -s --"):
#
#   --version <v>   install a specific release (for example 0.1.1)
#   --prefix <dir>  install prefix (default: ~/.local, or /usr/local with sudo)
#   --service       also install the background supervisor
#   --force         replace an existing install
#   --dry-run       print what would be downloaded and installed
#   -h, --help      show this help
#
# Environment: VOXEN_VERSION, VOXEN_PREFIX, VOXEN_REPO (override for a fork).
#
# What this does and does not protect against: the archive is checked against the
# SHA-256 published next to it, so a corrupted or truncated download cannot
# install. Both files come from the same GitHub release, so this is not a defence
# against a compromised GitHub account or repository.
set -eu

REPO="${VOXEN_REPO:-s4chdev/voxen}"
VERSION="${VOXEN_VERSION:-}"
PREFIX="${VOXEN_PREFIX:-}"
SERVICE=0
FORCE=0
DRY_RUN=0

usage() {
	cat <<'EOF'
voxen one-line installer.

  curl -fsSL https://raw.githubusercontent.com/s4chdev/voxen/main/scripts/get.sh | sh

It downloads the latest release for this machine, verifies the published
SHA-256, and runs the installer inside the archive. Nothing is written outside
the install prefix, and your shell profile is never edited.

Options:

  --version <v>   install a specific release (for example 0.1.1)
  --prefix <dir>  install prefix (default: ~/.local, or /usr/local with sudo)
  --service       also install the background supervisor
  --force         replace an existing install
  --dry-run       print what would be downloaded and installed
  -h, --help      show this help

Environment: VOXEN_VERSION, VOXEN_PREFIX, VOXEN_REPO (override for a fork).
EOF
}

while [ $# -gt 0 ]; do
	case "$1" in
	--version)
		[ $# -ge 2 ] || { echo "error: --version needs a value" >&2; exit 2; }
		VERSION="$2"
		shift 2
		;;
	--prefix)
		[ $# -ge 2 ] || { echo "error: --prefix needs a value" >&2; exit 2; }
		PREFIX="$2"
		shift 2
		;;
	--service)
		SERVICE=1
		shift
		;;
	--force)
		FORCE=1
		shift
		;;
	--dry-run)
		DRY_RUN=1
		shift
		;;
	-h | --help)
		usage
		exit 0
		;;
	*)
		echo "error: unknown option $1" >&2
		echo "run with --help for usage" >&2
		exit 2
		;;
	esac
done

say() { printf '%s\n' "$*"; }
die() {
	printf 'error: %s\n' "$*" >&2
	exit 1
}

# --- platform -------------------------------------------------------------
os=$(uname -s 2>/dev/null | tr '[:upper:]' '[:lower:]')
case "$os" in
linux) ;;
darwin | windows | msys* | mingw* | cygwin*)
	die "voxen v0.1 releases are Linux-only. $os builds are experimental: see https://github.com/$REPO#install"
	;;
*) die "unsupported operating system: $os" ;;
esac

arch=$(uname -m 2>/dev/null)
case "$arch" in
x86_64 | amd64) arch=amd64 ;;
aarch64 | arm64) arch=arm64 ;;
*) die "unsupported architecture: $arch (releases cover linux/amd64 and linux/arm64)" ;;
esac

# --- tools ----------------------------------------------------------------
if command -v curl >/dev/null 2>&1; then
	download() { curl -fsSL --proto '=https' --tlsv1.2 -o "$2" "$1"; }
	fetch_text() { curl -fsSL --proto '=https' --tlsv1.2 "$1"; }
	fetch_redirect() { curl -fsSLI -o /dev/null -w '%{url_effective}' "$1"; }
elif command -v wget >/dev/null 2>&1; then
	download() { wget -q -O "$2" "$1"; }
	fetch_text() { wget -q -O - "$1"; }
	fetch_redirect() { wget --max-redirect=5 --server-response --spider "$1" 2>&1 | sed -n 's/.*Location: \(.*\)/\1/p' | tail -1; }
else
	die "need curl or wget to download voxen"
fi

if command -v sha256sum >/dev/null 2>&1; then
	verify() { sha256sum -c "$1"; }
elif command -v shasum >/dev/null 2>&1; then
	verify() { shasum -a 256 -c "$1"; }
elif command -v openssl >/dev/null 2>&1; then
	verify() {
		want=$(sed -n 's/^\([0-9a-fA-F]\{64\}\).*/\1/p' "$1")
		file=$(sed -n 's/^[0-9a-fA-F]\{64\}[[:space:]]*//p' "$1")
		[ -n "$want" ] && [ -n "$file" ] || return 1
		got=$(openssl dgst -sha256 -r "$file" | sed 's/ .*//')
		[ "$got" = "$want" ]
	}
else
	die "need sha256sum, shasum or openssl to verify the download"
fi

# --- version --------------------------------------------------------------
if [ -z "$VERSION" ]; then
	# Following the /releases/latest redirect avoids the unauthenticated API rate
	# limit, which a shared or corporate address can exhaust.
	final=$(fetch_redirect "https://github.com/$REPO/releases/latest" 2>/dev/null || true)
	VERSION=${final##*/tag/v}
	if [ "$VERSION" = "$final" ] || [ -z "$VERSION" ]; then
		json=$(fetch_text "https://api.github.com/repos/$REPO/releases/latest" 2>/dev/null || true)
		VERSION=$(printf '%s\n' "$json" | sed -n 's/.*"tag_name": *"v\{0,1\}\([^"]*\)".*/\1/p' | head -1)
	fi
	[ -n "$VERSION" ] || die "could not determine the latest release; pass --version"
fi
VERSION=${VERSION#v}

base="voxen-${VERSION}-linux-${arch}"
archive="${base}.tar.gz"
url="https://github.com/$REPO/releases/download/v${VERSION}/${archive}"

if [ "$DRY_RUN" = 1 ]; then
	say "platform:  linux/${arch}"
	say "release:   v${VERSION}"
	say "download:  ${url}"
	if [ -n "$PREFIX" ]; then
		say "prefix:    ${PREFIX}"
	else
		say "prefix:    default for this user (see 'voxen install --help')"
	fi
	[ "$SERVICE" = 1 ] && say "service:   install the supervisor too"
	say "no changes made (--dry-run)"
	exit 0
fi

# --- download and install -------------------------------------------------
tmp=$(mktemp -d 2>/dev/null || mktemp -d -t voxen)
trap 'rm -rf "$tmp"' EXIT INT TERM

say "Downloading voxen ${VERSION} for linux/${arch}..."
download "$url" "$tmp/$archive" 2>/dev/null ||
	die "could not download ${url}
       check that v${VERSION} has a linux/${arch} archive, and that the network allows GitHub"
download "$url.sha256" "$tmp/${archive}.sha256" 2>/dev/null ||
	die "could not download the checksum for v${VERSION}"

say "Verifying SHA-256..."
(cd "$tmp" && verify "${archive}.sha256") >/dev/null || die "checksum mismatch; refusing to install"

say "Extracting..."
tar -xzf "$tmp/$archive" -C "$tmp" || die "could not extract the archive"

set --
[ -n "$PREFIX" ] && set -- "$@" --prefix "$PREFIX"
[ "$SERVICE" = 1 ] && set -- "$@" --service
[ "$FORCE" = 1 ] && set -- "$@" --force

say "Installing..."
(cd "$tmp/$base" && sh ./install.sh "$@")

say ""
say "Next:"
say "  voxen init --name <you>"
say "  voxen start"
say ""
say "voxen needs a signaling server you run yourself before the first call:"
say "  voxen-signal -listen 0.0.0.0:8080"
say "then, on both machines:"
say "  voxen init --signaling ws://<server-host>:8080/ws"
