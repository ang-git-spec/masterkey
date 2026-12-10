#!/usr/bin/env bash
# Build unsigned Debian binary packages for MasterKey from this source tree.
#
# Produces two architecture-independent packages:
#   masterkey      - cryptographic core, vault, backup, keyfile, and policy library
#   masterkey-gui  - PySide6 desktop interface (launcher, desktop entry, icon)
#
# The package never embeds a vault, keyfile, passphrase, generated password, or
# build-host path. Runtime data is created later under the user's XDG directories
# with the application's own 0700/0600 permissions.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
ROOT_DIR="$(cd -- "$SCRIPT_DIR/../.." && pwd -P)"
OUTPUT_DIR="${OUTPUT_DIR:-$ROOT_DIR/dist}"
DEB_REVISION="${DEB_REVISION:-1}"

usage() {
    cat <<'EOF'
Usage: packaging/debian/build-deb.sh [--output-dir DIR]

Environment:
  OUTPUT_DIR        Output directory (default: <repo>/dist)
  DEB_REVISION      Debian revision suffix (default: 1)
  SOURCE_DATE_EPOCH Reproducible-build timestamp (default: last commit time)

Requires bash, dpkg-deb, python3 (3.12+), gzip, find, sed, install, du, mktemp,
sha256sum, md5sum, xargs, and date. No network access and no package installation
are performed.
EOF
}

while (($#)); do
    case "$1" in
        --output-dir)
            OUTPUT_DIR="${2:?--output-dir requires a value}"
            shift 2
            ;;
        -h | --help)
            usage
            exit 0
            ;;
        *)
            echo "error: unknown argument: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

for tool in dpkg-deb python3 gzip find sed install du mktemp sha256sum md5sum xargs date; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "error: required tool not found: $tool" >&2
        exit 1
    fi
done

VERSION="$(
    python3 -c \
        'import sys, tomllib; print(tomllib.load(open(sys.argv[1], "rb"))["project"]["version"])' \
        "$ROOT_DIR/pyproject.toml"
)"
if [[ ! "$VERSION" =~ ^[0-9][A-Za-z0-9.+~-]*$ ]]; then
    echo "error: unsupported project version: $VERSION" >&2
    exit 1
fi
if [[ ! "$DEB_REVISION" =~ ^[0-9][A-Za-z0-9.+~]*$ ]]; then
    echo "error: unsupported Debian revision: $DEB_REVISION" >&2
    exit 1
fi
DEB_VERSION="${VERSION}-${DEB_REVISION}"

if [[ -z "${SOURCE_DATE_EPOCH:-}" ]]; then
    SOURCE_DATE_EPOCH="$(git -C "$ROOT_DIR" log -1 --format=%ct 2>/dev/null || date +%s)"
fi
if [[ ! "$SOURCE_DATE_EPOCH" =~ ^[0-9]+$ ]]; then
    echo "error: SOURCE_DATE_EPOCH must be an integer" >&2
    exit 1
fi
export SOURCE_DATE_EPOCH
CHANGELOG_DATE="$(LC_ALL=C date -R -d "@$SOURCE_DATE_EPOCH")"

mkdir -p -- "$OUTPUT_DIR"
OUTPUT_DIR="$(cd -- "$OUTPUT_DIR" && pwd -P)"

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/masterkey-deb.XXXXXXXX")"
trap 'rm -rf -- "$WORK_DIR"' EXIT

CORE_STAGE="$WORK_DIR/masterkey"
GUI_STAGE="$WORK_DIR/masterkey-gui"
CORE_SITE="$CORE_STAGE/usr/lib/python3/dist-packages/masterkey"
GUI_SITE="$GUI_STAGE/usr/lib/python3/dist-packages/masterkey"

install -d -m 0755 "$CORE_STAGE/DEBIAN" "$GUI_STAGE/DEBIAN"
install -d -m 0755 "$CORE_SITE" "$GUI_SITE"

# Core library: everything except the PySide6 interface.
cp -a "$ROOT_DIR/src/masterkey/." "$CORE_SITE/"
rm -rf -- "$CORE_SITE/gui"

# GUI package: only the interface tree, plus launcher, desktop entry, and icon.
cp -a "$ROOT_DIR/src/masterkey/gui" "$GUI_SITE/gui"
install -D -m 0755 "$SCRIPT_DIR/masterkey.launcher" "$GUI_STAGE/usr/bin/masterkey"
install -D -m 0644 "$SCRIPT_DIR/masterkey.desktop" \
    "$GUI_STAGE/usr/share/applications/masterkey.desktop"
install -D -m 0644 "$SCRIPT_DIR/masterkey.svg" \
    "$GUI_STAGE/usr/share/icons/hicolor/scalable/apps/masterkey.svg"

# Remove build caches that must never enter a package.
find "$CORE_STAGE" "$GUI_STAGE" -type d -name __pycache__ -prune -exec rm -rf -- {} +
find "$CORE_STAGE" "$GUI_STAGE" -type f \( -name '*.pyc' -o -name '*.pyo' \) -delete

for stage in "$CORE_STAGE" "$GUI_STAGE"; do
    if find "$stage" -type f \
        \( -name '*.pyc' -o -name '*.pyo' -o -name '*.key' -o -name '*.keyfile' \
        -o -name '*.vault' -o -name '*.mkvault*' -o -name '*.mkbackup*' \
        -o -name '.env' -o -name '.env.*' -o -name '*.marker' \) \
        -print -quit | grep -q .; then
        echo "error: forbidden file staged in $stage" >&2
        exit 1
    fi
done

write_docs() {
    local stage="$1"
    local package="$2"
    local doc_dir="$stage/usr/share/doc/$package"

    install -d -m 0755 "$doc_dir"
    install -m 0644 "$SCRIPT_DIR/copyright" "$doc_dir/copyright"
    sed -e "s|@VERSION@|$DEB_VERSION|g" -e "s|@DATE@|$CHANGELOG_DATE|g" \
        "$SCRIPT_DIR/changelog.in" > "$WORK_DIR/$package.changelog"
    gzip -9n -c "$WORK_DIR/$package.changelog" > "$doc_dir/changelog.Debian.gz"
    chmod 0644 "$doc_dir/changelog.Debian.gz"
}

write_docs "$CORE_STAGE" masterkey
write_docs "$GUI_STAGE" masterkey-gui

render_control() {
    local template="$1"
    local stage="$2"
    local installed_size
    installed_size="$(du -sk "$stage/usr" | cut -f1)"

    sed -e "s|@VERSION@|$DEB_VERSION|g" \
        -e "s|@INSTALLED_SIZE@|$installed_size|g" \
        "$template" > "$stage/DEBIAN/control"
    chmod 0644 "$stage/DEBIAN/control"
}

render_control "$SCRIPT_DIR/control-core.in" "$CORE_STAGE"
render_control "$SCRIPT_DIR/control-gui.in" "$GUI_STAGE"

write_md5sums() {
    local stage="$1"

    (
        cd -- "$stage"
        find usr -type f -print0 | LC_ALL=C sort -z | xargs -0 md5sum > DEBIAN/md5sums
    )
    chmod 0644 "$stage/DEBIAN/md5sums"
}

write_md5sums "$CORE_STAGE"
write_md5sums "$GUI_STAGE"

# Normalize permissions and timestamps for a stable, root-owned archive.
find "$CORE_STAGE" "$GUI_STAGE" -type d -exec chmod 0755 {} +
find "$CORE_STAGE" "$GUI_STAGE" -type f -exec chmod 0644 {} +
chmod 0755 "$GUI_STAGE/usr/bin/masterkey"
find "$CORE_STAGE" "$GUI_STAGE" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +

CORE_DEB="$OUTPUT_DIR/masterkey_${DEB_VERSION}_all.deb"
GUI_DEB="$OUTPUT_DIR/masterkey-gui_${DEB_VERSION}_all.deb"

dpkg-deb --root-owner-group --build "$CORE_STAGE" "$CORE_DEB" >/dev/null
dpkg-deb --root-owner-group --build "$GUI_STAGE" "$GUI_DEB" >/dev/null

dpkg-deb --info "$CORE_DEB" >/dev/null
dpkg-deb --info "$GUI_DEB" >/dev/null

(
    cd -- "$OUTPUT_DIR"
    sha256sum "$(basename -- "$CORE_DEB")" "$(basename -- "$GUI_DEB")" > SHA256SUMS-deb
)

echo "Built Debian packages:"
echo "  $CORE_DEB"
echo "  $GUI_DEB"
echo "  $OUTPUT_DIR/SHA256SUMS-deb"
