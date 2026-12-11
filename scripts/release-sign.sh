#!/usr/bin/env bash
# Generate SHA-256 checksums for MasterKey release artifacts and create or
# verify a detached, ASCII-armored GnuPG signature (SHA256SUMS.asc).
#
# The script never writes, prints, or logs private keys or passphrases.
# A passphrase is read from an environment variable and passed to GnuPG over
# standard input with --pinentry-mode loopback, so it does not appear in the
# process list.
set -euo pipefail
umask 022

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
ROOT_DIR="$(cd -- "$SCRIPT_DIR/.." && pwd -P)"

ARTIFACT_DIR="${ARTIFACT_DIR:-$ROOT_DIR/dist}"
OUTPUT_DIR=""
KEY_ID="${MASTERKEY_GPG_KEY_ID:-}"
EXPECTED_FPR="${MASTERKEY_GPG_FINGERPRINT:-}"
GPG_HOME="${GNUPGHOME:-}"
PASSPHRASE_ENV="${MASTERKEY_GPG_PASSPHRASE_ENV:-MASTERKEY_GPG_PASSPHRASE}"
MODE="checksums"
MODE_SET=""

usage() {
    cat <<'EOF'
Usage: scripts/release-sign.sh [options] [--sign | --verify]

Generate SHA256SUMS for release artifacts (*.deb, *.whl, *.tar.gz) and create
or verify a detached, ASCII-armored GnuPG signature (SHA256SUMS.asc).

Modes:
  (default)              Write SHA256SUMS only.
  --sign                 Write SHA256SUMS, sign it, and verify both.
  --verify               Verify SHA256SUMS.asc and every listed artifact.

Options:
  --dir DIR              Artifact directory (default: <repo>/dist).
  --output DIR           Checksum/signature output directory (default: --dir).
  --key KEYID            Signing key ID, fingerprint, or UID (default:
                         MASTERKEY_GPG_KEY_ID).
  --fingerprint FPR      Require this signing fingerprint when signing or
                         verifying (default: MASTERKEY_GPG_FINGERPRINT).
  --gpg-home DIR         GnuPG home directory (default: GNUPGHOME).
  --passphrase-env VAR   Environment variable holding the signing passphrase
                         (default: MASTERKEY_GPG_PASSPHRASE).
  -h, --help             Show this help.

Environment:
  MASTERKEY_GPG_KEY_ID, MASTERKEY_GPG_FINGERPRINT,
  MASTERKEY_GPG_PASSPHRASE, MASTERKEY_GPG_PASSPHRASE_ENV, GNUPGHOME.

The passphrase is never accepted as a command-line argument. When it is unset,
GnuPG is invoked without a passphrase, which only works for unprotected keys.
EOF
}

die() {
    echo "error: $*" >&2
    exit 1
}

while (($#)); do
    case "$1" in
        --dir)
            ARTIFACT_DIR="${2:?--dir requires a value}"
            shift 2
            ;;
        --output)
            OUTPUT_DIR="${2:?--output requires a value}"
            shift 2
            ;;
        --key)
            KEY_ID="${2:?--key requires a value}"
            shift 2
            ;;
        --fingerprint)
            EXPECTED_FPR="${2:?--fingerprint requires a value}"
            shift 2
            ;;
        --gpg-home)
            GPG_HOME="${2:?--gpg-home requires a value}"
            shift 2
            ;;
        --passphrase-env)
            PASSPHRASE_ENV="${2:?--passphrase-env requires a value}"
            shift 2
            ;;
        --sign)
            [ -z "$MODE_SET" ] || die "--sign and --verify are mutually exclusive"
            MODE="sign"
            MODE_SET=1
            shift
            ;;
        --verify)
            [ -z "$MODE_SET" ] || die "--sign and --verify are mutually exclusive"
            MODE="verify"
            MODE_SET=1
            shift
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

if [[ ! "$PASSPHRASE_ENV" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
    die "invalid passphrase environment variable name: $PASSPHRASE_ENV"
fi

for tool in sha256sum find sort xargs install mktemp awk tr; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        die "required tool not found: $tool"
    fi
done
if [ "$MODE" != "checksums" ] && ! command -v gpg >/dev/null 2>&1; then
    die "gpg is required for --sign and --verify"
fi

if [ ! -d "$ARTIFACT_DIR" ]; then
    die "artifact directory not found: $ARTIFACT_DIR"
fi
ARTIFACT_DIR="$(cd -- "$ARTIFACT_DIR" && pwd -P)"

if [ -z "$OUTPUT_DIR" ]; then
    OUTPUT_DIR="$ARTIFACT_DIR"
elif [ ! -d "$OUTPUT_DIR" ]; then
    if [ "$MODE" = "verify" ]; then
        die "output directory not found: $OUTPUT_DIR"
    fi
    mkdir -p -- "$OUTPUT_DIR"
fi
OUTPUT_DIR="$(cd -- "$OUTPUT_DIR" && pwd -P)"

SUMS="$OUTPUT_DIR/SHA256SUMS"
SIG="$OUTPUT_DIR/SHA256SUMS.asc"

GPG_OPTIONS=(--batch --no-tty)
if [ -n "$GPG_HOME" ]; then
    if [ ! -d "$GPG_HOME" ]; then
        die "GnuPG home directory not found: $GPG_HOME"
    fi
    GPG_HOME="$(cd -- "$GPG_HOME" && pwd -P)"
    GPG_OPTIONS+=(--homedir "$GPG_HOME")
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/masterkey-release-sign.XXXXXXXX")"
trap 'rm -rf -- "$WORK_DIR"' EXIT

generate_checksums() {
    local destination="$1"

    (
        cd -- "$ARTIFACT_DIR"
        find . -maxdepth 1 -type f \
            \( -name '*.deb' -o -name '*.whl' -o -name '*.tar.gz' \) \
            -print0 |
            LC_ALL=C sort -z |
            xargs -0 -r sha256sum --
    ) >"$destination"

    if [ ! -s "$destination" ]; then
        die "no release artifacts (*.deb, *.whl, *.tar.gz) found in $ARTIFACT_DIR"
    fi
}

check_artifacts() {
    local sums="$1"

    if ! (
        cd -- "$ARTIFACT_DIR"
        sha256sum --check --strict "$sums"
    ); then
        die "artifact checksum verification failed"
    fi
}

verify_checksums() {
    local sums="$1"
    local signature="$2"
    local status fingerprint

    [ -f "$sums" ] || die "checksum file not found: $sums"
    [ -f "$signature" ] || die "detached signature not found: $signature"

    if ! status="$(gpg "${GPG_OPTIONS[@]}" --status-fd 1 --verify "$signature" "$sums")"; then
        die "GnuPG signature verification failed for $signature"
    fi

    fingerprint="$(printf '%s\n' "$status" | awk '/VALIDSIG/ {print $3; exit}')"
    [ -n "$fingerprint" ] || die "GnuPG did not report a valid signature fingerprint"

    if [ -n "$EXPECTED_FPR" ]; then
        local actual expected
        actual="$(printf '%s' "$fingerprint" | tr '[:lower:]' '[:upper:]')"
        expected="$(
            printf '%s' "$EXPECTED_FPR" |
                tr -d '[:space:]' |
                tr '[:lower:]' '[:upper:]'
        )"
        if [ "$actual" != "$expected" ]; then
            die "signature fingerprint $fingerprint does not match expected $EXPECTED_FPR"
        fi
    fi

    echo "Good signature from fingerprint $fingerprint"
    check_artifacts "$sums"
}

sign_checksums() {
    local sums="$1"
    local signature="$2"
    local passphrase="${!PASSPHRASE_ENV:-}"
    local -a options=("${GPG_OPTIONS[@]}" --yes --armor --detach-sign --output "$signature")

    if [ -n "$KEY_ID" ]; then
        options+=(--local-user "$KEY_ID")
    fi

    rm -f -- "$signature"
    if [ -n "$passphrase" ]; then
        if ! (
            unset "$PASSPHRASE_ENV"
            printf '%s' "$passphrase" |
                gpg "${options[@]}" --pinentry-mode loopback --passphrase-fd 0 -- "$sums"
        ); then
            die "signing failed; check the key and $PASSPHRASE_ENV"
        fi
    else
        if ! gpg "${options[@]}" -- "$sums"; then
            die "signing failed; set $PASSPHRASE_ENV if the key is passphrase-protected"
        fi
    fi

    [ -s "$signature" ] || die "GnuPG did not create $signature"
    if [ "$(head -n 1 -- "$signature")" != "-----BEGIN PGP SIGNATURE-----" ]; then
        die "$signature is not an ASCII-armored detached signature"
    fi
}

case "$MODE" in
    checksums)
        generate_checksums "$WORK_DIR/SHA256SUMS"
        install -m 0644 -- "$WORK_DIR/SHA256SUMS" "$SUMS"
        echo "Wrote $SUMS"
        cat -- "$SUMS"
        ;;
    sign)
        generate_checksums "$WORK_DIR/SHA256SUMS"
        install -m 0644 -- "$WORK_DIR/SHA256SUMS" "$SUMS"
        sign_checksums "$SUMS" "$SIG"
        verify_checksums "$SUMS" "$SIG"
        echo "Wrote $SUMS and $SIG"
        ;;
    verify)
        verify_checksums "$SUMS" "$SIG"
        ;;
esac
