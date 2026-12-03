#!/usr/bin/env bash
# ==============================================================================
# pqc-audit.sh — Cross-Platform Post-Quantum Cryptography (PQC) Readiness Audit
# Compatible with: All Linux distributions & macOS (Bash 3.2+, zero dependencies)
#
# Audits all 10 PQC hardening controls:
#   1. OpenSSH 10.0+ & disabling classical KEX fallbacks
#   2. TLS 1.3 with hybrid PQC KEX (X25519MLKEM768 / SecP384r1MLKEM1024)
#   3. PGP / S/MIME classical email encryption & quantum-safe alternatives (age, GnuPG 2.5+)
#   4. Quantum-resistant messaging (Signal CVE-2026-113380 check, SimpleX, iMessage PQ3)
#   5. VPN 256-bit PSKs & PQ tunnels (WireGuard, Rosenpass, Tailscale, OpenVPN, IPsec, Mullvad)
#   6. Credential inventory & post-PQC rotation checklist
#   7. PKI & TLS certificates (ML-DSA / SLH-DSA vs RSA-2048 / P-256)
#   8. Software/firmware signing (ML-DSA, SLH-DSA, LMS/HSS/XMSS) & Git signing
#   9. Symmetric ciphers & hashes (AES-256 / ChaCha20, SHA-384+/SHA-3/BLAKE2b/BLAKE3; no AES-128/SHA-1/MD5)
#  10. Transitional classical floor (RSA-3072 / P-384 only where PQC is unavailable, plus isolation)
# ==============================================================================

set -u

VERSION="1.0.0"

# ------------------------------------------------------------------------------
# CLI Options
# ------------------------------------------------------------------------------
USE_COLOR=1
VERBOSE=0
REPORT_FILE=""

usage() {
    cat <<'EOF'
Usage: pqc-audit.sh [OPTIONS]

Cross-platform Post-Quantum Cryptography (PQC) & Classical Crypto Deprecation
audit tool for Linux and macOS. Inspects installed software, active configs,
keys, certificates, tunnels, and disk encryption, then prints exact upgrade and
configuration steps for every installed component that needs hardening.

Options:
  -v, --verbose        Show detailed output for passing checks as well
  -o, --output FILE    Also write a plain-text copy of the full report to FILE
      --no-color       Disable ANSI color output
  -h, --help           Show this help message

Tip: Run with 'sudo ./pqc-audit.sh' to enable deep inspection of root-only
configs (/etc/wireguard/*.conf, sshd -T, LUKS headers via cryptsetup luksDump).
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        -v|--verbose)
            VERBOSE=1
            shift
            ;;
        -o|--output)
            if [ $# -lt 2 ]; then
                echo "Error: --output requires a file path." >&2
                exit 1
            fi
            REPORT_FILE="$2"
            shift 2
            ;;
        --no-color)
            USE_COLOR=0
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1 (use --help for usage)" >&2
            exit 1
            ;;
    esac
done

if [ ! -t 1 ] && [ "${PQC_FORCE_COLOR:-0}" != "1" ]; then
    USE_COLOR=0
fi

# If --output is requested, capture output to a temp file, display it, and write
# an ANSI-stripped copy to REPORT_FILE while preserving the real exit status.
if [ -n "$REPORT_FILE" ]; then
    if [ "${PQC_AUDIT_TEED:-0}" != "1" ]; then
        _raw_out=$(mktemp "${TMPDIR:-/tmp}/pqc-audit-out.XXXXXX" 2>/dev/null || mktemp /tmp/pqc-audit-out.XXXXXX)
        PQC_AUDIT_TEED=1 PQC_FORCE_COLOR="$USE_COLOR" "$0" "$@" > "$_raw_out" 2>&1
        _rc=$?
        cat "$_raw_out"
        _esc=$(printf '\033')
        LC_ALL=C sed -E "s/${_esc}\[[0-9;]*[a-zA-Z]//g" "$_raw_out" > "$REPORT_FILE"
        rm -f "$_raw_out"
        exit "$_rc"
    fi
fi

# ------------------------------------------------------------------------------
# Formatting & Counters
# ------------------------------------------------------------------------------
if [ "$USE_COLOR" -eq 1 ]; then
    C_RESET=$'\033[0m'
    C_BOLD=$'\033[1m'
    C_DIM=$'\033[2m'
    C_GREEN=$'\033[32m'
    C_YELLOW=$'\033[33m'
    C_RED=$'\033[31m'
    C_CYAN=$'\033[36m'
    C_BLUE=$'\033[34m'
else
    C_RESET=""
    C_BOLD=""
    C_DIM=""
    C_GREEN=""
    C_YELLOW=""
    C_RED=""
    C_CYAN=""
    C_BLUE=""
fi

COUNT_PASS=0
COUNT_WARN=0
COUNT_FAIL=0
COUNT_INFO=0

REMED_KEYS=()
REMED_TITLES=()
REMED_BODIES=()

TMP_FILES=()
cleanup() {
    local f
    if [ "${#TMP_FILES[@]}" -gt 0 ]; then
        for f in "${TMP_FILES[@]}"; do
            [ -n "$f" ] && [ -e "$f" ] && rm -f "$f"
        done
    fi
}
trap cleanup EXIT INT TERM

make_temp() {
    local t
    t=$(mktemp "${TMPDIR:-/tmp}/pqc-audit.XXXXXX" 2>/dev/null || mktemp /tmp/pqc-audit.XXXXXX)
    TMP_FILES+=("$t")
    printf '%s' "$t"
}

section() {
    printf '\n%s==============================================================================%s\n' "$C_BLUE" "$C_RESET"
    printf '%s%s%s\n' "$C_BOLD" "$1" "$C_RESET"
    printf '%s==============================================================================%s\n' "$C_BLUE" "$C_RESET"
}

pass() {
    COUNT_PASS=$((COUNT_PASS + 1))
    printf '  %s[PASS]%s %s\n' "$C_GREEN" "$C_RESET" "$1"
}

warn() {
    COUNT_WARN=$((COUNT_WARN + 1))
    printf '  %s[WARN]%s %s\n' "$C_YELLOW" "$C_RESET" "$1"
}

fail() {
    COUNT_FAIL=$((COUNT_FAIL + 1))
    printf '  %s[FAIL]%s %s\n' "$C_RED" "$C_RESET" "$1"
}

info() {
    COUNT_INFO=$((COUNT_INFO + 1))
    printf '  %s[INFO]%s %s\n' "$C_CYAN" "$C_RESET" "$1"
}

detail() {
    if [ "$VERBOSE" -eq 1 ]; then
        printf '         %s%s%s\n' "$C_DIM" "$1" "$C_RESET"
    fi
}

add_remediation() {
    local key="$1"
    local title="$2"
    local body="$3"
    local existing
    if [ "${#REMED_KEYS[@]}" -gt 0 ]; then
        for existing in "${REMED_KEYS[@]}"; do
            if [ "$existing" = "$key" ]; then
                return 0
            fi
        done
    fi
    REMED_KEYS+=("$key")
    REMED_TITLES+=("$title")
    REMED_BODIES+=("$body")
}

# ------------------------------------------------------------------------------
# Portable Helpers (Bash 3.2 safe)
# ------------------------------------------------------------------------------
has_cmd() {
    command -v "$1" >/dev/null 2>&1
}

# Returns 0 if semantic version $1 >= $2
ver_gte() {
    local v1="$1"
    local v2="$2"
    v1=$(printf '%s' "$v1" | sed -E 's/[^0-9.]+/./g; s/^\.+//; s/\.+$//')
    v2=$(printf '%s' "$v2" | sed -E 's/[^0-9.]+/./g; s/^\.+//; s/\.+$//')
    [ -z "$v1" ] && return 1
    [ -z "$v2" ] && return 0

    local IFS='.'
    local a1 a2
    # shellcheck disable=SC2206
    a1=($v1)
    # shellcheck disable=SC2206
    a2=($v2)
    local len=${#a1[@]}
    [ "${#a2[@]}" -gt "$len" ] && len=${#a2[@]}

    local i=0
    local n1 n2
    while [ "$i" -lt "$len" ]; do
        n1="${a1[$i]:-0}"
        n2="${a2[$i]:-0}"
        [ -z "$n1" ] && n1=0
        [ -z "$n2" ] && n2=0
        if [ $((10#$n1)) -gt $((10#$n2)) ]; then
            return 0
        elif [ $((10#$n1)) -lt $((10#$n2)) ]; then
            return 1
        fi
        i=$((i + 1))
    done
    return 0
}

lowercase() {
    printf '%s' "$1" | tr '[:upper:]' '[:lower:]'
}

# ------------------------------------------------------------------------------
# Environment, OS & Package Manager Detection
# ------------------------------------------------------------------------------
OS_KERNEL=$(uname -s 2>/dev/null || echo "Unknown")
OS_ARCH=$(uname -m 2>/dev/null || echo "unknown")
OS_HOSTNAME=$(hostname 2>/dev/null || uname -n 2>/dev/null || echo "localhost")
IS_ROOT=0
if [ "$(id -u 2>/dev/null || echo 1)" -eq 0 ]; then
    IS_ROOT=1
fi

REAL_USER="${USER:-$(id -un 2>/dev/null || echo unknown)}"
REAL_HOME="${HOME:-/root}"
if [ "$IS_ROOT" -eq 1 ] && [ -n "${SUDO_USER:-}" ] && [ "${SUDO_USER}" != "root" ]; then
    REAL_USER="$SUDO_USER"
    if [ "$OS_KERNEL" = "Darwin" ] && has_cmd dscl; then
        _h=$(dscl . -read "/Users/$SUDO_USER" NFSHomeDirectory 2>/dev/null | awk '{print $2}')
        [ -n "$_h" ] && [ -d "$_h" ] && REAL_HOME="$_h"
    elif has_cmd getent; then
        _h=$(getent passwd "$SUDO_USER" 2>/dev/null | cut -d: -f6)
        [ -n "$_h" ] && [ -d "$_h" ] && REAL_HOME="$_h"
    fi
fi

# Ensure common package/admin directories are reachable without clobbering user precedence
for _dir in /opt/homebrew/bin /opt/homebrew/sbin /usr/local/bin /usr/local/sbin /opt/local/bin "$REAL_HOME/bin" "$REAL_HOME/.local/bin" /usr/sbin /sbin; do
    case ":$PATH:" in
        *":$_dir:"*) ;;
        *) [ -d "$_dir" ] && PATH="$PATH:$_dir" ;;
    esac
done
export PATH

OS_FAMILY="unknown"
DISTRO_ID="unknown"
DISTRO_NAME="$OS_KERNEL"
MACOS_VER=""
PKG_MGR="manual"

if [ "$OS_KERNEL" = "Darwin" ]; then
    OS_FAMILY="macos"
    DISTRO_ID="macos"
    MACOS_VER=$(sw_vers -productVersion 2>/dev/null || echo "0.0")
    DISTRO_NAME="macOS $MACOS_VER"
    if has_cmd brew; then
        PKG_MGR="brew"
    elif has_cmd port; then
        PKG_MGR="port"
    else
        PKG_MGR="macos-native"
    fi
elif [ "$OS_KERNEL" = "Linux" ]; then
    OS_FAMILY="linux"
    if [ -r /etc/os-release ]; then
        # shellcheck disable=SC1091
        . /etc/os-release
        DISTRO_ID=$(lowercase "${ID:-linux}")
        DISTRO_NAME="${PRETTY_NAME:-${NAME:-Linux}}"
    fi
    if has_cmd pacman; then
        PKG_MGR="pacman"
    elif has_cmd apt-get; then
        PKG_MGR="apt"
    elif has_cmd dnf; then
        PKG_MGR="dnf"
    elif has_cmd zypper; then
        PKG_MGR="zypper"
    elif has_cmd apk; then
        PKG_MGR="apk"
    elif has_cmd xbps-install; then
        PKG_MGR="xbps"
    elif has_cmd emerge; then
        PKG_MGR="emerge"
    elif has_cmd nix-env; then
        PKG_MGR="nix"
    elif has_cmd yum; then
        PKG_MGR="yum"
    fi
fi

# Generate distro-aware package install / upgrade command strings
pkg_install_hint() {
    local generic="$1"
    local pkg="$generic"
    case "$PKG_MGR" in
        pacman)
            case "$generic" in
                openssh) pkg="openssh" ;;
                openssl) pkg="openssl" ;;
                gnupg)   pkg="gnupg" ;;
                age)     pkg="age" ;;
                wireguard) pkg="wireguard-tools" ;;
                rosenpass) pkg="rosenpass" ;;
                b3sum)   pkg="b3sum" ;;
                signal)  pkg="signal-desktop" ;;
            esac
            printf 'sudo pacman -Syu %s' "$pkg"
            ;;
        apt)
            case "$generic" in
                openssh) pkg="openssh-client openssh-server" ;;
                openssl) pkg="openssl" ;;
                gnupg)   pkg="gnupg" ;;
                age)     pkg="age" ;;
                wireguard) pkg="wireguard-tools" ;;
                rosenpass) pkg="rosenpass" ;;
                b3sum)   pkg="b3sum" ;;
            esac
            printf 'sudo apt update && sudo apt install --only-upgrade -y %s  # (or install without --only-upgrade)' "$pkg"
            ;;
        dnf)
            case "$generic" in
                openssh) pkg="openssh-clients openssh-server" ;;
                wireguard) pkg="wireguard-tools" ;;
            esac
            printf 'sudo dnf upgrade --refresh %s  # (or: sudo dnf install %s)' "$pkg" "$pkg"
            ;;
        zypper)
            printf 'sudo zypper refresh && sudo zypper install -y %s' "$pkg"
            ;;
        apk)
            printf 'sudo apk update && sudo apk add --upgrade %s' "$pkg"
            ;;
        xbps)
            printf 'sudo xbps-install -Su %s' "$pkg"
            ;;
        brew)
            case "$generic" in
                openssl) pkg="openssl@3" ;;
                wireguard) pkg="wireguard-tools" ;;
                signal)  pkg="--cask signal" ;;
            esac
            printf 'brew update && brew install %s && brew upgrade %s' "$pkg" "$pkg"
            ;;
        port)
            printf 'sudo port selfupdate && sudo port install %s' "$pkg"
            ;;
        macos-native)
            printf 'softwareupdate -ia   # (and install Homebrew https://brew.sh for CLI PQC packages like %s)' "$pkg"
            ;;
        *)
            printf 'Upgrade/install package "%s" using your system package manager' "$pkg"
            ;;
    esac
}

# ==============================================================================
# Header Banner
# ==============================================================================
printf '%s==============================================================================%s\n' "$C_BOLD" "$C_RESET"
printf '%sPost-Quantum Cryptography (PQC) System Audit v%s%s\n' "$C_BOLD" "$VERSION" "$C_RESET"
printf '%s==============================================================================%s\n' "$C_BOLD" "$C_RESET"
printf '  Host           : %s (%s)\n' "$OS_HOSTNAME" "$OS_ARCH"
printf '  OS             : %s (kernel: %s)\n' "$DISTRO_NAME" "$(uname -r 2>/dev/null || echo unknown)"
printf '  Target User    : %s (home: %s)\n' "$REAL_USER" "$REAL_HOME"
printf '  Package Manager: %s\n' "$PKG_MGR"
if [ "$IS_ROOT" -eq 1 ]; then
    printf '  Privilege Mode : %sroot (full system & disk header inspection enabled)%s\n' "$C_GREEN" "$C_RESET"
else
    printf '  Privilege Mode : %sunprivileged (run with sudo for sshd -T, LUKS headers & /etc/wireguard)%s\n' "$C_YELLOW" "$C_RESET"
fi

# ==============================================================================
# 1. OpenSSH Client, Server & Keys (Controls 1, 6, 9, 10)
# ==============================================================================
section "1. SSH Client, Server & Keys (OpenSSH 10.0+ & Hybrid PQC KEX)"

check_ssh() {
    local ssh_bin=""
    ssh_bin=$(command -v ssh 2>/dev/null || true)
    if [ -z "$ssh_bin" ]; then
        info "OpenSSH client ('ssh') is not installed."
        return 0
    fi

    local ssh_ver_raw ssh_ver
    ssh_ver_raw=$("$ssh_bin" -V 2>&1 || true)
    ssh_ver=$(printf '%s' "$ssh_ver_raw" | sed -nE 's/.*OpenSSH_([0-9]+\.[0-9]+).*/\1/p' | head -n 1)
    [ -z "$ssh_ver" ] && ssh_ver="0.0"

    local need_ssh_upgrade=0
    local need_ssh_client_cfg=0
    local ssh_upgrade_note=""

    if ver_gte "$ssh_ver" "10.0"; then
        pass "Active ssh client ($ssh_bin) is OpenSSH $ssh_ver (>= 10.0; mlkem768x25519-sha256 supported)."
    elif ver_gte "$ssh_ver" "9.9"; then
        warn "Active ssh client ($ssh_bin) is OpenSSH $ssh_ver (supports mlkem768x25519-sha256, but < 10.0 target)."
        need_ssh_upgrade=1
    else
        fail "Active ssh client ($ssh_bin) is OpenSSH $ssh_ver (< 10.0; lacks NIST mlkem768x25519-sha256 default)."
        need_ssh_upgrade=1
    fi

    # On macOS, check if /usr/bin/ssh shadows Homebrew ssh or vice versa
    if [ "$OS_FAMILY" = "macos" ]; then
        if [ "$ssh_bin" = "/usr/bin/ssh" ] && { [ -x /opt/homebrew/bin/ssh ] || [ -x /usr/local/bin/ssh ]; }; then
            warn "macOS '/usr/bin/ssh' precedes Homebrew OpenSSH in PATH; shell sessions may use older Apple OpenSSH."
            need_ssh_upgrade=1
        fi
        if [ -r /etc/ssh/crypto.conf ]; then
            if grep -qiE 'curve25519|ecdh-sha2|diffie-hellman' /etc/ssh/crypto.conf 2>/dev/null; then
                warn "macOS /etc/ssh/crypto.conf defines classical algorithms; override KexAlgorithms in ~/.ssh/config."
                need_ssh_client_cfg=1
            fi
        fi
    fi

    # Evaluate effective ssh client config via ssh -G (with sandbox/container UID fallback)
    local eff_out=""
    eff_out=$("$ssh_bin" -G pqc-audit-target.invalid 2>/dev/null || true)
    if [ -z "$eff_out" ]; then
        # Fallback for rootless containers/userns where /etc/ssh files map to overflowuid
        local tmp_cfg
        tmp_cfg=$(make_temp)
        chmod 600 "$tmp_cfg"
        if [ -r "$REAL_HOME/.ssh/config" ]; then
            grep -viE '^[[:space:]]*Include[[:space:]]' "$REAL_HOME/.ssh/config" >> "$tmp_cfg" 2>/dev/null || true
        fi
        local f
        for f in /etc/ssh/ssh_config.d/*.conf /etc/ssh/crypto.conf /etc/ssh/ssh_config; do
            if [ -r "$f" ]; then
                grep -viE '^[[:space:]]*Include[[:space:]]' "$f" >> "$tmp_cfg" 2>/dev/null || true
            fi
        done
        eff_out=$("$ssh_bin" -F "$tmp_cfg" -G pqc-audit-target.invalid 2>/dev/null || "$ssh_bin" -F /dev/null -G pqc-audit-target.invalid 2>/dev/null || true)
    fi

    if [ -n "$eff_out" ]; then
        local kex ciphers macs warn_weak
        kex=$(printf '%s\n' "$eff_out" | awk '$1=="kexalgorithms"{print $2; exit}')
        ciphers=$(printf '%s\n' "$eff_out" | awk '$1=="ciphers"{print $2; exit}')
        macs=$(printf '%s\n' "$eff_out" | awk '$1=="macs"{print $2; exit}')
        warn_weak=$(printf '%s\n' "$eff_out" | awk '$1=="warnweakcrypto"{print $2; exit}')

        # Check 1a: PQC KEX first + no classical KEX fallback
        local first_kex="${kex%%,*}"
        case "$first_kex" in
            mlkem*|sntrup761*)
                pass "SSH client prefers hybrid post-quantum KEX first ($first_kex)."
                ;;
            *)
                fail "SSH client does NOT prefer post-quantum KEX first (first KEX: ${first_kex:-unknown})."
                need_ssh_client_cfg=1
                ;;
        esac

        if printf '%s' "$kex" | grep -qE '(^|,)(curve25519|ecdh-|diffie-hellman-|gss-)'; then
            fail "SSH client still allows classical KEX fallbacks (downgrade risk): $kex"
            need_ssh_client_cfg=1
        else
            pass "SSH client disables all classical KEX fallbacks ($kex)."
        fi

        # Check 1b: Ciphers (Control 9: AES-256 or ChaCha20 only; no AES-128 / AES-192 / CBC / 3DES)
        if printf '%s' "$ciphers" | grep -qE '(aes128|aes192|cbc|3des|arcfour)'; then
            warn "SSH client Ciphers list includes AES-128/192 or legacy modes: $ciphers"
            need_ssh_client_cfg=1
        else
            pass "SSH client Ciphers restricted to 256-bit AEAD/CTR ($ciphers)."
        fi

        # Check 1c: MACs (Control 9: no SHA-1, MD5, or 64-bit UMAC)
        if printf '%s' "$macs" | grep -qE '(sha1|md5|umac-64|hmac-sha2-(256|512)(,|$))'; then
            warn "SSH client MACs list includes SHA-1, 64-bit UMAC, or non-ETM MACs: $macs"
            need_ssh_client_cfg=1
        else
            pass "SSH client MACs restricted to strong ETM SHA-2 ($macs)."
        fi

        if [ -n "$warn_weak" ]; then
            if [ "$warn_weak" = "no" ] || [ "$warn_weak" = "false" ]; then
                warn "SSH client has WarnWeakCrypto disabled ($warn_weak)."
                need_ssh_client_cfg=1
            else
                detail "SSH WarnWeakCrypto is enabled ($warn_weak)."
            fi
        fi
    fi

    # Check user SSH public keys in ~/.ssh
    local supports_mldsa_ssh=0
    if "$ssh_bin" -Q key 2>/dev/null | grep -q 'mldsa'; then
        supports_mldsa_ssh=1
    fi

    local weak_user_keys=0
    local classical_user_keys=0
    local pq_user_keys=0
    if [ -d "$REAL_HOME/.ssh" ] && has_cmd ssh-keygen; then
        local pub
        for pub in "$REAL_HOME/.ssh"/*.pub; do
            [ -e "$pub" ] || continue
            local kf_out bits ktype
            kf_out=$(ssh-keygen -lf "$pub" 2>/dev/null || true)
            [ -z "$kf_out" ] && continue
            bits=$(printf '%s' "$kf_out" | awk '{print $1}')
            ktype=$(printf '%s' "$kf_out" | sed -nE 's/.*\(([^)]+)\)[[:space:]]*$/\1/p')
            case "$(lowercase "$ktype")" in
                *mldsa*|*slhdsa*|*falcon*)
                    pq_user_keys=$((pq_user_keys + 1))
                    pass "Quantum-safe hybrid SSH public key found: $(basename "$pub") ($ktype)"
                    ;;
                dsa|ssh-dss)
                    weak_user_keys=$((weak_user_keys + 1))
                    fail "Weak legacy DSA SSH key found: $(basename "$pub") — remove and rotate immediately."
                    ;;
                *ecdsa*)
                    if [ "${bits:-0}" -eq 384 ] 2>/dev/null; then
                        classical_user_keys=$((classical_user_keys + 1))
                        warn "Classical ECDSA P-384 SSH key found: $(basename "$pub") (acceptable CNSA transitional floor only where PQC keys are unsupported)."
                    else
                        classical_user_keys=$((classical_user_keys + 1))
                        warn "Classical $ktype-$bits SSH key found: $(basename "$pub") — migrate to mldsa44-ed25519 (or ECDSA P-384 where PQC is unsupported)."
                    fi
                    ;;
                *rsa*)
                    if [ "${bits:-0}" -lt 3072 ] 2>/dev/null; then
                        weak_user_keys=$((weak_user_keys + 1))
                        fail "RSA-$bits SSH key (< 3072-bit minimum) found: $(basename "$pub") — rotate immediately."
                    else
                        classical_user_keys=$((classical_user_keys + 1))
                        warn "Classical RSA-$bits SSH key found: $(basename "$pub") (acceptable transitional floor only where PQC keys are unsupported)."
                    fi
                    ;;
                *)
                    classical_user_keys=$((classical_user_keys + 1))
                    warn "Classical SSH key found: $(basename "$pub") ($ktype $bits-bit) — migrate to mldsa44-ed25519 where peers support OpenSSH 10.5+."
                    ;;
            esac
        done
    fi

    if [ "$need_ssh_upgrade" -eq 1 ]; then
        ssh_upgrade_note="# 1. Upgrade OpenSSH to 10.0+ (10.5+ recommended for hybrid mldsa44-ed25519 keys):
$(pkg_install_hint openssh)
"
        if [ "$OS_FAMILY" = "macos" ]; then
            ssh_upgrade_note="${ssh_upgrade_note}# Ensure Homebrew precedes /usr/bin in ~/.zprofile (Apple Silicon: /opt/homebrew/bin; Intel: /usr/local/bin):
export PATH=\"/opt/homebrew/bin:/usr/local/bin:\$PATH\"
"
        fi
    fi

    if [ "$need_ssh_upgrade" -eq 1 ] || [ "$need_ssh_client_cfg" -eq 1 ] || [ "$weak_user_keys" -gt 0 ] || [ "$classical_user_keys" -gt 0 ]; then
        local keygen_cmd="ssh-keygen -t rsa -b 4096 -f ~/.ssh/id_rsa4096   # Transitional CNSA fallback until OpenSSH 10.5+ is installed"
        if [ "$supports_mldsa_ssh" -eq 1 ]; then
            keygen_cmd="ssh-keygen -t mldsa44-ed25519 -f ~/.ssh/id_mldsa44_ed25519   # Hybrid PQ + Ed25519 (OpenSSH 10.5+)"
        fi
        add_remediation "openssh-client" "OpenSSH Client & User Keys ($REAL_HOME/.ssh/config)" "${ssh_upgrade_note}# Harden SSH client in $REAL_HOME/.ssh/config (disables classical KEX fallbacks & AES-128/SHA-1):
mkdir -p $REAL_HOME/.ssh && chmod 700 $REAL_HOME/.ssh
cat <<'EOF' >> $REAL_HOME/.ssh/config

# Uncomment per-host exceptions ONLY for legacy third-party servers (e.g., appliances) you cannot upgrade yet:
# Match host legacy.example.com
#     KexAlgorithms +ecdh-sha2-nistp384,curve25519-sha256
#     WarnWeakCrypto no

Host *
    KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,mlkem768nistp256-sha256
    Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes256-ctr
    MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
    WarnWeakCrypto yes
EOF
chmod 600 $REAL_HOME/.ssh/config

# Generate quantum-safe (or CNSA transitional) SSH key and rotate authorized_keys on remote hosts:
$keygen_cmd
# Verify negotiated PQC KEX on your next connection:
ssh -v user@remote-host 2>&1 | grep 'kex: algorithm:'"
    fi

    # Check OpenSSH Server (sshd)
    local sshd_bin=""
    for _sb in /usr/sbin/sshd /opt/homebrew/sbin/sshd /usr/local/sbin/sshd "$(command -v sshd 2>/dev/null || true)"; do
        if [ -n "$_sb" ] && [ -x "$_sb" ]; then
            sshd_bin="$_sb"
            break
        fi
    done

    local sshd_active=0
    if [ "$OS_FAMILY" = "linux" ]; then
        if has_cmd systemctl && systemctl is-active --quiet sshd 2>/dev/null; then
            sshd_active=1
        elif has_cmd systemctl && systemctl is-active --quiet ssh 2>/dev/null; then
            sshd_active=1
        elif pgrep -x sshd >/dev/null 2>&1; then
            sshd_active=1
        fi
    elif [ "$OS_FAMILY" = "macos" ]; then
        if pgrep -x sshd >/dev/null 2>&1 || launchctl list 2>/dev/null | grep -q 'com.openssh.sshd'; then
            sshd_active=1
        fi
    fi

    if [ -n "$sshd_bin" ] && { [ "$sshd_active" -eq 1 ] || [ -f /etc/ssh/sshd_config ]; }; then
        if [ "$sshd_active" -eq 0 ]; then
            info "sshd is installed ($sshd_bin) but currently inactive/disabled (Remote Login off)."
        else
            local need_sshd_cfg=0
            local sshd_cfg_text=""
            if [ "$IS_ROOT" -eq 1 ]; then
                sshd_cfg_text=$("$sshd_bin" -T 2>/dev/null || true)
            fi

            if [ -n "$sshd_cfg_text" ]; then
                local skex sciphers smacs
                skex=$(printf '%s\n' "$sshd_cfg_text" | awk '$1=="kexalgorithms"{print $2; exit}')
                sciphers=$(printf '%s\n' "$sshd_cfg_text" | awk '$1=="ciphers"{print $2; exit}')
                smacs=$(printf '%s\n' "$sshd_cfg_text" | awk '$1=="macs"{print $2; exit}')

                if printf '%s' "$skex" | grep -qE '(^|,)(curve25519|ecdh-|diffie-hellman-)'; then
                    fail "sshd allows classical KEX fallbacks: $skex"
                    need_sshd_cfg=1
                else
                    pass "sshd enforces hybrid PQC KEX only ($skex)."
                fi
                if printf '%s' "$sciphers" | grep -qE '(aes128|aes192|cbc|3des)'; then
                    warn "sshd allows AES-128/192 or CBC ciphers: $sciphers"
                    need_sshd_cfg=1
                else
                    pass "sshd restricts Ciphers to 256-bit ($sciphers)."
                fi
                if printf '%s' "$smacs" | grep -qE '(sha1|md5|umac-64|hmac-sha2-(256|512)(,|$))'; then
                    warn "sshd allows SHA-1, 64-bit UMAC, or non-ETM MACs: $smacs"
                    need_sshd_cfg=1
                else
                    pass "sshd restricts MACs to strong ETM SHA-2 ($smacs)."
                fi
            else
                # Parse readable /etc/ssh/sshd_config & /etc/ssh/sshd_config.d/*.conf
                local explicit_kex=""
                local cf
                for cf in /etc/ssh/sshd_config.d/*.conf /etc/ssh/sshd_config; do
                    if [ -r "$cf" ]; then
                        local found
                        found=$(grep -iE '^[[:space:]]*KexAlgorithms[[:space:]]+' "$cf" 2>/dev/null | head -n 1 || true)
                        [ -n "$found" ] && explicit_kex="$found"
                    fi
                done
                if [ -z "$explicit_kex" ]; then
                    fail "sshd is running without explicit PQC-only KexAlgorithms (classical KEX fallbacks remain enabled by default)."
                    need_sshd_cfg=1
                elif printf '%s' "$explicit_kex" | grep -qiE '(curve25519|ecdh-|diffie-hellman-)'; then
                    fail "sshd config explicitly permits classical KEX: $explicit_kex"
                    need_sshd_cfg=1
                else
                    pass "sshd config explicitly restricts KexAlgorithms ($explicit_kex)."
                fi
            fi

            if [ "$need_sshd_cfg" -eq 1 ]; then
                local reload_cmd="sudo sshd -t && sudo systemctl reload sshd   # (or: sudo systemctl reload ssh)"
                local target_sshd_file="/etc/ssh/sshd_config.d/99-pqc-hardening.conf"
                if [ "$OS_FAMILY" = "macos" ]; then
                    reload_cmd="sudo /usr/sbin/sshd -t && sudo launchctl kickstart -k system/com.openssh.sshd"
                    if [ ! -d /etc/ssh/sshd_config.d ]; then
                        target_sshd_file="/etc/ssh/sshd_config"
                    fi
                fi
                add_remediation "openssh-server" "OpenSSH Server (sshd — $target_sshd_file)" "# Enforce hybrid PQC KEX and 256-bit ciphers on sshd:
sudo tee $target_sshd_file >/dev/null <<'EOF'
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,mlkem768nistp256-sha256
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes256-ctr
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
EOF
$reload_cmd"
            fi
        fi
    fi
}
check_ssh

# ==============================================================================
# 2. TLS 1.3, Crypto Libraries, Web Servers & Browsers (Controls 2, 9, 10)
# ==============================================================================
section "2. System TLS 1.3, Crypto Libraries, Web Servers & Browsers"

check_tls_and_web() {
    # 2a. macOS Network.framework native PQC TLS check
    if [ "$OS_FAMILY" = "macos" ]; then
        if ver_gte "$MACOS_VER" "26.0"; then
            pass "macOS $MACOS_VER (Tahoe+) supports native TLS 1.3 X25519MLKEM768 in Network.framework & Safari."
        else
            fail "macOS $MACOS_VER is older than macOS 26 (Tahoe); native Network.framework & Safari lack default X25519MLKEM768 TLS 1.3."
            add_remediation "macos-os-upgrade" "macOS System TLS & Safari (Upgrade to macOS 26+)" "# Upgrade macOS so Network.framework, URLSession, Safari, and iMessage get native ML-KEM support:
softwareupdate -l
sudo softwareupdate -ia --restart
# After upgrading, verify TLS 1.3 X25519MLKEM768 negotiation with:
nscurl --tls-diagnostics https://cloudflare.com/cdn-cgi/trace"
        fi
    fi

    # 2b. OpenSSL / LibreSSL inspection
    local ossl_bin=""
    ossl_bin=$(command -v openssl 2>/dev/null || true)
    local ossl_has_mlkem=0
    if [ -n "$ossl_bin" ]; then
        local ossl_ver_str ossl_num
        ossl_ver_str=$("$ossl_bin" version 2>/dev/null || echo "")
        if printf '%s' "$ossl_ver_str" | grep -qi 'LibreSSL'; then
            warn "Default 'openssl' ($ossl_bin) is $ossl_ver_str (LibreSSL lacks NIST ML-KEM/ML-DSA CLI & TLS provider support)."
            if [ "$OS_FAMILY" = "macos" ]; then
                if [ -x /opt/homebrew/opt/openssl@3/bin/openssl ] || [ -x /usr/local/opt/openssl@3/bin/openssl ]; then
                    info "Homebrew openssl@3 is installed, but /usr/bin/openssl is first in PATH."
                else
                    add_remediation "macos-homebrew-openssl" "Install Modern OpenSSL 3.5+ on macOS (Homebrew)" "# Replace LibreSSL CLI usage with Homebrew OpenSSL 3.5+ (supports ML-KEM, ML-DSA, SLH-DSA):
$(pkg_install_hint openssl)
brew install curl git"
                fi
            fi
        else
            ossl_num=$(printf '%s' "$ossl_ver_str" | awk '{print $2}')
            if ver_gte "$ossl_num" "3.5.0"; then
                pass "OpenSSL ($ossl_bin) is $ossl_ver_str (>= 3.5.0; native ML-KEM, ML-DSA & SLH-DSA support)."
            else
                fail "OpenSSL ($ossl_bin) is $ossl_ver_str (< 3.5.0; lacks built-in NIST FIPS 203/204/205 PQC)."
                add_remediation "openssl-upgrade" "Upgrade OpenSSL to 3.5+" "$(pkg_install_hint openssl)"
            fi

            local tls_groups
            tls_groups=$("$ossl_bin" list -tls-groups 2>/dev/null || true)
            if printf '%s' "$tls_groups" | grep -qi 'X25519MLKEM768'; then
                ossl_has_mlkem=1
                pass "OpenSSL supports hybrid TLS 1.3 groups (X25519MLKEM768 / SecP384r1MLKEM1024)."
            elif ver_gte "$ossl_num" "3.5.0"; then
                warn "OpenSSL >= 3.5 detected, but X25519MLKEM768 was not listed in 'openssl list -tls-groups'."
            fi

            # Inspect openssl.cnf for TLS 1.3 minimum, 256-bit Ciphersuites, and PQC Groups
            local ossl_dir ossl_cnf
            ossl_dir=$("$ossl_bin" version -d 2>/dev/null | sed -nE 's/OPENSSLDIR:[[:space:]]*"([^"]+)".*/\1/p')
            ossl_cnf="${ossl_dir:-/etc/ssl}/openssl.cnf"
            if [ -r "$ossl_cnf" ] && [ "$ossl_has_mlkem" -eq 1 ]; then
                local need_ossl_cnf=0
                if ! grep -Eq '^[[:space:]]*MinProtocol[[:space:]]*=[[:space:]]*TLSv1\.3' "$ossl_cnf" 2>/dev/null; then
                    warn "OpenSSL config ($ossl_cnf) does not enforce 'MinProtocol = TLSv1.3' globally."
                    need_ossl_cnf=1
                else
                    pass "OpenSSL config ($ossl_cnf) enforces MinProtocol = TLSv1.3."
                fi
                if ! grep -Eq '^[[:space:]]*Groups[[:space:]]*=.*MLKEM' "$ossl_cnf" 2>/dev/null; then
                    warn "OpenSSL config ($ossl_cnf) does not explicitly prioritize ML-KEM hybrid Groups."
                    need_ossl_cnf=1
                else
                    pass "OpenSSL config ($ossl_cnf) prioritizes ML-KEM hybrid Groups."
                fi
                if ! grep -Eq '^[[:space:]]*Ciphersuites[[:space:]]*=[[:space:]]*TLS_(AES_256_GCM_SHA384|CHACHA20_POLY1305_SHA256)' "$ossl_cnf" 2>/dev/null || \
                   grep -Eq '^[[:space:]]*Ciphersuites[[:space:]]*=.*AES_128' "$ossl_cnf" 2>/dev/null; then
                    warn "OpenSSL config ($ossl_cnf) still permits TLS_AES_128_GCM_SHA256 by default."
                    need_ossl_cnf=1
                else
                    pass "OpenSSL config ($ossl_cnf) restricts TLS 1.3 Ciphersuites to 256-bit."
                fi

                if [ "$need_ossl_cnf" -eq 1 ]; then
                    add_remediation "openssl-cnf" "OpenSSL System Configuration ($ossl_cnf)" "# Prioritize ML-KEM-1024/768 hybrid key exchange, TLS 1.3, and 256-bit ciphers in $ossl_cnf:
# Ensure [openssl_init] has 'ssl_conf = ssl_sect', then set in [system_default_sect] / [tls_system_default]:
MinProtocol = TLSv1.3
Ciphersuites = TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256
# Keep :secp384r1:x25519 at the end ONLY if desktop apps must reach public HTTPS servers without ML-KEM yet:
Groups = SecP384r1MLKEM1024:X25519MLKEM768:SecP256r1MLKEM768:secp384r1:x25519"
                fi
            fi
        fi
    fi

    # 2c. RHEL / Fedora system-wide crypto-policies
    if has_cmd update-crypto-policies; then
        local cp_cur
        cp_cur=$(update-crypto-policies --show 2>/dev/null || echo "UNKNOWN")
        if printf '%s' "$cp_cur" | grep -qiE 'PQ|FUTURE'; then
            pass "Linux crypto-policies includes PQ/FUTURE policy ($cp_cur)."
        else
            warn "Linux system crypto-policy is '$cp_cur' (does not enforce PQ subpolicy)."
            add_remediation "crypto-policies" "Fedora / RHEL System Crypto Policies" "# Enable post-quantum hybrid groups and stronger symmetric defaults system-wide:
sudo update-crypto-policies --set DEFAULT:TEST-PQ
# (Or for strict 256-bit symmetric floor where legacy TLS 1.2 is not needed: sudo update-crypto-policies --set FUTURE:TEST-PQ)"
        fi
    fi

    # 2d. curl TLS check
    if has_cmd curl; then
        local curl_v
        curl_v=$(curl -V 2>/dev/null | head -n 1 || true)
        if printf '%s' "$curl_v" | grep -qiE 'LibreSSL|SecureTransport'; then
            warn "curl is linked against legacy TLS backend ($curl_v) — may not negotiate ML-KEM."
        else
            detail "curl version/backend: $curl_v"
        fi
    fi

    # 2e. Installed Web Servers / Reverse Proxies (Nginx, Apache, Caddy, HAProxy)
    if has_cmd nginx; then
        local nginx_v
        nginx_v=$(nginx -V 2>&1 || true)
        local nginx_bad=0
        local nginx_dir="/etc/nginx"
        [ ! -d "$nginx_dir" ] && [ -d /opt/homebrew/etc/nginx ] && nginx_dir="/opt/homebrew/etc/nginx"
        if [ -d "$nginx_dir" ]; then
            if ! grep -RqsE 'ssl_ecdh_curve.*MLKEM' "$nginx_dir" 2>/dev/null; then
                warn "Nginx ($nginx_dir) does not configure 'ssl_ecdh_curve' with X25519MLKEM768 / SecP384r1MLKEM1024."
                nginx_bad=1
            else
                pass "Nginx ($nginx_dir) configures ML-KEM hybrid curves."
            fi
            if grep -RqsE 'ssl_protocols.*TLSv1\.(0|1|2)' "$nginx_dir" 2>/dev/null; then
                warn "Nginx ($nginx_dir) still enables pre-TLS 1.3 protocols."
                nginx_bad=1
            fi
        fi
        if [ "$nginx_bad" -eq 1 ]; then
            add_remediation "nginx-pqc" "Nginx TLS 1.3 + Hybrid ML-KEM ($nginx_dir)" "# Add inside the http {} block (e.g., $nginx_dir/conf.d/pqc-tls.conf) — requires Nginx linked with OpenSSL 3.5+:
ssl_protocols TLSv1.3;
ssl_ecdh_curve SecP384r1MLKEM1024:X25519MLKEM768:secp384r1;
ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256;
ssl_prefer_server_ciphers off;

# Validate and reload Nginx:
sudo nginx -t && sudo nginx -s reload"
        fi
    fi

    local apache_bin=""
    if has_cmd apache2; then apache_bin="apache2"; elif has_cmd httpd; then apache_bin="httpd"; fi
    if [ -n "$apache_bin" ] && { [ -d /etc/apache2 ] || [ -d /etc/httpd ]; }; then
        local apache_dir="/etc/apache2"
        [ ! -d "$apache_dir" ] && apache_dir="/etc/httpd"
        if ! grep -RqsE 'SSLOpenSSLConfCmd[[:space:]]+Groups.*MLKEM' "$apache_dir" 2>/dev/null; then
            warn "Apache ($apache_dir) is installed without ML-KEM hybrid Groups configured."
            add_remediation "apache-pqc" "Apache HTTP Server TLS 1.3 + ML-KEM ($apache_dir)" "# Add to your Apache SSL configuration (mod_ssl with OpenSSL 3.5+):
SSLProtocol             -all +TLSv1.3
SSLOpenSSLConfCmd       Groups SecP384r1MLKEM1024:X25519MLKEM768:secp384r1
SSLCipherSuite          TLSv1.3 TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256

# Test config and reload:
sudo apachectl configtest && sudo apachectl graceful"
        else
            pass "Apache ($apache_dir) configures ML-KEM hybrid TLS groups."
        fi
    fi

    if has_cmd caddy; then
        local caddy_ver
        caddy_ver=$(caddy version 2>/dev/null | awk '{print $1}' | sed 's/^v//')
        if ver_gte "${caddy_ver:-0.0}" "2.9.0"; then
            pass "Caddy v$caddy_ver installed (Go TLS stack enables X25519MLKEM768 by default)."
        else
            warn "Caddy ${caddy_ver:-unknown} installed (< 2.9.0; upgrade for default X25519MLKEM768 TLS 1.3)."
            add_remediation "caddy-pqc" "Caddy Web Server Upgrade & TLS 1.3 Config" "$(pkg_install_hint caddy)
# In Caddyfile tls block, restrict to TLS 1.3:
tls {
    protocols tls1.3
}"
        fi
    fi

    if has_cmd haproxy; then
        if [ -r /etc/haproxy/haproxy.cfg ] && ! grep -qiE 'MLKEM' /etc/haproxy/haproxy.cfg 2>/dev/null; then
            warn "HAProxy (/etc/haproxy/haproxy.cfg) does not configure ML-KEM hybrid curves."
            add_remediation "haproxy-pqc" "HAProxy TLS 1.3 + ML-KEM (/etc/haproxy/haproxy.cfg)" "# Add under the 'global' section of /etc/haproxy/haproxy.cfg (OpenSSL 3.5+):
ssl-default-bind-options ssl-min-ver TLSv1.3
ssl-default-bind-curves SecP384r1MLKEM1024:X25519MLKEM768:secp384r1
ssl-default-bind-ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256"
        fi
    fi

    # 2f. Web Browsers (Chrome/Chromium/Brave/Firefox)
    local found_browser=0
    local bname bver
    for _b in google-chrome google-chrome-stable chromium brave brave-browser firefox; do
        if has_cmd "$_b"; then
            found_browser=1
            bver=$("$_b" --version 2>/dev/null | head -n 1 || echo "$_b")
            detail "Detected browser: $bver"
        fi
    done
    if [ "$OS_FAMILY" = "macos" ]; then
        for _app in "/Applications/Google Chrome.app" "/Applications/Brave Browser.app" "/Applications/Firefox.app" "/Applications/Safari.app"; do
            if [ -d "$_app" ]; then
                found_browser=1
                bname=$(basename "$_app")
                detail "Detected macOS browser: $bname"
            fi
        done
    fi
    if [ "$found_browser" -eq 1 ]; then
        info "Browsers detected: verify HTTPS-Only Mode is ON and TLS 1.3 ML-KEM is active (test at https://pq.cloudflareresearch.com)."
    fi
}
check_tls_and_web

# ==============================================================================
# 3. Email, PGP/S-MIME & File Encryption (Controls 3, 9)
# ==============================================================================
section "3. PGP / S-MIME Email Warning & Quantum-Safe File Encryption (age / GnuPG)"

check_pgp_and_file_crypto() {
    # 3a. GnuPG
    if has_cmd gpg; then
        local gpg_ver
        gpg_ver=$(gpg --version 2>/dev/null | head -n 1 | awk '{print $3}')
        local need_gpg_cfg=0
        if ver_gte "${gpg_ver:-0.0}" "2.5.0"; then
            pass "GnuPG $gpg_ver installed (>= 2.5.0; supports post-quantum Kyber/ML-KEM keys)."
        else
            warn "GnuPG ${gpg_ver:-unknown} installed (< 2.5.0; classical RSA/ECC keys only — unsafe against HNDL)."
            need_gpg_cfg=1
        fi

        local gpg_conf="$REAL_HOME/.gnupg/gpg.conf"
        if [ -r "$gpg_conf" ]; then
            if grep -Eq '^[[:space:]]*personal-cipher-preferences[[:space:]]+AES256' "$gpg_conf" 2>/dev/null && \
               grep -Eq '^[[:space:]]*personal-digest-preferences[[:space:]]+(SHA512|SHA384)' "$gpg_conf" 2>/dev/null; then
                pass "GnuPG config ($gpg_conf) enforces AES256 and SHA-512/384 preferences."
            else
                warn "GnuPG config ($gpg_conf) does not enforce AES256 + SHA-512/384 preferences."
                need_gpg_cfg=1
            fi
        else
            warn "No $gpg_conf found; GnuPG defaults allow AES-128 / legacy digest fallbacks."
            need_gpg_cfg=1
        fi

        if [ -d "$REAL_HOME/.gnupg" ]; then
            local pub_count
            pub_count=$(gpg --homedir "$REAL_HOME/.gnupg" --no-autostart --list-keys --with-colons 2>/dev/null | grep -c '^pub:' || true)
            if [ "${pub_count:-0}" -gt 0 ] 2>/dev/null; then
                warn "GnuPG keyring contains $pub_count public key(s) — do NOT use classical RSA/ECC PGP email for sensitive data."
            fi
        fi

        if [ "$need_gpg_cfg" -eq 1 ]; then
            add_remediation "gnupg-hardening" "GnuPG Hardening ($gpg_conf) & PGP Email Replacement" "# 1. Upgrade GnuPG to 2.5+ (or replace asymmetric PGP file encryption with 'age' PQ keys below):
$(pkg_install_hint gnupg)

# 2. Enforce AES-256 and SHA-512/384 in $gpg_conf (avoids AES-128 and SHA-1):
mkdir -p $REAL_HOME/.gnupg && chmod 700 $REAL_HOME/.gnupg
cat <<'EOF' >> $gpg_conf
personal-cipher-preferences AES256
personal-digest-preferences SHA512 SHA384
cert-digest-algo SHA512
s2k-cipher-algo AES256
s2k-digest-algo SHA512
disable-cipher-algo 3DES IDEA CAST5 BLOWFISH AES AES192
weak-digest SHA1 RIPEMD160
EOF
chmod 600 $gpg_conf
# Reminder: Do NOT send sensitive secrets over RSA/ECC PGP or S/MIME email; use Signal/SimpleX instead."
        fi
    fi

    # 3b. age (modern post-quantum file encryption)
    if has_cmd age; then
        local age_ver
        age_ver=$(age --version 2>/dev/null | tr -d 'v' | head -n 1)
        if ver_gte "${age_ver:-0.0}" "1.3.0"; then
            pass "age v$age_ver installed (>= 1.3.0; supports hybrid post-quantum mlkem768x25519 via 'age-keygen -pq')."
        else
            warn "age v${age_ver:-unknown} installed (< 1.3.0; upgrade for 'age-keygen -pq' mlkem768x25519 support)."
            add_remediation "age-pq" "Upgrade 'age' for Hybrid ML-KEM-768 File Encryption" "$(pkg_install_hint age)
age-keygen -pq -o ~/.config/age/pq-key.txt && chmod 600 ~/.config/age/pq-key.txt"
        fi
    else
        info "'age' file encryption tool is not installed (recommended PQC replacement for PGP file encryption)."
        add_remediation "age-install" "Install 'age' v1.3+ for Post-Quantum File Encryption" "# Install 'age' (v1.3+) to encrypt files/archives with hybrid ML-KEM-768 + X25519 + ChaCha20-Poly1305:
$(pkg_install_hint age)
mkdir -p $REAL_HOME/.config/age && chmod 700 $REAL_HOME/.config/age
age-keygen -pq -o $REAL_HOME/.config/age/pq-key.txt
chmod 600 $REAL_HOME/.config/age/pq-key.txt"
    fi

    # 3c. Mail clients warning
    local mail_clients=""
    for _mc in thunderbird neomutt mutt evolution aerc; do
        has_cmd "$_mc" && mail_clients="$mail_clients $_mc"
    done
    if [ "$OS_FAMILY" = "macos" ] && [ -d "/System/Applications/Mail.app" ]; then
        mail_clients="$mail_clients Apple-Mail"
    fi
    if [ -n "$mail_clients" ]; then
        info "Mail client(s) detected ($mail_clients): treat PGP and S/MIME email as non-confidential against HNDL."
    fi
}
check_pgp_and_file_crypto

# ==============================================================================
# 4. Quantum-Resistant Messaging (Control 4)
# ==============================================================================
section "4. Encrypted Messaging (Signal PQXDH+SPQR / CVE-2026-113380, SimpleX, iMessage PQ3)"

check_messaging() {
    local found_msg=0

    # Signal Desktop check (Linux package, Flatpak, or macOS .app)
    local signal_ver=""
    if [ "$OS_FAMILY" = "macos" ] && [ -f "/Applications/Signal.app/Contents/Info.plist" ]; then
        found_msg=1
        signal_ver=$(defaults read "/Applications/Signal.app/Contents/Info" CFBundleShortVersionString 2>/dev/null || echo "installed")
    elif has_cmd pacman && pacman -Qi signal-desktop >/dev/null 2>&1; then
        found_msg=1
        signal_ver=$(pacman -Qi signal-desktop 2>/dev/null | awk -F': ' '/^Version/{print $2; exit}')
    elif has_cmd dpkg-query && dpkg-query -W -f='${Version}' signal-desktop >/dev/null 2>&1; then
        found_msg=1
        signal_ver=$(dpkg-query -W -f='${Version}' signal-desktop 2>/dev/null || true)
    elif has_cmd flatpak && flatpak info org.signal.Signal >/dev/null 2>&1; then
        found_msg=1
        signal_ver=$(flatpak info org.signal.Signal 2>/dev/null | awk -F': ' '/Version:/{print $2; exit}')
    elif has_cmd signal-desktop; then
        found_msg=1
        signal_ver="installed"
    fi

    if [ -n "$signal_ver" ]; then
        # Signal Desktop >= 7.50+ / late-2026 releases ship RingRTC >= 2.72.0 patching CVE-2026-113380
        info "Signal Desktop ($signal_ver) detected — uses PQXDH + SPQR; ensure latest update is installed so RingRTC >= 2.72.0 patches CVE-2026-113380."
    fi

    # SimpleX Chat check
    if has_cmd simplex-chat || [ -d "/Applications/SimpleX.app" ] || { has_cmd flatpak && flatpak info chat.simplex.app >/dev/null 2>&1; }; then
        found_msg=1
        pass "SimpleX Chat detected (PQDR double ratchet + Streamlined NTRU Prime sntrup761)."
    fi

    # macOS iMessage PQ3
    if [ "$OS_FAMILY" = "macos" ]; then
        found_msg=1
        if ver_gte "$MACOS_VER" "14.4"; then
            pass "macOS $MACOS_VER Messages.app includes Apple iMessage PQ3 (ML-KEM + P-256 with periodic PQ rekeying)."
            info "Verify 'Contact Key Verification' is enabled in System Settings -> Apple Account -> Contact Key Verification."
        else
            fail "macOS $MACOS_VER Messages.app predates iMessage PQ3 (requires macOS 14.4+; macOS 26+ recommended)."
        fi
    fi

    if [ "$found_msg" -eq 0 ]; then
        info "No local Signal, SimpleX, or iMessage client detected on this host."
    fi
}
check_messaging

# ==============================================================================
# 5. VPNs & Tunnels — 256-bit PSKs & PQ Handshakes (Controls 5, 9)
# ==============================================================================
section "5. VPNs & Encrypted Tunnels (WireGuard PSK / Rosenpass, Tailscale, OpenVPN, IPsec)"

check_vpns() {
    local any_vpn=0

    # 5a. WireGuard & Rosenpass
    if has_cmd wg || [ -d /etc/wireguard ] || [ -d "/Applications/WireGuard.app" ]; then
        any_vpn=1
        local wg_checked_configs=0
        local wg_missing_psk=0

        # Check live WireGuard interfaces if root
        if [ "$IS_ROOT" -eq 1 ] && has_cmd wg; then
            local psk_lines
            psk_lines=$(wg show all preshared-keys 2>/dev/null || true)
            if [ -n "$psk_lines" ]; then
                wg_checked_configs=1
                if printf '%s\n' "$psk_lines" | grep -q '(none)'; then
                    fail "Active WireGuard peer(s) running WITHOUT a 256-bit PresharedKey (Curve25519-only handshake)!"
                    wg_missing_psk=1
                else
                    pass "All active WireGuard peers have a 256-bit PresharedKey configured."
                fi
            fi
        fi

        # Check static /etc/wireguard/*.conf files if readable
        local wgf
        for wgf in /etc/wireguard/*.conf /opt/homebrew/etc/wireguard/*.conf /usr/local/etc/wireguard/*.conf; do
            [ -e "$wgf" ] || continue
            if [ -r "$wgf" ]; then
                wg_checked_configs=1
                local peers psks
                peers=$(grep -ciE '^[[:space:]]*\[Peer\]' "$wgf" 2>/dev/null || echo 0)
                psks=$(grep -ciE '^[[:space:]]*PresharedKey[[:space:]]*=' "$wgf" 2>/dev/null || echo 0)
                if [ "$peers" -gt 0 ] && [ "$psks" -lt "$peers" ]; then
                    fail "WireGuard config $wgf has $peers [Peer] block(s) but only $psks PresharedKey(s)!"
                    wg_missing_psk=1
                elif [ "$peers" -gt 0 ]; then
                    pass "WireGuard config $wgf configures a 256-bit PresharedKey for all $peers peer(s)."
                fi
            else
                warn "WireGuard config $wgf exists (root-only permissions; re-run with sudo to verify PresharedKey)."
            fi
        done

        if has_cmd rosenpass; then
            pass "Rosenpass is installed for dynamic post-quantum WireGuard PSK rotation."
        else
            info "Rosenpass is not installed (optional daemon that dynamically rotates Classic McEliece + ML-KEM PSKs into WireGuard)."
        fi

        if [ "$wg_missing_psk" -eq 1 ] || [ "$wg_checked_configs" -eq 0 ]; then
            if [ "$wg_checked_configs" -eq 0 ]; then
                info "WireGuard tools detected; ensure every [Peer] has a 256-bit PresharedKey configured."
            fi
            add_remediation "wireguard-psk" "WireGuard 256-bit PSK & Rosenpass Setup" "# 1. Generate a 256-bit Pre-Shared Key and add it to matching [Peer] blocks on BOTH endpoints:
umask 077 && wg genpsk > peer.psk
# Inside /etc/wireguard/wg0.conf (or macOS WireGuard tunnel config) under [Peer]:
#   PresharedKey = <contents-of-peer.psk>

# 2. (Recommended) Install Rosenpass for continuous post-quantum PSK rotation:
$(pkg_install_hint rosenpass)"
        fi
    fi

    # 5b. Tailscale
    if has_cmd tailscale || [ -d "/Applications/Tailscale.app" ]; then
        any_vpn=1
        local ts_bin="tailscale"
        if ! has_cmd tailscale && [ -x "/Applications/Tailscale.app/Contents/MacOS/Tailscale" ]; then
            ts_bin="/Applications/Tailscale.app/Contents/MacOS/Tailscale"
        fi
        local ts_ver
        ts_ver=$("$ts_bin" --version 2>/dev/null | head -n 1 | awk '{print $1}' || echo "0.0")
        if ver_gte "${ts_ver:-0.0}" "1.80.0"; then
            pass "Tailscale $ts_ver detected (modern WireGuard + ChaCha20-Poly1305; keep updated for PQ Noise support)."
        else
            warn "Tailscale ${ts_ver:-unknown} is outdated — upgrade immediately for latest post-quantum handshake updates."
            add_remediation "tailscale-upgrade" "Upgrade Tailscale" "$(pkg_install_hint tailscale)"
        fi
    fi

    # 5c. Mullvad VPN CLI check
    if has_cmd mullvad; then
        any_vpn=1
        local mv_tunnel
        mv_tunnel=$(mullvad tunnel get 2>/dev/null || true)
        if printf '%s' "$mv_tunnel" | grep -qiE 'Quantum resistant:[[:space:]]*(on|true|enabled)'; then
            pass "Mullvad VPN has Quantum-Resistant WireGuard tunnel ENABLED."
        else
            fail "Mullvad VPN does NOT have Quantum-Resistant tunnel enabled!"
            add_remediation "mullvad-pq" "Enable Mullvad Quantum-Resistant Tunnel" "mullvad tunnel set wireguard --quantum-resistant on
mullvad reconnect"
        fi
    fi

    # 5d. OpenVPN
    if has_cmd openvpn || [ -d /etc/openvpn ] || [ -d "/Applications/Tunnelblick.app" ] || [ -d "/Applications/OpenVPN Connect.app" ]; then
        any_vpn=1
        local ovpn_bad=0
        if has_cmd openvpn; then
            local ovpn_ver
            ovpn_ver=$(openvpn --version 2>/dev/null | head -n 1 | awk '{print $2}')
            if ver_gte "${ovpn_ver:-0.0}" "2.6.0"; then
                detail "OpenVPN $ovpn_ver installed."
            else
                warn "OpenVPN ${ovpn_ver:-unknown} (< 2.6.0) lacks modern tls-groups / AEAD negotiation."
                ovpn_bad=1
            fi
        fi
        local ovf
        for ovf in /etc/openvpn/*.conf /etc/openvpn/*/*.conf "$REAL_HOME"/*.ovpn; do
            [ -r "$ovf" ] || continue
            if ! grep -qiE '^[[:space:]]*tls-crypt(-v2)?([[:space:]]|$)' "$ovf" 2>/dev/null; then
                warn "OpenVPN profile $ovf lacks 'tls-crypt' / 'tls-crypt-v2' 256-bit static PSK control-channel protection."
                ovpn_bad=1
            fi
            if grep -qiE 'AES-128|BF-CBC|DES' "$ovf" 2>/dev/null; then
                fail "OpenVPN profile $ovf references AES-128 or legacy CBC ciphers!"
                ovpn_bad=1
            fi
        done
        if [ "$ovpn_bad" -eq 1 ]; then
            add_remediation "openvpn-pqc" "OpenVPN TLS 1.3 + ML-KEM + 256-bit tls-crypt" "# Add to OpenVPN client & server configs (requires OpenVPN 2.6+ linked against OpenSSL 3.5+):
tls-version-min 1.3
tls-groups SecP384r1MLKEM1024:X25519MLKEM768
tls-ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256
data-ciphers AES-256-GCM:CHACHA20-POLY1305
# Generate and share a 256-bit static key for control-channel quantum resistance:
openvpn --genkey secret /etc/openvpn/ta-crypt.key
# Then add 'tls-crypt /etc/openvpn/ta-crypt.key' to both client and server."
        fi
    fi

    # 5e. strongSwan / IPsec
    if has_cmd swanctl || has_cmd ipsec; then
        any_vpn=1
        local ipsec_bad=0
        for icf in /etc/swanctl/swanctl.conf /etc/swanctl/conf.d/*.conf /etc/ipsec.conf; do
            [ -r "$icf" ] || continue
            if grep -qiE 'aes128|sha1|modp1024|modp2048' "$icf" 2>/dev/null; then
                fail "IPsec config $icf includes weak proposals (AES-128, SHA-1, or DH <= 2048)!"
                ipsec_bad=1
            fi
            if ! grep -qiE 'ppk_|ke1_mlkem|mlkem' "$icf" 2>/dev/null; then
                warn "IPsec config $icf does not configure RFC 8784 Postquantum Preshared Keys (PPK) or IKEv2 ML-KEM."
                ipsec_bad=1
            fi
        done
        if [ "$ipsec_bad" -eq 1 ]; then
            add_remediation "ipsec-pqc" "strongSwan / IPsec IKEv2 PPK & AES-256-GCM Hardening" "# In /etc/swanctl/swanctl.conf, enforce AES-256-GCM + SHA-384 + ML-KEM (or ecp384 + RFC 8784 256-bit PPK):
# proposals = aes256gcm16-prfsha384-ecp384-ke1_mlkem768
# esp_proposals = aes256gcm16-ecp384
# And configure a 256-bit Postquantum Preshared Key (ppk_id / ppk_required = yes) in secrets {}."
        fi
    fi

    if [ "$any_vpn" -eq 0 ]; then
        info "No local WireGuard, Tailscale, Mullvad, OpenVPN, or IPsec installations detected."
    fi
}
check_vpns

# ==============================================================================
# 6. Disk Encryption, Backups & Databases (Control 9)
# ==============================================================================
section "6. Disk Encryption, Backup Tools & Databases (AES-256 / ChaCha20 & SHA-384+/BLAKE)"

check_storage_and_dbs() {
    # 6a. Disk Encryption
    if [ "$OS_FAMILY" = "macos" ]; then
        if has_cmd fdesetup; then
            local fv_status
            fv_status=$(fdesetup status 2>/dev/null || echo "Unknown")
            if printf '%s' "$fv_status" | grep -qi 'FileVault is On'; then
                pass "macOS FileVault Full-Disk Encryption is ON."
                warn "macOS FileVault uses hardware XTS-AES-128 (256-bit XTS split key = 128-bit AES block key). Keep ultra-sensitive archives inside an AES-256/ChaCha20 container (age PQ, Borg repokey-blake2, Restic, or VeraCrypt AES-256)."
                add_remediation "macos-aes256-vault" "macOS AES-256 / ChaCha20 High-Sensitivity Storage Layer" "# FileVault is fixed at XTS-AES-128 in Apple's Secure Enclave. For strict AES-256 / ChaCha20 compliance on sensitive directories:
# Option A: Encrypt directories with Borg (AES-256-CTR + BLAKE2b) or Restic (AES-256)
# Option B: Encrypt archives with 'age' hybrid ML-KEM-768 + ChaCha20-Poly1305
# Option C: Mount a VeraCrypt volume formatted with AES-256 + SHA-512"
            else
                fail "macOS FileVault is OFF ($fv_status)!"
                add_remediation "macos-filevault" "Enable macOS FileVault Immediately" "sudo fdesetup enable"
            fi
        fi
    elif [ "$OS_FAMILY" = "linux" ]; then
        local has_crypt_mount=0
        if has_cmd lsblk; then
            if lsblk -no TYPE 2>/dev/null | grep -q '^crypt$'; then
                has_crypt_mount=1
                pass "Active dm-crypt / LUKS encrypted block volume(s) detected."
            fi
        fi

        # ZFS native encryption check
        if has_cmd zfs; then
            local zfs_enc
            zfs_enc=$(zfs get -H -o name,value encryption 2>/dev/null || true)
            if [ -n "$zfs_enc" ]; then
                if printf '%s\n' "$zfs_enc" | awk '$2=="off"{exit 0} END{exit 1}'; then
                    warn "One or more ZFS datasets have native encryption=off."
                fi
                if printf '%s\n' "$zfs_enc" | grep -q 'aes-128'; then
                    fail "ZFS dataset using AES-128 detected — migrate dataset to encryption=aes-256-gcm!"
                fi
            fi
        fi

        # Inspect LUKS partitions via blkid / lsblk + cryptsetup luksDump
        if has_cmd cryptsetup && has_cmd lsblk; then
            local luks_devs
            luks_devs=$(lsblk -pnlo NAME,FSTYPE 2>/dev/null | awk '$2=="crypto_LUKS"{print $1}')
            if [ -n "$luks_devs" ]; then
                local dev
                for dev in $luks_devs; do
                    if [ "$IS_ROOT" -eq 1 ] || [ -r "$dev" ]; then
                        local dump cipher_line bits_line hash_line
                        dump=$(cryptsetup luksDump "$dev" 2>/dev/null || true)
                        if [ -n "$dump" ]; then
                            cipher_line=$(printf '%s\n' "$dump" | awk -F: '/^[[:space:]]*Cipher:/{gsub(/^[ \t]+/,"",$2); print $2; exit}')
                            bits_line=$(printf '%s\n' "$dump" | awk -F: '/^[[:space:]]*(MK bits|Cipher key):/{gsub(/[^0-9]/,"",$2); print $2; exit}')
                            hash_line=$(printf '%s\n' "$dump" | awk -F: '/^[[:space:]]*Hash:/{gsub(/^[ \t]+/,"",$2); print $2; exit}')
                            if printf '%s' "$cipher_line" | grep -qi 'xts' && [ "${bits_line:-0}" -lt 512 ] 2>/dev/null; then
                                fail "LUKS device $dev uses $cipher_line with ${bits_line}-bit XTS key (= AES-128 block strength, NOT AES-256)!"
                                add_remediation "luks-reencrypt" "Upgrade LUKS XTS Key Size to 512-bit (= AES-256)" "# Back up $dev first, then re-encrypt online to 512-bit XTS (AES-256) + SHA-512 + Argon2id:
sudo cryptsetup reencrypt --cipher aes-xts-plain64 --key-size 512 --hash sha512 --pbkdf argon2id $dev"
                            elif [ -n "$bits_line" ]; then
                                pass "LUKS device $dev uses $cipher_line (${bits_line}-bit key = AES-256 strength)."
                            fi
                            if printf '%s' "$hash_line" | grep -qiE 'sha1|md5|ripemd'; then
                                fail "LUKS device $dev header KDF uses weak hash ($hash_line)!"
                            fi
                        fi
                    else
                        info "LUKS partition $dev found — re-run script with 'sudo' to verify 512-bit XTS (AES-256) key size."
                    fi
                done
            elif [ "$has_crypt_mount" -eq 0 ]; then
                warn "No LUKS / dm-crypt block devices detected on this Linux system (verify full-disk or home encryption)."
            fi
        fi
    fi

    # 6b. Installed Backup Software (Borg, Restic, Kopia, Duplicity)
    if has_cmd borg; then
        local borg_ver
        borg_ver=$(borg --version 2>/dev/null | awk '{print $2}')
        pass "BorgBackup ($borg_ver) detected — ensure repositories use 'repokey-blake2' or 'keyfile-blake2' (AES-256 + BLAKE2b, NOT SHA-256/unencrypted)."
        detail "Verify any existing Borg repo mode with: borg info /path/to/repo"
    fi
    if has_cmd restic; then
        pass "Restic detected — uses symmetric AES-256-CTR + Poly1305-AES (quantum-safe symmetric backup format)."
    fi
    if has_cmd kopia; then
        info "Kopia detected — verify repository uses AES256-GCM-HMAC-SHA256 or CHACHA20-POLY1305-HMAC-SHA256 and BLAKE3/BLAKE2B hashing."
    fi
    if has_cmd duplicity; then
        warn "Duplicity detected — Duplicity commonly wraps backups with classical GnuPG RSA/ECC keys; prefer symmetric AES-256 or migrate to Borg (repokey-blake2) / Restic."
    fi

    # 6c. Installed Databases (PostgreSQL, MySQL/MariaDB, Redis, MongoDB)
    if has_cmd postgres || has_cmd psql; then
        local pg_cfgs=""
        local _pgc
        for _pgc in /var/lib/postgres/data/postgresql.conf /etc/postgresql/*/*/postgresql.conf /opt/homebrew/var/postgresql*/postgresql.conf; do
            [ -r "$_pgc" ] && pg_cfgs="$pg_cfgs $_pgc"
        done
        if [ -n "$pg_cfgs" ]; then
            local pgc
            for pgc in $pg_cfgs; do
                if ! grep -Eq "^[[:space:]]*ssl_min_protocol_version[[:space:]]*=[[:space:]]*'TLSv1\.3'" "$pgc" 2>/dev/null; then
                    warn "PostgreSQL ($pgc) does not enforce ssl_min_protocol_version = 'TLSv1.3'."
                    add_remediation "postgresql-pqc" "PostgreSQL TLS 1.3 + ML-KEM ($pgc)" "# Set in $pgc (PostgreSQL linked with OpenSSL 3.5+):
ssl = on
ssl_min_protocol_version = 'TLSv1.3'
ssl_ecdh_curve = 'SecP384r1MLKEM1024:X25519MLKEM768:secp384r1'
password_encryption = 'scram-sha-256'"
                else
                    pass "PostgreSQL ($pgc) enforces TLSv1.3."
                fi
            done
        else
            detail "PostgreSQL client/binaries installed (no local readable postgresql.conf server found)."
        fi
    fi

    if has_cmd mysqld || has_cmd mariadbd; then
        local my_bad=0
        local _myc
        for _myc in /etc/my.cnf /etc/my.cnf.d/*.cnf /etc/mysql/mysql.conf.d/*.cnf /opt/homebrew/etc/my.cnf; do
            [ -r "$_myc" ] || continue
            if ! grep -qiE 'tls_version[[:space:]]*=[[:space:]]*TLSv1\.3' "$_myc" 2>/dev/null; then
                my_bad=1
            fi
        done
        if [ "$my_bad" -eq 1 ]; then
            warn "MySQL/MariaDB server installed without strict 'tls_version = TLSv1.3' & AES-256 tablespace encryption verified."
            add_remediation "mysql-pqc" "MySQL / MariaDB TLS 1.3 & AES-256 Encryption" "# Under [mysqld] in my.cnf:
tls_version = TLSv1.3
tls_ciphersuites = TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256
innodb_encrypt_tables = ON
innodb_encryption_key_length = 256   # (MariaDB) or default_table_encryption=ON with keyring (MySQL)"
        fi
    fi

    if has_cmd redis-server; then
        for _rc in /etc/redis/redis.conf /etc/redis.conf /opt/homebrew/etc/redis.conf; do
            [ -r "$_rc" ] || continue
            if grep -Eq '^[[:space:]]*tls-port[[:space:]]+[1-9]' "$_rc" 2>/dev/null && \
               ! grep -Eq '^[[:space:]]*tls-protocols[[:space:]]+"?TLSv1\.3"?' "$_rc" 2>/dev/null; then
                warn "Redis ($_rc) has TLS enabled without restricting tls-protocols to TLSv1.3."
                add_remediation "redis-pqc" "Redis TLS 1.3 + 256-bit Ciphersuites ($_rc)" "tls-protocols \"TLSv1.3\"
tls-ciphersuites \"TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256\""
            fi
        done
    fi
}
check_storage_and_dbs

# ==============================================================================
# 7. PKI, Certificates, Code Signing & Modern Hashing (Controls 7, 8, 9, 10)
# ==============================================================================
section "7. PKI, Local Certificates, Software Signing & Hash Utilities"

check_pki_and_signing() {
    # 7a. Inspect deployed local server certificates (Let's Encrypt, /etc/nginx, ~/.pki)
    if has_cmd openssl; then
        local cert
        for cert in /etc/letsencrypt/live/*/cert.pem /etc/ssl/private/*.crt "$REAL_HOME/.pki"/*.crt "$REAL_HOME/.pki"/*.pem; do
            [ -r "$cert" ] || continue
            local ctext pub_alg rsa_bits curve sig_alg
            ctext=$(openssl x509 -in "$cert" -noout -text 2>/dev/null || true)
            [ -z "$ctext" ] && continue
            pub_alg=$(printf '%s\n' "$ctext" | awk -F: '/Public Key Algorithm:/{gsub(/^[ \t]+/,"",$2); print $2; exit}')
            sig_alg=$(printf '%s\n' "$ctext" | awk -F: '/Signature Algorithm:/{gsub(/^[ \t]+/,"",$2); print $2; exit}')

            if printf '%s' "$sig_alg" | grep -qiE 'sha1|md5'; then
                fail "Certificate $cert uses broken signature hash ($sig_alg)!"
            fi

            case "$(lowercase "$pub_alg")" in
                *ml-dsa*|*mldsa*|*slh-dsa*|*slhdsa*|*dilithium*|*sphincs*)
                    pass "Certificate $cert uses post-quantum signature key ($pub_alg)."
                    ;;
                *rsa*)
                    rsa_bits=$(printf '%s\n' "$ctext" | sed -nE 's/.*Public-Key:[[:space:]]*\(([0-9]+) bit\).*/\1/p' | head -n 1)
                    if [ "${rsa_bits:-0}" -lt 3072 ] 2>/dev/null; then
                        fail "Certificate $cert uses RSA-${rsa_bits} (< 3072-bit floor) — migrate internal PKI to ML-DSA or public certs to P-384/RSA-3072+!"
                        add_remediation "cert-upgrade" "Migrate TLS Certificates to ML-DSA (Internal) or P-384 (Public WebPKI)" "# For internal PKI / mTLS (OpenSSL 3.5+):
openssl genpkey -algorithm ML-DSA-87 -out internal-ca.key
openssl req -x509 -new -key internal-ca.key -days 365 -out internal-ca.crt

# For public Let's Encrypt / Certbot certs where browsers don't trust ML-DSA yet (Control 10 transitional floor):
sudo certbot renew --key-type ecdsa --elliptic-curve secp384r1 --force-renewal"
                    else
                        warn "Certificate $cert uses classical RSA-${rsa_bits} (acceptable transitional floor only where ML-DSA/SLH-DSA is unsupported)."
                    fi
                    ;;
                *ec*|*ed25519*)
                    curve=$(printf '%s\n' "$ctext" | awk -F: '/ASN1 OID:|NIST CURVE:/{gsub(/^[ \t]+/,"",$2); print $2; exit}')
                    if printf '%s' "$curve" | grep -qiE 'secp384r1|P-384'; then
                        warn "Certificate $cert uses ECDSA P-384 (acceptable CNSA transitional floor where ML-DSA is unsupported)."
                    else
                        fail "Certificate $cert uses classical curve ($pub_alg ${curve:-}) — migrate internal PKI to ML-DSA/SLH-DSA or public certs to P-384!"
                        add_remediation "cert-upgrade" "Migrate TLS Certificates to ML-DSA (Internal) or P-384 (Public WebPKI)" "# For internal PKI / mTLS (OpenSSL 3.5+):
openssl genpkey -algorithm ML-DSA-87 -out internal-ca.key
openssl req -x509 -new -key internal-ca.key -days 365 -out internal-ca.crt

# For public Let's Encrypt / Certbot certs where browsers don't trust ML-DSA yet (Control 10 transitional floor):
sudo certbot renew --key-type ecdsa --elliptic-curve secp384r1 --force-renewal"
                    fi
                    ;;
            esac
        done
    fi

    # 7b. Git commit/release signing & software signing guidance (Control 8)
    if has_cmd git; then
        local git_sign git_fmt git_key
        git_sign=$(git config --file "$REAL_HOME/.gitconfig" commit.gpgsign 2>/dev/null || echo "")
        git_fmt=$(git config --file "$REAL_HOME/.gitconfig" gpg.format 2>/dev/null || echo "openpgp")
        git_key=$(git config --file "$REAL_HOME/.gitconfig" user.signingkey 2>/dev/null || echo "")
        if [ "$git_sign" = "true" ]; then
            if printf '%s' "$git_key" | grep -qi 'mldsa'; then
                pass "Git commit signing uses hybrid post-quantum SSH key ($git_key)."
            else
                warn "Git commit signing uses classical key (gpg.format=$git_fmt) — transition release/artifact signing to ML-DSA, SLH-DSA, or HSM-backed LMS/HSS/XMSS."
                add_remediation "code-signing-pqc" "Software, Firmware & Git Release Signing (Controls 8 & 9)" "# 1. Sign Git commits/tags with hybrid PQ SSH key (OpenSSH 10.5+):
git config --global gpg.format ssh
git config --global user.signingkey $REAL_HOME/.ssh/id_mldsa44_ed25519.pub
git config --global commit.gpgsign true

# 2. Sign software artifacts with stateless FIPS 204/205 (ML-DSA-87 or SLH-DSA-SHA2-256s via OpenSSL 3.5+):
openssl genpkey -algorithm SLH-DSA-SHA2-256s -out release-slhdsa.key
openssl pkey -in release-slhdsa.key -pubout -out release-slhdsa.pub
openssl pkeyutl -sign -inkey release-slhdsa.key -rawin -in artifact.tar.zst -out artifact.tar.zst.sig
sha512sum artifact.tar.zst > artifact.tar.zst.sha512   # (or: b3sum artifact.tar.zst)

# 3. For firmware/hardware signing (CNSA 2.0): use stateful hash-based LMS / HSS / XMSS / XMSS-MT
#    with SHA-256 or 256-bit SHAKE256 strictly inside a hardware HSM/token so state indices never repeat."
            fi
        else
            info "Git commit signing is not enabled in $REAL_HOME/.gitconfig (if you ship software/firmware, sign artifacts with LMS/XMSS or SLH-DSA/ML-DSA + SHA-512/BLAKE3)."
        fi
    fi

    if has_cmd cosign; then
        info "Sigstore 'cosign' detected — supplement classical Fulcio/ECDSA signatures with detached OpenSSL ML-DSA-87 / SLH-DSA-SHA2-256s release signatures."
    fi

    # 7c. Modern Hash CLI Utilities (SHA-512, SHA-3/SHAKE256, BLAKE2b, BLAKE3)
    if has_cmd sha512sum || has_cmd shasum; then
        pass "SHA-384 / SHA-512 digest tools available."
    fi
    if has_cmd b2sum; then
        pass "BLAKE2b ('b2sum') digest utility installed."
    fi
    if has_cmd b3sum; then
        pass "BLAKE3 ('b3sum') digest utility installed."
    else
        info "'b3sum' (BLAKE3) is not installed (optional fast quantum-safe cryptographic hash CLI: '$(pkg_install_hint b3sum)')."
    fi

    # 7d. Host Firewall / Network Isolation for Legacy Classical Fallbacks (Control 10)
    if [ "$OS_FAMILY" = "macos" ] && [ -x /usr/libexec/ApplicationFirewall/socketfilterfw ]; then
        local fw_state
        fw_state=$(/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate 2>/dev/null || echo "")
        if printf '%s' "$fw_state" | grep -qi 'enabled'; then
            pass "macOS Application Firewall is enabled (helps isolate non-PQC fallback services)."
        else
            warn "macOS Application Firewall is disabled — enable it to isolate any legacy RSA-3072/P-384 services."
            add_remediation "macos-firewall" "Enable macOS Firewall to Isolate Legacy Services (Control 10)" "sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on
sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setstealthmode on"
        fi
    elif [ "$OS_FAMILY" = "linux" ]; then
        local fw_active=0
        if has_cmd systemctl; then
            for _fws in nftables ufw firewalld iptables; do
                if systemctl is-active --quiet "$_fws" 2>/dev/null; then
                    fw_active=1
                    pass "Linux host firewall service '$_fws' is active (use it to restrict/isolate any RSA-3072/P-384 fallback endpoints)."
                    break
                fi
            done
        fi
        if [ "$fw_active" -eq 0 ]; then
            warn "No active Linux host firewall service (nftables/ufw/firewalld) detected — enable host firewalling to isolate any non-PQC legacy services."
            add_remediation "linux-firewall" "Enable Host Firewall to Isolate Non-PQC Legacy Services (Control 10)" "# Enable nftables or ufw so any service still relying on RSA-3072 / ECDSA P-384 is strictly isolated:
sudo systemctl enable --now nftables   # (or: sudo ufw default deny incoming && sudo ufw enable)"
        fi
    fi
}
check_pki_and_signing

# ==============================================================================
# 8. Credential Exposure Inventory & Rotation Check (Control 6)
# ==============================================================================
section "8. Credential Stores Inventory (Rotate After Enabling PQC Transport)"

check_credentials_inventory() {
    # Metadata-only check — NEVER reads or prints secret contents!
    local found_stores=()
    local p label

    for entry in \
        "$REAL_HOME/.ssh:SSH private/authorized keys (~/.ssh)" \
        "$REAL_HOME/.aws/credentials:AWS CLI credentials (~/.aws/credentials)" \
        "$REAL_HOME/.config/gcloud:Google Cloud SDK tokens (~/.config/gcloud)" \
        "$REAL_HOME/.kube/config:Kubernetes kubeconfig tokens/certs (~/.kube/config)" \
        "$REAL_HOME/.docker/config.json:Docker registry auth (~/.docker/config.json)" \
        "$REAL_HOME/.npmrc:NPM registry tokens (~/.npmrc)" \
        "$REAL_HOME/.pypirc:PyPI upload tokens (~/.pypirc)" \
        "$REAL_HOME/.netrc:Plaintext .netrc credentials (~/.netrc)" \
        "$REAL_HOME/.git-credentials:Stored Git HTTPS credentials (~/.git-credentials)" \
        "$REAL_HOME/.config/gh/hosts.yml:GitHub CLI auth token (~/.config/gh/hosts.yml)" \
        "$REAL_HOME/.terraform.d/credentials.tfrc.json:Terraform Cloud token (~/.terraform.d)"
    do
        p="${entry%%:*}"
        label="${entry#*:}"
        if [ -e "$p" ]; then
            found_stores+=("$label")
        fi
    done

    if [ "${#found_stores[@]}" -gt 0 ]; then
        warn "Found ${#found_stores[@]} local credential store(s) whose secrets may have traversed pre-PQC TLS/SSH:"
        local item
        local rot_list=""
        for item in "${found_stores[@]}"; do
            printf '         - %s\n' "$item"
            rot_list="${rot_list}  - ${item}
"
        done
        add_remediation "credential-rotation" "Rotate Credentials Previously Sent Over Classical SSH/TLS (Control 6)" "# IMPORTANT: Harden SSH (mlkem768x25519-sha256) and TLS 1.3 (X25519MLKEM768) FIRST, then rotate:
${rot_list}# Also rotate database passwords, VPN static keys, and web session tokens, and prefer FIDO2 passkeys/hardware keys."
    else
        pass "No common plaintext CLI credential files detected in $REAL_HOME."
    fi
}
check_credentials_inventory

# ==============================================================================
# Summary & Tailored Remediation Playbook
# ==============================================================================
section "Audit Summary"
printf '  %sPASS%s : %d\n' "$C_GREEN" "$C_RESET" "$COUNT_PASS"
printf '  %sWARN%s : %d\n' "$C_YELLOW" "$C_RESET" "$COUNT_WARN"
printf '  %sFAIL%s : %d\n' "$C_RED" "$C_RESET" "$COUNT_FAIL"
printf '  %sINFO%s : %d\n' "$C_CYAN" "$C_RESET" "$COUNT_INFO"

if [ "${#REMED_KEYS[@]}" -gt 0 ]; then
    section "Specific Remediation & Configuration Steps for This System"
    idx=1
    total="${#REMED_KEYS[@]}"
    i=0
    while [ "$i" -lt "$total" ]; do
        printf '\n%s[%d/%d] %s%s\n' "$C_BOLD" "$idx" "$total" "${REMED_TITLES[$i]}" "$C_RESET"
        printf '%s------------------------------------------------------------------------------%s\n' "$C_DIM" "$C_RESET"
        printf '%s\n' "${REMED_BODIES[$i]}"
        i=$((i + 1))
        idx=$((idx + 1))
    done
else
    printf '\n%sAll audited components on this system meet PQC hardening checks!%s\n' "$C_GREEN" "$C_RESET"
fi

printf '\n'
if [ "$COUNT_FAIL" -gt 0 ]; then
    exit 2
elif [ "$COUNT_WARN" -gt 0 ]; then
    exit 1
else
    exit 0
fi
