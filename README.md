# `pqc-audit`

**Zero-dependency Post-Quantum Cryptography (PQC) readiness auditor and remediation generator for Linux and macOS.**

`pqc-audit.sh` inspects installed cryptographic libraries, active daemons, client configurations, SSH keys, TLS certificates, VPN tunnels, backup tools, and full-disk encryption against NIST FIPS 203/204/205 (`ML-KEM`, `ML-DSA`, `SLH-DSA`) and CNSA 2.0 hardening guidelines—then outputs copy-pasteable upgrade commands and configuration snippets tailored to your exact OS and package manager.

---

## Why This Matters

Even before cryptanalytically relevant quantum computers arrive, **harvest now, decrypt later (HNDL)** collection puts classical key-exchange and asymmetric encryption schemes (`RSA`, `DH`, `ECDH`, `X25519`, `P-256`, `Ed25519`) at immediate risk whenever long-lived secrets cross the network or sit in encrypted archives.

Modern Linux distributions and macOS Tahoe (26+) already ship post-quantum primitives in OpenSSH 10.x, OpenSSL 3.5+/4.x, browsers, and VPN clients—but almost all of them leave **classical key-exchange fallbacks, AES-128 ciphers, or SHA-1 MACs enabled by default** for backward compatibility.

`pqc-audit.sh` finds those gaps across workstations and servers without installing agents or Python runtimes, and tells you exactly what to change on *that* machine without breaking connectivity.

---

## Features

- **Universal Linux & macOS portability** — Written in strict **Bash 3.2+** using POSIX `awk`/`sed`/`grep`. Runs out of the box on stock macOS (without triggering Xcode Command Line Tools prompts) and across Arch, Debian/Ubuntu, Fedora/RHEL/Rocky, openSUSE, Alpine, Void, Gentoo, and NixOS.
- **Strictly read-only & secret-safe** — Audits configurations, public keys, X.509 certificates, and block-device headers without modifying files or reading secret values from credential stores.
- **Distro- & OS-aware remediation** — Emits exact commands for the detected package manager (`pacman`, `apt`, `dnf`, `zypper`, `apk`, `xbps`, `brew`, `port`, `softwareupdate`) and only prints configuration steps for software actually installed on the host.
- **`sudo`-aware user resolution** — When run under `sudo` to inspect root-only resources (`sshd -T`, `/etc/wireguard/*.conf`, `cryptsetup luksDump`), automatically resolves `$SUDO_USER` so your real user's `~/.ssh`, `~/.gnupg`, and `~/.gitconfig` are still audited.
- **Automation-friendly exit codes** — Clean exit statuses (`0` pass, `1` warnings, `2` failures) and ANSI-stripped report export (`-o report.txt`) for fleet checks or CI.

---

## Quick Start

```bash
# Clone the repository
git clone https://github.com/victortrac/pqc-audit.git
cd pqc-audit

# Run a user-level audit with verbose check details
./pqc-audit.sh -v

# Run a full system audit (recommended: inspects sshd -T, /etc/wireguard/*.conf, and LUKS headers)
sudo ./pqc-audit.sh -v

# Save a plain-text report file while keeping colored terminal output
sudo ./pqc-audit.sh -v -o pqc-report.txt
```

### Audit a Remote Host Over SSH (Nothing to Install)

Because `pqc-audit.sh` is a single self-contained script, you can audit remote Linux or macOS hosts directly over SSH:

```bash
ssh user@remote-host 'bash -s -- -v' < ./pqc-audit.sh

# Or with root inspection when passwordless sudo is configured:
ssh user@remote-host 'sudo bash -s -- -v' < ./pqc-audit.sh
```

---

## What It Audits

| Section | Audited Components & Controls |
| :--- | :--- |
| **1. SSH Client, Server & Keys** | OpenSSH `10.0+` (`10.5+` for hybrid keys); active `KexAlgorithms` (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`) and classical KEX downgrade checks; `Ciphers` (256-bit `ChaCha20`/`AES-256` vs. `AES-128`); `MACs` (ETM SHA-2 vs. `SHA-1`/`UMAC-64`); `WarnWeakCrypto`; macOS `/usr/bin/ssh` PATH shadowing & `/etc/ssh/crypto.conf` overrides; `sshd` live config; `~/.ssh/*.pub` key algorithms (`mldsa44-ed25519` vs. `RSA < 3072`, `DSA`, classical `Ed25519`/`ECDSA`). |
| **2. System TLS 1.3, Web Servers & Browsers** | macOS 26+ `Network.framework` (`X25519MLKEM768`); OpenSSL `3.5+`/`4.x` vs. LibreSSL; `openssl.cnf` (`MinProtocol = TLSv1.3`, `SecP384r1MLKEM1024`/`X25519MLKEM768` groups, 256-bit `Ciphersuites`); RHEL/Fedora `update-crypto-policies`; `curl` TLS backend; **Nginx, Apache, Caddy, and HAProxy** configs; installed browsers. |
| **3. PGP, S/MIME & File Encryption** | GnuPG `2.5+` ML-KEM support; `~/.gnupg/gpg.conf` (`AES256` & `SHA512`/`SHA384` preferences, weak digest/cipher disabling); classical PGP/S-MIME email HNDL warnings; **`age` v1.3+** (`age-keygen -pq` `mlkem768x25519`). |
| **4. Encrypted Messaging** | **Signal Desktop** (`PQXDH + SPQR` & RingRTC `>= 2.72.0` patch reminder for `CVE-2026-113380`), **SimpleX Chat** (`PQDR + sntrup761`), and macOS **iMessage PQ3** + Contact Key Verification. |
| **5. VPNs & Encrypted Tunnels** | **WireGuard** live peers & `/etc/wireguard/*.conf` 256-bit `PresharedKey` verification; **Rosenpass** dynamic PQ PSK daemon; **Tailscale** version; **Mullvad** CLI (`Quantum resistant: on`); **OpenVPN** (`tls-crypt`, `tls-groups`, `AES-256-GCM`); **strongSwan / IPsec** (RFC 8784 PPK / IKEv2 ML-KEM & `AES-256-GCM`). |
| **6. Disk Encryption, Backups & Databases** | Linux **LUKS2** header inspection (`aes-xts-plain64` **512-bit** key = AES-256 vs. 256-bit XTS = AES-128, plus `argon2id`/`sha512`) & **ZFS** native encryption; macOS **FileVault** status & `XTS-AES-128` Secure Enclave caveat; **BorgBackup, Restic, Kopia, Duplicity**; **PostgreSQL, MySQL/MariaDB, and Redis** TLS 1.3 & at-rest encryption settings. |
| **7. PKI, Signing, Hashes & Isolation** | Local X.509 certificates (`/etc/letsencrypt`, `/etc/ssl`, `~/.pki`) checking `ML-DSA`/`SLH-DSA` vs. `P-384`/`RSA-3072+` transitional floors and weak signature hashes; Git commit signing (`mldsa44-ed25519`), `SLH-DSA`/`ML-DSA` artifact signing, and HSM-backed `LMS`/`HSS`/`XMSS` firmware guidance; `SHA-512`/`BLAKE2b`/`BLAKE3` (`b3sum`) CLI tools; Linux (`nftables`/`ufw`/`firewalld`) and macOS (`socketfilterfw`) host firewall checks to isolate legacy classical endpoints. |
| **8. Credential Rotation Inventory** | Metadata-only check for common CLI credential files (`~/.ssh`, `~/.aws/credentials`, `~/.config/gcloud`, `~/.kube/config`, `~/.docker/config.json`, `~/.npmrc`, `~/.pypirc`, `~/.netrc`, `~/.git-credentials`, `~/.config/gh/hosts.yml`, `~/.terraform.d`) that should be rotated *after* PQC transport is enabled. |

---

## Example Output

```text
==============================================================================
Post-Quantum Cryptography (PQC) System Audit v1.0.0
==============================================================================
  Host           : max (x86_64)
  OS             : Arch Linux (kernel: 7.3.6-arch1-1)
  Target User    : victor (home: /home/victor)
  Package Manager: pacman
  Privilege Mode : root (full system & disk header inspection enabled)

==============================================================================
1. SSH Client, Server & Keys (OpenSSH 10.0+ & Hybrid PQC KEX)
==============================================================================
  [PASS] Active ssh client (/usr/bin/ssh) is OpenSSH 10.6 (>= 10.0; mlkem768x25519-sha256 supported).
  [PASS] SSH client prefers hybrid post-quantum KEX first (mlkem768x25519-sha256).
  [FAIL] SSH client still allows classical KEX fallbacks (downgrade risk): mlkem768x25519-sha256,sntrup761x25519-sha512,...,curve25519-sha256,...
  [WARN] SSH client Ciphers list includes AES-128/192 or legacy modes: chacha20-poly1305@openssh.com,aes128-gcm@openssh.com,...
  [FAIL] RSA-2048 SSH key (< 3072-bit minimum) found: id_rsa.pub — rotate immediately.
...
==============================================================================
Audit Summary
==============================================================================
  PASS : 10
  WARN : 11
  FAIL : 3
  INFO : 5

==============================================================================
Specific Remediation & Configuration Steps for This System
==============================================================================

[1/6] OpenSSH Client & User Keys (/home/victor/.ssh/config)
------------------------------------------------------------------------------
# Harden SSH client in /home/victor/.ssh/config (disables classical KEX fallbacks & AES-128/SHA-1):
mkdir -p /home/victor/.ssh && chmod 700 /home/victor/.ssh
cat <<'EOF' >> /home/victor/.ssh/config
Host *
    KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,mlkem768nistp256-sha256
    Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes256-ctr
    MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
    WarnWeakCrypto yes
EOF
chmod 600 /home/victor/.ssh/config
```

---

## CLI Options & Exit Codes

| Option | Description |
| :--- | :--- |
| `-v`, `--verbose` | Show detailed version/configuration lines for passing checks as well |
| `-o`, `--output FILE` | Write an ANSI-stripped plain-text copy of the full report to `FILE` |
| `--no-color` | Disable ANSI colors on stdout |
| `-h`, `--help` | Display usage information |

| Exit Code | Meaning |
| :--- | :--- |
| `0` | All audited checks passed (no warnings or failures) |
| `1` | One or more `[WARN]` findings, zero `[FAIL]` findings |
| `2` | One or more `[FAIL]` findings require remediation |

---

## Installation

Copy `pqc-audit.sh` anywhere on your `PATH`:

```bash
# User-local install
install -m 755 ./pqc-audit.sh ~/bin/pqc-audit

# System-wide install (Linux / macOS)
sudo install -m 755 ./pqc-audit.sh /usr/local/bin/pqc-audit
```

---

## License

MIT
