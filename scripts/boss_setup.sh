#!/usr/bin/env bash
# =============================================================================
#  BootGuard web app - one-time BOSS setup (run ONCE with sudo inside BOSS)
#
#    sudo bash /media/sf_BOSS-BootGuard/scripts/boss_setup.sh
#    sudo bash /media/sf_BOSS-BootGuard/scripts/boss_setup.sh --allow-update-demo
#
#  1. Snapshots the real /boot (including root-only grub.cfg) into the user's
#     BootGuard state dir, so the Attack Lab works on a complete, byte-identical copy.
#  2. --allow-update-demo: allows ONLY the exact command
#        apt-get install --reinstall -y <running-kernel-package>
#     without a password, so the "Legitimate update" scenario can run from the
#     web UI, and pre-downloads that package so no internet is needed later.
#  The real /boot is only read, never modified.
# =============================================================================
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
    echo "[!] Run with sudo: sudo bash $0 [--allow-update-demo]"; exit 1
fi
TARGET_USER="${SUDO_USER:-}"
if [ -z "$TARGET_USER" ] || [ "$TARGET_USER" = "root" ]; then
    echo "[!] Run via sudo from your normal user account (SUDO_USER is empty)."; exit 1
fi
HOME_DIR="$(getent passwd "$TARGET_USER" | cut -d: -f6)"
STATE="${BOOTGUARD_WEB_STATE:-$HOME_DIR/.bootguard-web}"
KVER="$(uname -r)"

echo "[*] Snapshotting /boot for user $TARGET_USER -> $STATE/snapshot/boot"
mkdir -p "$STATE/snapshot"
rm -rf "$STATE/snapshot/boot"
cp -a /boot "$STATE/snapshot/boot"
rm -rf "$STATE/snapshot/boot/lost+found"
# leftovers from earlier manual BootGuard tests are not part of the real boot chain
find "$STATE/snapshot/boot" -maxdepth 1 -name 'bootguard-*' -delete
cat > "$STATE/snapshot/SNAPSHOT_INFO" <<EOF
created=$(date -u +%Y-%m-%dT%H:%M:%S+00:00)
complete=1
missing=
EOF
# force a fresh lab + signed baseline on next start
rm -rf "$STATE/lab" "$STATE/baseline.json"
chown -R "$TARGET_USER":"$TARGET_USER" "$STATE"
echo "[+] Snapshot complete ($(find "$STATE/snapshot/boot" -type f | wc -l) files, grub.cfg included)"

leftovers=$(find /boot -maxdepth 1 -name 'bootguard-*' | wc -l)
if [ "$leftovers" -gt 0 ]; then
    echo "[i] Note: /boot contains $leftovers leftover 'bootguard-*' test files from earlier experiments."
    echo "    They are harmless; remove them with: sudo rm /boot/bootguard-*"
fi

if [ "${1:-}" = "--allow-update-demo" ]; then
    PKG="$(dpkg -S "/boot/vmlinuz-$KVER" | cut -d: -f1)"
    RULE="/etc/sudoers.d/bootguard-demo"
    echo "$TARGET_USER ALL=(root) NOPASSWD: /usr/bin/apt-get install --reinstall -y $PKG" > "$RULE.tmp"
    if visudo -cf "$RULE.tmp" >/dev/null; then
        install -m 0440 "$RULE.tmp" "$RULE"; rm -f "$RULE.tmp"
        echo "[+] Passwordless sudo allowed ONLY for: apt-get install --reinstall -y $PKG"
        echo "    (remove later with: sudo rm $RULE)"
    else
        rm -f "$RULE.tmp"; echo "[!] sudoers rule failed validation - not installed"; exit 1
    fi
    echo "[*] Pre-downloading $PKG so the demo works offline..."
    apt-get install --reinstall --download-only -y "$PKG" >/dev/null 2>&1 \
        && echo "[+] Package cached" || echo "[!] Download failed (no internet?) - the demo will need network"
fi

echo
echo "[+] Done. Restart the web app:  bash /media/sf_BOSS-BootGuard/scripts/run_webapp.sh"
