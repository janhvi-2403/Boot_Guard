#!/usr/bin/env bash
# =============================================================================
#  BootGuard - Guided Live Attack Demonstration (run INSIDE the BOSS Linux VM)
#
#  Safety: every attack is performed on a LAB COPY of the real /boot
#  (default: ~/bootguard-lab/boot). The real /boot is never modified, except
#  by the genuine "apt reinstall" in Act 8, which is a normal admin operation.
#
#  Usage (from the project root):
#     ./scripts/demo_live.sh setup     # do this BEFORE the presentation
#     ./scripts/demo_live.sh run       # the live, step-by-step demo
#     ./scripts/demo_live.sh cleanup   # remove the lab afterwards
#
#  Jump to a single act:  ./scripts/demo_live.sh act 3
# =============================================================================
set -u

PROJECT_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$PROJECT_ROOT" || exit 1

LAB="${LAB:-$HOME/bootguard-lab}"
BOOT="$LAB/boot"
STATE="$LAB/state"
KVER="$(uname -r)"
USER="${USER:-$(id -un)}"
BG="python3 -m src.cli"
SCAN_ARGS="--baseline $STATE/baseline.json --key $STATE/keys/baseline.key --db $STATE/bootguard.db"

R=$'\e[1;31m'; G=$'\e[1;32m'; Y=$'\e[1;33m'; B=$'\e[1;36m'; W=$'\e[1;37m'; N=$'\e[0m'

banner() {
    clear
    echo "${B}=====================================================================${N}"
    echo "${W}  $1${N}"
    echo "${B}=====================================================================${N}"
    shift
    for line in "$@"; do echo "  $line"; done
    echo
}
pause() { echo; read -rp "  ${Y}>> Press Enter to continue...${N}" _; }
run()   { echo "${Y}\$ $*${N}"; eval "$@"; }

# Print only the trust score + the finding block for one file (keeps output short)
scan_focus() {
    local target="$1" out
    out="$($BG scan $SCAN_ARGS 2>&1)"
    echo "$out" | grep -E "TRUST SCORE|OVERALL STATUS"
    echo "-----------------------------------------------------------"
    echo "$out" | awk -v t="/$target" 'BEGIN{RS=""} {
        n = split($0, L, "\n")
        show = 0
        for (i = 1; i <= n; i++) {
            if (L[i] ~ /File: /) show = (substr(L[i], length(L[i]) - length(t) + 1) == t)
            if (show) print L[i]
        }
    }'
}

make_lab() {
    echo "[*] Copying the REAL BOSS /boot into the lab ($BOOT) ..."
    rm -rf "$LAB"
    mkdir -p "$STATE/keys"
    sudo cp -a /boot "$BOOT"
    sudo chown -R "$USER":"$USER" "$BOOT"
    chmod -R u+w "$BOOT"
    rm -rf "$BOOT/lost+found" 2>/dev/null
}

make_baseline() {
    [ -f "$STATE/keys/baseline.key" ] || $BG baseline keygen --out "$STATE/keys/baseline.key"
    $BG baseline create --paths "$BOOT" --out "$STATE/baseline.json" \
        --key "$STATE/keys/baseline.key" --operator "$USER" \
        --notes "Trusted baseline for live demonstration"
}

# -----------------------------------------------------------------------------
act0() {
    banner "ACT 0 - Building the trusted baseline (cryptographic 'golden state')" \
        "We copy the real BOSS boot chain and record a SHA-256 fingerprint" \
        "of every file. The baseline is then SIGNED with HMAC-SHA256 so an" \
        "attacker cannot simply edit it."
    run "ls -l $BOOT | head -15"
    pause
    run "make_baseline"
    run "$BG baseline verify --baseline $STATE/baseline.json --key $STATE/keys/baseline.key"
    pause
}

act1() {
    banner "ACT 1 - Clean system scan" \
        "Proof that the lab files are the REAL BOSS kernel (same hash as /boot)," \
        "then the first scan: everything matches -> TRUSTED."
    run "sudo sha256sum /boot/vmlinuz-$KVER $BOOT/vmlinuz-$KVER"
    pause
    run "$BG scan $SCAN_ARGS"
    pause
}

act2() {
    banner "ACT 2 - ATTACK: Trojaned kernel (bootkit / rootkit persistence)" \
        "Real-world: attacker replaces or patches vmlinuz so malicious code" \
        "runs at ring 0 on every boot - before antivirus or any security tool." \
        "We change only ONE BYTE of a ~8 MB kernel."
    run "sha256sum $BOOT/vmlinuz-$KVER"
    run "printf 'X' | dd of=$BOOT/vmlinuz-$KVER bs=1 seek=4096 conv=notrunc status=none"
    run "sha256sum $BOOT/vmlinuz-$KVER"
    echo "  ${W}^ One byte changed -> completely different hash (avalanche effect).${N}"
    pause
    run "scan_focus vmlinuz-$KVER"
    pause
}

act3() {
    banner "ACT 3 - ATTACK: GRUB boot-parameter hijack" \
        "Real-world: adding 'init=/bin/bash' to the kernel command line gives" \
        "a ROOT SHELL at boot without any password. Other variants disable" \
        "security: 'apparmor=0', 'module.sig_enforce=0'."
    run "grep -m1 -n 'linux.*vmlinuz' $BOOT/grub/grub.cfg"
    run "sed -i '0,/\\(linux[[:space:]].*vmlinuz[^ ]*\\)/s//\\1 init=\\/bin\\/bash/' $BOOT/grub/grub.cfg"
    run "grep -m1 -n 'linux.*vmlinuz' $BOOT/grub/grub.cfg"
    pause
    run "scan_focus grub/grub.cfg"
    pause
}

act4() {
    banner "ACT 4 - ATTACK: Initramfs backdoor ('evil maid' attack)" \
        "Real-world: the kernel unpacks EVERY cpio archive appended to the" \
        "initramfs. An attacker appends a tiny archive containing a script that" \
        "runs before the root disk is mounted - e.g. to steal the disk" \
        "encryption password. (Our payload is harmless.)"
    mkdir -p "$LAB/evil/scripts/init-top"
    cat > "$LAB/evil/scripts/init-top/zz-backdoor" <<'EOF'
#!/bin/sh
# DEMO PAYLOAD (harmless). A real attacker would capture the LUKS passphrase here.
echo "backdoor executed" > /dev/null
EOF
    chmod +x "$LAB/evil/scripts/init-top/zz-backdoor"
    run "ls -l $BOOT/initrd.img-$KVER"
    if command -v cpio >/dev/null 2>&1; then
        run "(cd $LAB/evil && find . | cpio -o -H newc --quiet) >> $BOOT/initrd.img-$KVER"
    else
        echo "  (cpio not installed - appending payload bytes directly)"
        run "cat $LAB/evil/scripts/init-top/zz-backdoor >> $BOOT/initrd.img-$KVER"
    fi
    run "ls -l $BOOT/initrd.img-$KVER"
    pause
    run "scan_focus initrd.img-$KVER"
    pause
}

act5() {
    banner "ACT 5 - ATTACK: Rogue kernel dropped + evidence deleted" \
        "Attacker plants an extra kernel image (for a hidden boot entry) and" \
        "deletes System.map (used for kernel debugging / forensics)."
    run "cp $BOOT/vmlinuz-$KVER $BOOT/vmlinuz-$KVER.rescue"
    run "rm -f $BOOT/System.map-$KVER"
    pause
    run "scan_focus vmlinuz-$KVER.rescue"
    run "scan_focus System.map-$KVER | tail -n +3"
    pause
}

act6() {
    banner "ACT 6 - ATTACK: Permission tampering (preparing persistence)" \
        "Making a boot file world-writable lets ANY user modify it later." \
        "The content is unchanged - only metadata - yet BootGuard notices."
    run "ls -l $BOOT/config-$KVER"
    run "chmod 0666 $BOOT/config-$KVER"
    run "ls -l $BOOT/config-$KVER"
    pause
    run "scan_focus config-$KVER"
    pause
}

act7() {
    banner "ACT 7 - ATTACK: Covering tracks by editing the baseline" \
        "A smart attacker edits baseline.json so the trojan kernel's hash" \
        "looks 'trusted'. Without the HMAC key, the signature breaks."
    cp "$STATE/baseline.json" "$STATE/baseline.json.good"
    NEWHASH="$(sha256sum "$BOOT/vmlinuz-$KVER" | cut -d' ' -f1)"
    run "sed -i -E '0,/[0-9a-f]{64}/s//$NEWHASH/' $STATE/baseline.json"
    pause
    run "$BG baseline verify --baseline $STATE/baseline.json --key $STATE/keys/baseline.key"
    run "$BG scan $SCAN_ARGS"
    echo
    echo "  ${G}-> BootGuard refuses to trust a forged baseline.${N}"
    cp "$STATE/baseline.json.good" "$STATE/baseline.json"
    pause
}

act8() {
    banner "ACT 8 - LEGITIMATE UPDATE (the false-positive problem)" \
        "A normal admin re-installs the kernel package. /boot changes - but this" \
        "is NOT an attack. Classic integrity checkers raise an alarm anyway." \
        "BootGuard correlates the change with the dpkg transaction log." \
        "" \
        "First we reset the lab to a clean state with a fresh baseline."
    make_lab >/dev/null
    make_baseline >/dev/null
    PKG="$(dpkg -S "/boot/vmlinuz-$KVER" 2>/dev/null | cut -d: -f1)"
    PKG="${PKG:-linux-image-$KVER}"
    pause
    run "sudo apt-get install --reinstall -y $PKG"
    run "tail -n 4 /var/log/dpkg.log"
    run "sudo cp /boot/initrd.img-$KVER $BOOT/ && sudo cp /boot/grub/grub.cfg $BOOT/grub/ && sudo chown -R $USER:$USER $BOOT"
    echo
    run "scan_focus initrd.img-$KVER"
    echo
    echo "  ${G}-> Same kind of change as Act 4, but correlated with a real package"
    echo "     transaction: classified EXPECTED_PACKAGE_UPDATE.${N}"
    echo "  ${Y}(Go to Act 9 within ~60 seconds - it relies on this update window.)${N}"
    pause
}

act9() {
    banner "ACT 9 - HONEST LIMITATION: the 'piggyback' attack (future work)" \
        "What if an attacker modifies the kernel DURING a legitimate update" \
        "window? Time-based correlation alone would trust it."
    run "printf 'X' | dd of=$BOOT/vmlinuz-$KVER bs=1 seek=4096 conv=notrunc status=none"
    run "scan_focus vmlinuz-$KVER"
    echo
    echo "  ${R}-> Classified as expected: timing correlation is not proof.${N}"
    echo "  ${W}Next phase - Package Provenance Verification: compare the file's hash"
    echo "  with the hash inside the GPG-signed BOSS repository package, so"
    echo "  'expected' means cryptographically proven, not just 'close in time'.${N}"
    pause
}

act10() {
    banner "ACT 10 - Evidence, forensics & platform audit" \
        "Every finding is stored in a SQLite incident database for forensics." \
        "The capability audit reports hardware trust honestly."
    run "$BG report --db $STATE/bootguard.db --severity CRITICAL --limit 5"
    pause
    run "$BG audit-capabilities"
    pause
}

# -----------------------------------------------------------------------------
case "${1:-run}" in
    setup)
        make_lab
        make_baseline
        echo; echo "${G}[+] Lab ready at $LAB. Now run: ./scripts/demo_live.sh run${N}"
        echo "    Tip: pre-download the kernel package for Act 8 (no internet needed later):"
        echo "    sudo apt-get install --reinstall --download-only -y \$(dpkg -S /boot/vmlinuz-$KVER | cut -d: -f1)"
        ;;
    run)
        [ -d "$BOOT" ] || { make_lab; }
        for a in 0 1 2 3 4 5 6 7 8 9 10; do "act$a"; done
        banner "DEMO COMPLETE" "Scenarios shown: 6 attacks detected, 1 forgery blocked," \
            "1 legitimate update correctly trusted, 1 known limitation disclosed."
        ;;
    act)
        [ -d "$BOOT" ] || make_lab
        "act${2:?act number required}"
        ;;
    cleanup)
        rm -rf "$LAB"; echo "[+] Removed $LAB"
        ;;
    *)
        echo "Usage: $0 {setup|run|act N|cleanup}"; exit 1
        ;;
esac
