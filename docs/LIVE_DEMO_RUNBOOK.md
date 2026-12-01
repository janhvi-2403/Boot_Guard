# BootGuard – Live Demo Runbook (Presenter Script)

Total time: **about 15 minutes**: 3 min intro, 10 min live demo, 2 min results and future work. Keep 5 extra minutes for questions.

---

## A. Tonight: preparation checklist

Do every step tonight and do one **full rehearsal**. Don't skip it.

1. Start the BOSS VM. Open a terminal and **set a large font** (Ctrl + `+` a few times). Use a dark background and a maximized window.
2. Copy the latest project into the VM (the shared-folder method from `NATIVE_LINUX_VALIDATION.md`):
   ```bash
   cp -r /media/sf_BOSS-BootGuard/{src,scripts,dashboard,config} ~/BootGuard-linux-test/
   cd ~/BootGuard-linux-test
   sed -i 's/\r$//' scripts/demo_live.sh      # removes Windows line endings, just in case
   ```
3. Build the lab. This copies the real `/boot` into `~/bootguard-lab` and creates the signed baseline:
   ```bash
   bash scripts/demo_live.sh setup
   ```
4. Pre-download the kernel package for Act 8, so the demo doesn't depend on Wi-Fi:
   ```bash
   sudo apt-get install --reinstall --download-only -y $(dpkg -S /boot/vmlinuz-$(uname -r) | cut -d: -f1)
   ```
5. Run `sudo true` just before the demo, so you aren't typing a password in front of your teacher.
6. **Full rehearsal:** `bash scripts/demo_live.sh run`. Afterwards, run `setup` again to reset the lab.
7. Optional: have the web dashboard ready on your Windows laptop (`python -m src.cli dashboard`) as the visual finale or backup.
8. Have the slide/diagram of the architecture (README diagram) open in another window.

> Safety: all attacks modify **only the lab copy** of `/boot`. The real system is never attacked. Act 8 does a genuine `apt reinstall` of the kernel, which is a normal admin operation.

---

## B. Opening (about 3 min) – what to say

**1. The problem (30 sec)**
> "The boot chain is the kernel, the initramfs and GRUB. It runs *before* any antivirus or security software. If an attacker modifies it, they control the whole system from the first second, and normal tools cannot see them. These attacks are called bootkits."

**2. Why this matters for India (30 sec)**
> "BOSS Linux by C-DAC is used across government systems. A tampered boot chain on a government machine means a fully compromised machine. I built BootGuard as an additional security-intelligence layer for BOSS."

**3. The key idea, i.e. what makes it different (1 min)**
> "A normal integrity checker only says *'file changed'*. But files in /boot also change during every legitimate kernel update, so admins get false alarms and start ignoring them. BootGuard asks **why** it changed. It correlates the change with package-manager activity, scores the risk, and explains its reasoning in plain language."

**4. Architecture (1 min)**: show the README diagram:
> "Cryptographic integrity engine (SHA-256 plus an HMAC-signed baseline) → context correlation with dpkg → risk & trust score → explainable report → SQLite forensic store."

---

## C. Live demo: `bash scripts/demo_live.sh run`

Press Enter to move through each step. Talk while the output is on screen.

| Act | What happens | What to SAY | What she SEES |
|---|---|---|---|
| **0** Baseline | Signed baseline of the real BOSS `/boot` | "This is the trusted golden state: a SHA-256 fingerprint of every boot file, signed with a 256-bit HMAC key." | `Baseline signature is VALID` |
| **1** Clean scan | Proves lab = real kernel, then scans | "Same hash as the real /boot, so these are genuine BOSS files." | **100/100 TRUSTED** |
| **2** Trojan kernel | 1 byte flipped in an ~8 MB kernel | "Only one byte changed, yet the hash is totally different. That's the avalanche effect, so even a tiny patch can't hide." | Hash changes → **60/100**, CRITICAL, risk 95 |
| **3** GRUB hijack | `init=/bin/bash` added | "With this, anyone at the keyboard gets a root shell at boot with no password." | **20/100**, GRUB CRITICAL |
| **4** Initramfs backdoor | cpio archive appended (evil-maid attack) | "The kernel unpacks appended archives, so this script would run before the disk is even mounted. Attackers use it to steal disk-encryption passwords." | **0/100**, initrd CRITICAL |
| **5** Rogue kernel + deletion | Extra kernel planted, System.map deleted | "It catches files that are **added** and **deleted**, not just modified." | ADDED + DELETED findings |
| **6** Permission tamper | `chmod 666` on a boot file | "The content is untouched, but making it world-writable is preparation for an attack. BootGuard checks metadata too." | Permission change reported |
| **7** Baseline forgery | Attacker edits baseline.json to hide the trojan | "A smart attacker edits our reference file. Without the secret key the signature breaks and BootGuard refuses to scan. **And if he deletes the key, it also refuses.** It fails closed." | `INVALID_SIGNATURE`, scan refused |
| **8** Legit update | Real `apt reinstall` of the BOSS kernel | "Now the important part. A *legitimate* update also changes /boot. A normal checker would raise a false alarm. BootGuard reads the dpkg log and sees it's a real package transaction." | `EXPECTED_PACKAGE_UPDATE`, low risk |
| **9** Limitation | Kernel tampered *during* the update window | "I attacked my own design. If the attacker strikes during an update, timing alone gets fooled. My next phase fixes this with **package provenance**: comparing against the hash inside the GPG-signed BOSS package." | Classified as expected (honest gap) |
| **10** Evidence | SQLite incident report + TPM/Secure Boot audit | "Every incident is stored for forensics. And it honestly reports that this VM has no TPM, so it doesn't fake hardware security." | Report list + capability audit |

> **Tip for Act 9:** go into it quickly after Act 8 (within about 1 minute), because it uses the same update window.

Optional finale: switch to the **web dashboard** on the laptop and click a couple of scenarios for the visual view. Say clearly: "the dashboard runs the same engine on a simulated workspace for visualization."

Optional proof of engineering: `python3 -m pytest -q` → **51 automated tests pass**.

---

## D. Closing (about 2 min)

**Results**
> "6 attack types detected, 1 forgery blocked, the legitimate update correctly trusted, and one limitation found and disclosed."

**Future work**, i.e. the research roadmap:
1. **Package provenance verification**: prove `/boot` files match the signed BOSS repository package. This fixes Act 9.
2. **Initramfs deep inspection**: unpack it and flag any file not owned by a BOSS package.
3. **Beyond /boot**: MBR/GRUB core sectors, `/proc/cmdline` versus grub.cfg, and kernel modules.
4. **TPM 2.0**: seal the signing key to boot measurements (VirtualBox 7 supports a virtual TPM).
5. **Formal evaluation** against AIDE: precision/recall, false-positive rate, detection latency, CPU/RAM.

> "My goal is to propose this as a contribution to the BOSS security ecosystem."

---

## E. Likely questions and answers

| Question | Answer |
|---|---|
| *Isn't this just Tripwire/AIDE?* | "Those only say *changed*. BootGuard adds context: is there a matching package transaction? It also gives a risk score, a plain-language explanation and a trust score. That's what cuts false alarms on legitimate updates (Act 8)." |
| *What if the attacker is root?* | "Root can kill any userspace tool. That's documented in SECURITY_LIMITATIONS.md. The real fix is hardware: sealing the key in a TPM. That's my Phase 4." |
| *What if he deletes the key?* | "The scan refuses to run. It fails closed (Act 7)." |
| *Why not just use Secure Boot?* | "Secure Boot checks signatures at boot time only and doesn't cover initramfs or grub.cfg on Debian-family systems. BootGuard monitors continuously and complements it. Many machines also run in BIOS mode, like this VM." |
| *Where is the AI?* | "There's an Isolation Forest anomaly model as a second opinion on top of the rules. Right now it's trained on synthetic data. The next step is training on real BOSS event data and measuring precision and recall." Be honest here; don't claim accuracy numbers. |
| *Does it slow the system?* | "It only hashes /boot, which is a few files. A scan takes about a second. Measuring CPU and RAM formally is in my evaluation plan." |
| *Is it real-time?* | "There's an inotify monitor module plus a systemd timer for periodic scans. Today's demo uses on-demand scans so you can see each step." |

---

## F. If something goes wrong

| Problem | Fix |
|---|---|
| `\r: command not found` | `sed -i 's/\r$//' scripts/demo_live.sh` |
| Act 8 apt fails (no internet) | Skip it with `bash scripts/demo_live.sh act 9`, and explain the legitimate-update concept using the dashboard's "legit update" scenario. |
| Lab looks messed up | `bash scripts/demo_live.sh setup` resets everything in about 5 seconds. |
| Want to show one act again | `bash scripts/demo_live.sh act 3` (any number 0–10) |
| VM won't start | Run the dashboard on Windows (`python -m src.cli dashboard`) and the CLI attacks from `docs/DEMO_GUIDE.md` in Git Bash. |
