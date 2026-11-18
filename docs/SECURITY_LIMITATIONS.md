# BootGuard: Security Boundaries & Technical Limitations

**Classification:** Honest Security Disclosure  
**Target Platform:** BOSS GNU/Linux  

---

## 1. What BootGuard Does NOT Do

1. **Not a Kernel Rootkit Detector:**
   BootGuard executes as a standard Linux userspace process (Python 3 runtime). If the Linux kernel itself is compromised (e.g., direct kernel object manipulation, malicious eBPF programs, or rogue Loadable Kernel Modules), the kernel can deceive userspace system calls (`open`, `read`, `stat`, `lstat`). BootGuard cannot guarantee detection against an active kernel rootkit.

2. **Not Root-Proof or Tamper-Proof Against Unrestricted Privileges:**
   On a Linux system, an adversary who obtains unrestricted `root` (UID 0) privileges can terminate monitoring daemons, read private HMAC keys residing on the filesystem, and rewrite local SQLite databases.
   - *Mitigation:* While BootGuard restricts filesystem permissions (`0700` for `/var/lib/bootguard`, `0600` for keys), true cryptographic tamper-resistance requires hardware isolation (TPM NVRAM / sealed keys) or remote attestation.

3. **Not an Active Prevention System (No Inline Blocking):**
   BootGuard is an **intelligence, detection, and explainability layer**. It observes, audits, and calculates risk scores. It does not actively block system calls, intercept memory writes, or prevent a malicious process from writing to `/boot` in real time. Inline enforcement is the domain of Linux Security Modules (SELinux, AppArmor) or IMA appraisal (`ima_appraise=enforce`).

4. **Cryptographic Hashes Prove Content Match, Not Baseline Legitimacy:**
   A SHA-256 hash match only proves that the current file contents match the baseline. If an initial baseline was generated on an already-compromised machine, the integrity engine will faithfully verify the compromised state as "trusted". An explicit, authenticated re-baselining procedure is mandatory upon clean installation.

5. **Package Correlation Is Strong Evidence, Not Absolute Authorization Proof:**
   A file change correlated with an active `dpkg` transaction is categorized as `EXPECTED` with discounted risk. However, a malicious package (.deb) crafted by an attacker will also trigger DPKG events. Correlation proves that the package manager performed the write, not that the package itself was benign. Furthermore, an active package lock alone does NOT prove authorization and is classified cautiously as `TRANSACTION_LOCK_UNCONFIRMED`.

6. **Trust Score Is a Policy Metric, Not a Statistical Probability:**
   The composite Boot Trust Score ($0$–$100$) is a deterministic heuristic indicator summarizing observed integrity findings and correlation evidence. It must never be interpreted as a statistically or mathematically validated probability of compromise.

7. **Eventual Consistency Limitation (Inotify Overflows & Scan Failures):**
   BootGuard pairs inotify filesystem watching with periodic full scans as a defense-in-depth mitigation against missed inotify events. However, this does not constitute a guaranteed consistency mechanism. If inotify buffer queues overflow during high-burst I/O, events are permanently lost by the kernel; if a subsequent periodic scan fails (due to I/O errors, unreadable directory structures, or process interruption), discrepancies remain unreconciled until an explicit complete scan succeeds.

---

## 2. Hardware Capability Limitations on Target Virtual Machines

- **VirtualBox BIOS/Legacy Mode:**
  Standard VirtualBox VM configurations frequently run in Legacy BIOS mode without UEFI or TPM 2.0 virtualization enabled. In such environments:
  - UEFI Secure Boot is reported as `NOT_SUPPORTED`.
  - TPM 2.0 device nodes (`/dev/tpm0`) and PCRs are reported as `UNAVAILABLE`.
  - BootGuard functions fully in deterministic software integrity mode, but explicitly discloses the absence of hardware-rooted trust.
