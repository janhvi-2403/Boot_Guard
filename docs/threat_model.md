# BootGuard: Formal Threat Model & Security Boundaries

**Document Version:** 1.0  
**Classification:** Technical Security Architecture  
**Target Platform:** BOSS GNU/Linux 10.2 (Debian-derived)  

---

## 1. Security Domain & Functional Taxonomy

To ensure scientific honesty and prevent overclaiming, BootGuard explicitly distinguishes among six distinct security capabilities:

| Capability | Scope & Mechanism | BootGuard Status |
| :--- | :--- | :--- |
| **File Integrity Monitoring (FIM)** | Cryptographic verification (SHA-256) of static files against a trusted baseline record. | **Core Implemented Feature** |
| **Runtime Change Detection** | Asynchronous capture of filesystem write, rename, link, and delete operations via kernel event notifications (`inotify`). | **Core Implemented Feature** |
| **Contextual Event Correlation** | Associating file modification timestamps and PIDs with active package-management operations (`dpkg`, `apt`) and system logs. | **Core Implemented Feature** |
| **Boot-Chain Measurement** | Recording sequential execution hashes (UEFI &rarr; Shim &rarr; GRUB &rarr; Kernel &rarr; Initramfs) into TPM PCRs. | **Observed Capability** (Requires hardware/firmware support) |
| **Hardware-Backed Attestation** | Generating a cryptographic TPM Quote signed by an Attestation Identity Key (AIK) with a challenger nonce. | **Observed Capability** (Requires TPM 2.0) |
| **Prevention / Active Enforcement** | Intercepting and terminating unauthorized syscalls before disk commitment (e.g., AppArmor, SELinux, IMA appraisal). | **Out of Scope** (Detection & Intelligence Layer, Not Prevention) |

---

## 2. Threat Analysis & Security Boundaries

### Threat 1: Unauthorized Modification, Deletion, or Replacement of Boot Assets
- **Attack Scenario:** An attacker or malicious binary overwrites `/boot/vmlinuz-*` or replaces `/boot/grub/grub.cfg` with a trojaned bootloader configuration.
- **BootGuard Mitigation:** Cryptographic baseline verification computes SHA-256 digest, inode number, file size, modification timestamp, and POSIX permissions. Any hash discrepancy triggers an immediate high-severity finding.

### Threat 2: File Metadata & Permission Manipulation
- **Attack Scenario:** An attacker does not alter binary code, but changes permissions on a protected boot configuration file (e.g., `chmod 777 /boot/grub/grub.cfg` or altering owner to an unprivileged account).
- **BootGuard Mitigation:** Baseline stores numeric UID, GID, octal mode permissions, and symlink flags. Differences trigger an explicit `METADATA_CHANGED` finding.

### Threat 3: Symlink Attacks & Directory Traversal
- **Attack Scenario:** An attacker creates a symlink `/boot/vmlinuz-malicious -> /etc/shadow` or uses relative path traversal (`/boot/../etc/passwd`) to trick the integrity engine into reading or overwriting arbitrary system files.
- **BootGuard Mitigation:** 
  - Canonical path resolution (`os.path.realpath`, `Path.resolve()`) verifies all candidate paths remain strictly within approved target roots (`/boot`).
  - The scanner uses `os.lstat()` and `O_NOFOLLOW` flag semantics to inspect symlinks as independent link entities rather than dereferencing target pointers.

### Threat 4: Time-of-Check to Time-of-Use (TOCTOU) Race Conditions
- **Attack Scenario:** An attacker swaps a legitimate binary back into place during baseline verification, or replaces a verified file immediately after the scan concludes.
- **BootGuard Mitigation:** Continuous `inotify` event monitoring records in-flight modifications as they happen. In addition, file hashing opens the target file descriptor and stats the open descriptor (`fstat`) to ensure the hashed bytes correspond to the recorded metadata.

### Threat 5: Baseline Tampering & Signature Invalidation
- **Attack Scenario:** An adversary modifies `/boot/vmlinuz` and subsequently updates `/var/lib/bootguard/baseline.json` so the modification appears legitimate.
- **BootGuard Mitigation:** 
  - Baselines are deterministically formatted (sorted keys, RFC 8785 canonical JSON) and cryptographically authenticated (HMAC-SHA256 with an isolated key or digital signature).
  - The baseline store is placed in a root-restricted directory (`0700` permissions on `/var/lib/bootguard`).
  - *Acknowledged Boundary:* If an attacker has unrestricted root privileges, they can read any userspace key stored on disk. True tamper-proofing requires hardware-isolated key storage (TPM NVRAM / sealed keys) or remote verification.

### Threat 6: Database & Log Tampering by Root
- **Attack Scenario:** An attacker with root privileges purges incident logs (`/var/lib/bootguard/bootguard.db` or journal logs) to hide evidence of unauthorized changes.
- **BootGuard Mitigation:** BootGuard logs are emitted to local SQLite storage *and* forwarded to `systemd-journald` (which can be mirrored to a remote syslog collector). BootGuard explicitly documents that local userspace logs cannot withstand a compromised root kernel.

### Threat 7: Pre-Boot & Kernel-Level Attacks
- **Attack Scenario:** An adversary infects the UEFI firmware (bootkit) or compromises the running Linux kernel via a kernel rootkit (e.g., direct kernel memory manipulation).
- **BootGuard Boundary:** A userspace Python daemon cannot reliably detect a kernel that has been compromised underneath it. BootGuard relies on Secure Boot and TPM PCR measurements to audit boot integrity, and explicitly discloses that kernel rootkits can forge userspace system calls.

### Threat 8: Alert Fatigue from Legitimate System Updates
- **Threat:** Legitimate kernel updates (`apt upgrade linux-image-amd64`) trigger false-positive alerts, causing system administrators to ignore real security notifications.
- **BootGuard Mitigation:** The *Expected-Change Intelligence* engine queries active package manager locks (`/var/lib/dpkg/lock-frontend`) and inspects `/var/log/dpkg.log` within a correlation time window ($T_{\text{event}} - T_{\text{pkg}} < \Delta t$). Legitimate package operations are categorized as `EXPECTED` with a low risk score.

---

## 3. Explicit Security Rules & Assumptions

1. **Deterministic Authority:** Cryptographic hashes determine whether a file changed. Anomaly detection never overrides a cryptographic mismatch.
2. **Fail-Closed Baseline:** If a baseline file is missing, unreadable, or fails signature validation, the scanner refuses to run in trusted mode and raises a critical operational alert.
3. **Honest Capability Reporting:** If TPM 2.0, Secure Boot, or IMA are absent or disabled in the host VM, BootGuard reports them as `UNAVAILABLE` or `UNTESTED`. Synthetic or simulated success is prohibited.
