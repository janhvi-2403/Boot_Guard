# BootGuard: Technical Literature & Research Review

**Author/Architect:** Senior Linux Security Engineering Team  
**Date:** October 2026  
**Scope:** Kernel Integrity Measurement Architecture (IMA), Linux Audit Framework, TPM 2.0 Measured Boot, Secure Boot Chain, and Runtime Integrity Monitoring on BOSS GNU/Linux.

---

## 1. Verified Primary Research Analysis

### 1.1 XFilter: Granular IMA Policy Enforcement
- **Title:** *XFilter: An Extension of the Integrity Measurement Architecture Based on Fine-Grained Policies*
- **Authors:** Alan Litchfield and Weihua Du
- **Venue:** MDPI *Applied Sciences*, Vol. 13, Issue 10, Art. 6046 (May 2023). DOI: [10.3390/app13106046](https://doi.org/10.3390/app13106046)
- **Key Findings & Relevance to BootGuard:**
  - Standard Linux kernel IMA operates at the filesystem or security module (LSM) boundary, often requiring global policies that lead to measurement bloat or coarse-grained decisions.
  - XFilter introduces `XLabel` (handling fine-grained file-label parsing workflows) and `XList` (pseudo-file tracking for target path lists) to enforce file-level measurement granularity without excessive kernel overhead.
  - **BootGuard Implication:** In userspace security layers for BOSS Linux, global monitoring without path-specific filtering causes severe performance degradation and alert fatigue. BootGuard applies this lesson by defining a strictly bounded, versioned inventory of critical boot assets (`/boot/vmlinuz-*`, `/boot/initrd.img-*`, `/boot/grub/*`, `/boot/config-*`) rather than indiscriminate filesystem monitoring.

### 1.2 TPM-Attest: Remote Attestation & Nonce-Bound Integrity
- **Title:** *TPM-Attest: Hardware-Rooted Integrity Attestation as a Kernel-Level Anti-Cheat Alternative for Linux*
- **Authors:** Anudeep Gedela and Dr. A. Yaswanth (GITAM School of Technology)
- **Venue:** arXiv preprint arXiv:2609.20909 (September 2026).
- **Key Findings & Relevance to BootGuard:**
  - Examines the tension between privileged kernel modules and user privacy/stability on Linux. Demonstrates a userspace integrity attestation framework backed by TPM 2.0 quotes bound to server-issued nonces and an index-prefixed Merkle tree over the IMA measurement log.
  - Proves that incremental leaf caching keeps re-attestation latency under 3 seconds while providing deterministic cryptographic proof against replay attacks.
  - **BootGuard Implication:** BootGuard distinguishes between *local userspace observation* and *hardware-backed attestation*. A userspace monitor cannot attest to its own integrity without an external root of trust (TPM or remote verifier). When TPM 2.0 is present, BootGuard records PCR measurements; when absent, it explicitly marks attestation as unsupported rather than simulating a valid quote.

### 1.3 TPMSpy: Measured Boot Inconsistencies & Event Log Verification
- **Title:** *TPMSpy: Validation of Measured Boot Systems by Low-Level Tracing of TPM Usage*
- **Authors:** Roman Lacko and Petr Švenda (Masaryk University)
- **Venue:** European Symposium on Research in Computer Security (ESORICS) / arXiv:2609.05011 (September 2026).
- **Key Findings & Relevance to BootGuard:**
  - Conducted a longitudinal empirical evaluation across systemd releases 245 through 258, analyzing low-level TPM interactions and measured boot event logs.
  - Demonstrated that measured boot implementations exhibit significant divergence across distributions and service updates: user-space systemd measurements change unexpectedly across versions, causing silent attestation and disk-unlock failures.
  - **BootGuard Implication:** System updates legitimately alter boot stages. If an integrity system fails to correlate boot-chain measurements with package manager state (APT/DPKG updates, kernel hooks), it creates widespread administrative false alarms. BootGuard's *Expected-Change Intelligence* directly addresses this finding.

### 1.4 State of Linux Boot Integrity (ACM ARES 2024 Review)
- **Title:** *The State of Boot Integrity on Linux - a Brief Review*
- **Authors:** Robert Haas and Martin Pirker
- **Venue:** Proceedings of the 19th International Conference on Availability, Reliability and Security (ARES '24), July 2024. DOI: [10.1145/3664476.3670910](https://doi.org/10.1145/3664476.3670910)
- **Key Findings & Relevance to BootGuard:**
  - Systematically analyzes the Linux boot chain: UEFI firmware &rarr; Shim &rarr; GRUB2 &rarr; Linux Kernel &rarr; Initramfs &rarr; Systemd userspace.
  - Highlights major gaps: while UEFI Secure Boot verifies Shim and GRUB, initramfs verification and post-boot configuration files often lack continuous runtime verification once execution passes to userspace.
  - **BootGuard Implication:** BootGuard focuses specifically on the post-boot runtime vulnerability window, continuously monitoring kernel images, initramfs archives, and GRUB configuration files against unauthorized modifications.

---

## 2. Linux Kernel Subsystems & Primitives

### 2.1 Linux Integrity Measurement Architecture (IMA)
- **Architecture:** Kernel subsystem (`security/integrity/ima`) that measures, appends to an in-memory runtime measurement list, and extends TPM PCR 10 before file execution or mmap.
- **Limitation on Target VMs:** Often requires custom kernel build flags (`CONFIG_IMA=y`, `ima_policy=tcb`), which may not be enabled or configured by default in standard Debian/BOSS distributions.

### 2.2 Linux Audit Subsystem (`auditd` / `kauditd`)
- **Architecture:** Kernel-level event logger that captures syscalls (`execve`, `openat`, `rename`, `unlink`) with process PID, UID, auid, and SELinux/AppArmor context.
- **Relevance:** Serves as high-fidelity evidence for attributing file-modification events to specific package management processes (e.g., `apt-get`, `dpkg`) or interactive shells.

### 2.3 Filesystem Watchers (`inotify` vs. `fanotify`)
- **`inotify`:** Lightweight, inode-based userspace notification mechanism. Detects `IN_MODIFY`, `IN_CREATE`, `IN_DELETE`, `IN_MOVED_FROM`, `IN_MOVED_TO`. Cannot block execution; event queues can overflow under heavy I/O burst.
- **`fanotify`:** High-performance, supports directory watching with recursive capabilities and permission interception (`FAN_OPEN_PERM`), but requires `CAP_SYS_ADMIN`.
- **BootGuard Design Choice:** BootGuard pairs asynchronous filesystem monitoring with periodic full reconciliation scans (`bootguard-scan.timer`) as a defense-in-depth strategy. While this mitigates missed inotify overflow events, it does not provide an absolute guarantee of consistency if periodic scans are interrupted, corrupted, or fail due to filesystem errors.

---

## 3. Comparative Architectural Synthesis

| Dimension | AIDE / Tripwire | Linux IMA | TPM Remote Attestation | BootGuard |
| :--- | :--- | :--- | :--- | :--- |
| **Execution Context** | Scheduled Cron (Batch) | Kernel hook on file access | External Verifier + TPM PCR | Continuous daemon + periodic reconciliation |
| **Alert Trigger** | Binary (Hash changed) | Audit log or execution denial | PCR mismatch on Quote | Contextual Risk Score (0–100) |
| **Update Awareness** | None (manual re-init) | Policy-bound / IMA appraisal | Strict PCR break | Correlates DPKG/APT transactions |
| **Explainability** | Diff listing | Measurement entry | PCR digest mismatch | Deterministic justification reasons |
| **Resource Overhead** | High during full scan | Minimal per-syscall | Hardware latency | Bounded (< 50MB RAM, event-driven) |
