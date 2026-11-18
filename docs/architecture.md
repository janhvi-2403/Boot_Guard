# BootGuard: System Architecture Specification

**Document Version:** 1.0  
**Target Operating System:** BOSS GNU/Linux 10.2 / Debian 12  
**Runtime Architecture:** Python 3 (Standard Library + Minimal Dependencies), SQLite, Systemd  

---

## 1. System Overview & Data Flow

BootGuard operates as an autonomous, local security intelligence service. It bridges raw low-level filesystem events with operating system context to provide transparent, explainable boot-chain integrity assurance.

```
+-------------------------------------------------------------------------+
|                               BOSS LINUX                                |
|                                                                         |
|  /boot filesystem        dpkg / apt logs & locks      systemd / journal |
+-----------+-------------------------+-------------------------+---------+
            |                         |                         |
            | inotify events          | package status          | unit status
            v                         v                         v
+-------------------------------------------------------------------------+
|                          BOOTGUARD DAEMON                               |
|                                                                         |
|  +------------------------+      +-----------------------------------+  |
|  | File Integrity Engine  |      |   System Context & Correlation    |  |
|  | - SHA-256 Hashing      |      |   - DPKG lock & transaction check |  |
|  | - Canonical traversal  |      |   - Process correlation (auditd)  |  |
|  | - Symlink safety checks|      |   - Temporal event window matching|  |
|  +-----------+------------+      +-----------------+-----------------+  |
|              |                                     |                    |
|              +------------------+------------------+                    |
|                                 |                                       |
|                                 v                                       |
|                  +------------------------------+                       |
|                  |     Event Analysis Engine    |                       |
|                  |   - Integrity Verdict (Det.) |                       |
|                  |   - Anomaly Classification   |                       |
|                  |   - Explainability Reasoner  |                       |
|                  +--------------+---------------+                       |
|                                 |                                       |
|                                 v                                       |
|                  +------------------------------+                       |
|                  |   Risk & Trust Score Engine  |                       |
|                  |   - Bounded Risk Score (0-100)|                      |
|                  |   - Composite Trust Score    |                       |
|                  +--------------+---------------+                       |
|                                 |                                       |
+---------------------------------+---------------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------------+
|                          STORAGE & ARTIFACTS                            |
|                                                                         |
|  SQLite Database                JSON Incident Reports  Console/Journal  |
|  (/var/lib/bootguard/events.db) (/var/lib/bootguard/)  (systemd-journal)|
+-------------------------------------------------------------------------+
```

---

## 2. Component Specifications

### 2.1 Core Integrity Engine (`src/core/integrity.py`)
- **Responsibility:** High-throughput, memory-safe file hashing and filesystem metadata collection.
- **Hashing Algorithm:** SHA-256 with 64KB chunk streaming.
- **Safety Measures:**
  - Evaluates files using `os.lstat()`.
  - Rejects symlink traversal outside designated roots.
  - Verifies file descriptors directly (`fstat`) to prevent TOCTOU substitution.

### 2.2 Baseline Subsystem (`src/core/baseline.py`)
- **Responsibility:** Deterministic creation, serialization, signing, and verification of reference integrity profiles.
- **Format:** Canonical JSON (RFC 8785 representation: sorted keys, compact separators).
- **Authentication:** HMAC-SHA256 signature verification over baseline canonical bytes using a locally protected machine key (`/var/lib/bootguard/keys/baseline.key`, permissions `0600`).
- **Policy:** Explicit re-baselining command with administrative audit logging.

### 2.3 Context & Correlation Subsystem (`src/core/correlation.py`)
- **Responsibility:** Differentiating administrative software maintenance from unauthorized modifications.
- **Data Sources:**
  - Active frontend lock status: `/var/lib/dpkg/lock-frontend`, `/var/lib/apt/lists/lock`.
  - Recent DPKG logs: `/var/log/dpkg.log` parsing within $\Delta t = 120\text{s}$ of file event.
  - Audit trail records when `auditd` or `auditctl` is active.

### 2.4 Risk & Explainability Engine (`src/core/risk.py`, `src/core/explain.py`)
- **Responsibility:** Translating multi-dimensional event indicators into bounded risk levels (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) and human-readable evidence strings.
- **Scoring Rubric:**
  - Hash discrepancy on kernel image: +40 points
  - Hash discrepancy on bootloader config: +30 points
  - Absence of corresponding package transaction: +20 points
  - Modification during off-hours or unexpected process: +10 points
- **Composite Trust Score:** Computed as $100 - \min(100, \sum \text{Risk Penalties})$.

### 2.5 Storage & Audit Subsystem (`src/core/storage.py`)
- **Responsibility:** ACID-compliant, crash-resilient incident logging.
- **Engine:** SQLite 3 with Write-Ahead Logging (WAL) mode enabled (`PRAGMA journal_mode=WAL`).
- **Schema:** Tracks scan sessions, baseline records, file events, and correlation evidence.

### 2.6 Capability Audit Subsystem (`src/core/capabilities.py`)
- **Responsibility:** Safe, non-destructive probe of host security infrastructure.
- **Probed Interfaces:**
  - `/sys/kernel/security/ima/` for IMA presence and policy.
  - `/dev/tpm0` / `/dev/tpmrm0` and `tpm2_pcrread` for TPM 2.0 availability.
  - `mokutil --sb-state` or `/sys/firmware/efi/efivars/` for UEFI Secure Boot.
  - `auditctl -s` for Linux Audit framework status.

---

## 3. Directory & File Organization

```
/
├── config/
│   └── bootguard.conf             # Default scanning and alerting parameters
├── docs/
│   ├── ARCHITECTURE.md           # This specification
│   ├── ENVIRONMENT_AUDIT.md      # Live VM capabilities and host configuration
│   ├── IMPLEMENTATION_PLAN.md    # Phased roadmap and verification gates
│   ├── RESEARCH_REVIEW.md        # Academic & primary documentation review
│   └── THREAT_MODEL.md           # Formal threat vectors and boundary definitions
├── src/
│   ├── __init__.py
│   ├── cli.py                    # Primary administrative command-line interface
│   ├── core/
│   │   ├── __init__.py
│   │   ├── baseline.py           # Baseline creation, signing, and migration
│   │   ├── capabilities.py       # Hardware and kernel security auditor
│   │   ├── correlation.py        # DPKG/APT and system event correlator
│   │   ├── explain.py            # Evidence justification generator
│   │   ├── integrity.py          # Cryptographic scanner and hasher
│   │   ├── monitor.py            # Event-driven filesystem watcher (inotify)
│   │   ├── risk.py               # Bounded scoring and trust calculation
│   │   └── storage.py            # SQLite incident database and schema manager
├── systemd/
│   ├── bootguard.service         # Systemd service unit for continuous monitoring
│   └── bootguard-scan.timer      # Periodic baseline reconciliation timer
└── tests/
    ├── __init__.py
    ├── conftest.py               # Isolated fixtures and temporary directories
    ├── test_baseline.py          # Baseline generation and signature tests
    ├── test_correlation.py       # Package update correlation tests
    ├── test_integrity.py         # File hashing and change detection tests
    ├── test_risk.py              # Scoring and explainability tests
    ├── test_security.py          # Symlink, TOCTOU, and traversal tests
    └── test_storage.py           # Database transaction and recovery tests
```
