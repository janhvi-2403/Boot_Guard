# BootGuard: Linux Boot & Runtime Integrity Security System

**BootGuard** is an open-source, real-time security intelligence layer developed for **BOSS GNU/Linux** (and Debian-derived distributions). It bridges the gap between static file integrity checking and runtime administrative context by correlating boot-chain modifications with package-management transactions, calculating bounded risk scores, and generating explainable security reports.

---

## Architecture & Data Flow

```text
                  +-----------------------------------+
                  |            BOSS LINUX             |
                  |                                   |
                  |  /boot files   dpkg logs & locks  |
                  +--------+----------------+---------+
                           |                |
                           v                v
                  +-----------------------------------+
                  |         BOOTGUARD ENGINE          |
                  |                                   |
                  |  [Cryptographic Integrity Engine] |
                  |  - SHA-256 chunked streaming      |
                  |  - POSIX metadata & symlink safety|
                  |                                   |
                  |  [Context & Correlation Engine]   |
                  |  - DPKG lock & transaction parser |
                  |  - Temporal window match (120s)   |
                  |                                   |
                  |  [Risk & Trust Score Engine]      |
                  |  - Bounded 0-100 risk score       |
                  |  - 0-100 System Trust Score       |
                  |  - Transparent reason codes       |
                  +-----------------+-----------------+
                                    |
                                    v
                  +-----------------------------------+
                  |         STORAGE & OUTPUT          |
                  |                                   |
                  |  - SQLite Incident Store (WAL)    |
                  |  - JSON Reports & Text Summaries  |
                  |  - Systemd Journal Integration    |
                  +-----------------+-----------------+
```

---

## Key Features

1. **Deterministic Cryptographic Baselines:**
   - Inventories files with SHA-256 digests and POSIX metadata (`mode`, `uid`, `gid`, `size`, `mtime`).
   - Serializes baselines using RFC 8785 canonical JSON.
   - Signs baselines using HMAC-SHA256 with root-protected keys (refuses silent key auto-creation).
2. **Expected-Change Intelligence:**
   - Distinguishes routine package upgrades (`apt upgrade linux-image-amd64`) from unauthorized out-of-band modifications.
   - Evaluates active DPKG lock files and `/var/log/dpkg.log` timestamps (accounting for timezone differences).
   - Treats unconfirmed transaction locks with caution (`is_expected: False`).
3. **Bounded Risk & Composite Trust Score:**
   - Evaluates asset criticality (Kernel, GRUB, Initramfs), change categories, and metadata diffs.
   - Computes a composite **Boot Trust Score (0–100)** with clear thresholds (`TRUSTED`, `ELEVATED_RISK`, `INVESTIGATION_REQUIRED`).
4. **Explainable AI / Reason Codes:**
   - Every alert includes transparent administrative justification reasons explaining *why* an event was flagged.
5. **Hardware Capability Auditing:**
   - Probes host TPM 2.0, UEFI Secure Boot, Linux IMA, and Auditd without destructive operations.

---

## Quickstart & Usage

### 1. Requirements & Installation
BootGuard core relies strictly on the **Python 3 standard library** and **SQLite3**.
```bash
# Clone repository
git clone https://github.com/janhvi-2403/Boot_Guard.git
cd Boot_Guard

# Optional: install development/test dependencies
pip install -r requirements.txt
```

### 2. Administrative Commands
```bash
# 1. Explicitly generate an HMAC key
python3 -m src.cli baseline keygen --out /var/lib/bootguard/keys/baseline.key

# 2. Create and sign a baseline
python3 -m src.cli baseline create --paths /boot --out /var/lib/bootguard/baseline.json --key /var/lib/bootguard/keys/baseline.key

# 3. Verify baseline cryptographic signature
python3 -m src.cli baseline verify --baseline /var/lib/bootguard/baseline.json --key /var/lib/bootguard/keys/baseline.key

# 4. Perform an integrity scan
python3 -m src.cli scan --baseline /var/lib/bootguard/baseline.json --key /var/lib/bootguard/keys/baseline.key

# 5. Probe host security capabilities (TPM, Secure Boot, IMA, Audit)
python3 -m src.cli audit-capabilities

# 6. Query stored incident records
python3 -m src.cli report --severity CRITICAL
```

---

## Running the Test Suite

```bash
# Execute unit, integration, and security tests
python3 -m pytest -v tests
```
The 28-test suite validates:
- Cryptographic hashing and metadata extraction
- Canonical JSON serialization and HMAC-SHA256 verification
- Adversarial file replacement, deletion, and joint metadata tampering detection
- Symlink traversal and path escape prevention
- Package manager correlation, timezone normalization, and risk engine scoring
- SQLite transaction safety, query bounding, and corruption handling

---

## Documentation Index

- [Native Linux Validation Guide](docs/NATIVE_LINUX_VALIDATION.md)
- [Post-Implementation Security Audit](docs/POST_IMPLEMENTATION_AUDIT.md)
- [Environment Audit](docs/ENVIRONMENT_AUDIT.md)
- [Research Review](docs/RESEARCH_REVIEW.md)
- [Threat Model & Security Boundaries](docs/THREAT_MODEL.md)
- [System Architecture Specification](docs/ARCHITECTURE.md)
- [Implementation Plan & Verification Matrix](docs/IMPLEMENTATION_PLAN.md)
- [Security Limitations & Disclosures](docs/SECURITY_LIMITATIONS.md)
- [Test Results Report](docs/TEST_RESULTS.md)
- [Step-by-Step Demonstration Guide](docs/DEMO_GUIDE.md)
- [Known Issues & Notes](docs/KNOWN_ISSUES.md)

---

## License

Apache License 2.0. Developed as an open-source security intelligence enhancement for BOSS GNU/Linux.
