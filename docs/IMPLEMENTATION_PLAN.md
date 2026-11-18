# BootGuard: Implementation Plan & Verification Matrix

**Document Version:** 1.0  
**Methodology:** Test-Driven Development (TDD), Verification Gates, Safe Staging  

---

## 1. Phase Progression & Verification Gates

### Phase 1: Project Foundation & Baseline Tooling
- [x] Environment audit and host verification recorded in `docs/ENVIRONMENT_AUDIT.md`.
- [x] Research and literature review recorded in `docs/RESEARCH_REVIEW.md`.
- [x] Threat model and security boundaries recorded in `docs/THREAT_MODEL.md`.
- [x] System architecture documented in `docs/ARCHITECTURE.md`.
- [x] Implement core repository structure (`src/`, `config/`, `tests/`, `systemd/`).
- [x] Implement `requirements.txt` and `.gitignore`.
- [x] Verification Gate: All Python modules compile (`python -m compileall src`).

### Phase 2: Trusted Cryptographic Baseline
- [x] Implement `src/core/integrity.py`:
  - Streaming SHA-256 computation over 64KB chunks.
  - Safe POSIX metadata extraction (`mode`, `uid`, `gid`, `size`, `mtime`).
  - Path canonicalization with strict boundary enforcement.
  - Symlink handling without dereferencing target pointers.
- [x] Implement `src/core/baseline.py`:
  - Canonical JSON generation (RFC 8785).
  - HMAC-SHA256 baseline signing and verification.
  - Explicit baseline initialization and validation commands.
- [x] Verification Gate: `tests/test_integrity.py` and `tests/test_baseline.py` pass 100%.

### Phase 3: Change Detection & Contextual Correlation
- [x] Implement baseline difference scanner (detecting `ADDED`, `MODIFIED`, `DELETED`, `METADATA_CHANGED`).
- [x] Implement `src/core/correlation.py`:
  - Active DPKG/APT lock file detection (`/var/lib/dpkg/lock-frontend`).
  - `/var/log/dpkg.log` parsing with temporal window correlation ($\Delta t \le 120\text{s}$).
  - Classification into `EXPECTED_UPDATE`, `SUSPICIOUS_UNEXPECTED`, or `UNRESOLVED`.
- [x] Implement `src/core/risk.py` and `src/core/explain.py`:
  - Bounded 0–100 risk score calculation based on file role and correlation evidence.
  - Composite trust score ($100 - \text{penalties}$).
  - Deterministic human-readable explanation generation.
- [x] Verification Gate: `tests/test_correlation.py` and `tests/test_risk.py` pass 100%.

### Phase 4: Incident Storage, Timeline & Reporting
- [x] Implement `src/core/storage.py`:
  - SQLite database schema with WAL mode.
  - Tables: `scan_sessions`, `findings`, `correlation_records`, `audit_trail`.
  - Transaction safety and corruption recovery handling.
- [x] Implement JSON export and structured human-readable markdown reporting.
- [x] Verification Gate: `tests/test_storage.py` verifies ACID properties, rollback, and data recovery.

### Phase 5: Hardware & Linux Capability Auditor
- [x] Implement `src/core/capabilities.py`:
  - Non-destructive probe of TPM 2.0 (`/dev/tpm0`, `tpm2_pcrread`).
  - Probe of Linux IMA (`/sys/kernel/security/ima/`).
  - Probe of UEFI Secure Boot (`/sys/firmware/efi/efivars/`, `mokutil`).
  - Probe of Linux Audit framework (`auditctl -s`).
  - Return honest `AVAILABLE`, `DISABLED`, `UNAVAILABLE`, or `UNTESTED` states.
- [x] Verification Gate: Unit tests verify mock probe responses; live test records genuine host VM support.

### Phase 6: Systemd Service & CLI Integration
- [x] Implement `src/cli.py` with commands:
  - `bootguard baseline create`
  - `bootguard baseline verify`
  - `bootguard scan`
  - `bootguard audit-capabilities`
  - `bootguard report export`
- [x] Implement `systemd/bootguard.service` and `systemd/bootguard-scan.timer`.
- [x] Verification Gate: End-to-end command execution verifies correct exits and stdout/stderr formatting.

### Phase 7: Adversarial Security & Edge-Case Validation
- [x] Test symlink escape attacks (`tests/test_security.py`).
- [x] Test permission tampering on baseline and configuration.
- [x] Test corrupted database and malformed JSON baseline injection.
- [x] Test simulated high-burst filesystem writes and verify atomic updates.
- [x] Verification Gate: All security regression tests pass without false assertions.

### Phase 8: Final Documentation & VM Validation Report
- [x] Complete `docs/SECURITY_LIMITATIONS.md`.
- [x] Complete `docs/TEST_RESULTS.md`.
- [x] Complete `docs/DEMO_GUIDE.md`.
- [x] Complete `docs/KNOWN_ISSUES.md`.
- [x] Complete comprehensive `README.md`.
