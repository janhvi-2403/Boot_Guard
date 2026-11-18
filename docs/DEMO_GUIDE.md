# BootGuard: Step-by-Step Live Demonstration Guide

This guide demonstrates BootGuard's end-to-end functionality safely using isolated temporary directories without risking system instability on live OS files.

---

## 1. Setup Isolated Test Environment

Create an isolated demonstration directory structure:
```bash
# 1. Create a simulated boot directory and state directory
mkdir -p /tmp/bg_demo/boot/grub
mkdir -p /tmp/bg_demo/state/keys

# 2. Populate simulated boot assets
echo "GENUINE_KERNEL_VMLINUZ_IMAGE_BYTES_123" > /tmp/bg_demo/boot/vmlinuz-6.1.0-demo
echo "GENUINE_INITRAMFS_ARCHIVE_BYTES_456" > /tmp/bg_demo/boot/initrd.img-6.1.0-demo
echo "menuentry 'BOSS Linux' { linux /vmlinuz; }" > /tmp/bg_demo/boot/grub/grub.cfg
```

---

## 2. Explicit Key Generation & Baseline Creation

```bash
# Step 2a: Explicitly generate a 256-bit HMAC key
python3 -m src.cli baseline keygen \
  --out /tmp/bg_demo/state/keys/baseline.key

# Step 2b: Create and sign baseline using the generated key
python3 -m src.cli baseline create \
  --paths /tmp/bg_demo/boot \
  --out /tmp/bg_demo/state/baseline.json \
  --key /tmp/bg_demo/state/keys/baseline.key \
  --operator "admin_demo" \
  --notes "Initial Clean Baseline for Demonstration"

# Step 2c: Verify baseline cryptographic signature
python3 -m src.cli baseline verify \
  --baseline /tmp/bg_demo/state/baseline.json \
  --key /tmp/bg_demo/state/keys/baseline.key
```
**Expected Output:**
```text
[+] Baseline signature is VALID (HMAC-SHA256).
    Version: 1.0.0, Created: 2026-10-26T..., Files: 4
```

---

## 3. Execute Clean Baseline Integrity Scan

```bash
python3 -m src.cli scan \
  --baseline /tmp/bg_demo/state/baseline.json \
  --key /tmp/bg_demo/state/keys/baseline.key \
  --db /tmp/bg_demo/state/bootguard.db
```
**Expected Output:**
```text
SYSTEM BOOT TRUST SCORE: [##########] 100/100
OVERALL STATUS:          TRUSTED
-----------------------------------------------------------
Findings Summary: 4 total inspected
  Critical: 0
  High:     0
  Medium:   0
  Low:      0
-----------------------------------------------------------
DETAILED FINDINGS:
  All monitored files strictly match the trusted baseline.
```

---

## 4. Adversarial Attack Simulation (Unauthorized Kernel Modification)

Simulate an unauthorized modification of the kernel image outside the package manager:
```bash
# Tamper with the kernel image
echo "TROJAN_MODIFIED_KERNEL_PAYLOAD_UNAUTHORIZED" > /tmp/bg_demo/boot/vmlinuz-6.1.0-demo

# Re-run BootGuard integrity scan
python3 -m src.cli scan \
  --baseline /tmp/bg_demo/state/baseline.json \
  --key /tmp/bg_demo/state/keys/baseline.key \
  --db /tmp/bg_demo/state/bootguard.db
```
**Expected Output:**
```text
SYSTEM BOOT TRUST SCORE: [######----] 60/100
OVERALL STATUS:          INVESTIGATION_REQUIRED
-----------------------------------------------------------
Findings Summary: 4 total inspected
  Critical: 1
  High:     0
  Medium:   0
  Low:      0
-----------------------------------------------------------
DETAILED FINDINGS:
[CRITICAL] File: /tmp/bg_demo/boot/vmlinuz-6.1.0-demo
  Category:    MODIFIED
  Risk Score:  95/100
  Correlation: UNEXPECTED_MODIFICATION
  Justification Reasons:
    - Monitored asset is a Linux Kernel executable image
    - Cryptographic hash mismatch detected against baseline
    - No corresponding package manager transaction found in correlation window
  Expected SHA-256: 4a2f8b...
  Observed SHA-256: 9e1c3d...
```

---

## 5. Audit Host Hardware Capabilities

```bash
python3 -m src.cli audit-capabilities
```
**Expected Output:**
```text
===========================================================
           HOST SECURITY CAPABILITIES AUDIT                
===========================================================
[UNAVAILABLE] TPM:
  Details: No TPM device node (/dev/tpm0) or tpm2-tools found
[NOT_SUPPORTED] SECURE_BOOT:
  Details: System booted in Legacy BIOS mode; UEFI Secure Boot unavailable
[UNAVAILABLE] IMA:
  Details: IMA securityfs interface (/sys/kernel/security/ima) not present
[TOOLS_MISSING] AUDIT:
  Details: auditctl utility not installed
===========================================================
```

---

## 6. Query Incident Store & Export Reports

```bash
# Query all high/critical findings
python3 -m src.cli report --db /tmp/bg_demo/state/bootguard.db --severity CRITICAL

# Output machine-readable JSON for integration into SIEM / Web Dashboard
python3 -m src.cli scan \
  --baseline /tmp/bg_demo/state/baseline.json \
  --key /tmp/bg_demo/state/keys/baseline.key \
  --db /tmp/bg_demo/state/bootguard.db \
  --json
```
