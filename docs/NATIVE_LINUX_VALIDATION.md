# BootGuard — Native BOSS Linux Validation Guide

This document contains the exact, copy-pasteable sequence to validate BootGuard directly inside the running VirtualBox VM **BOSS Linux 10.2**.

---

## 1. Environment & Shared Folder Check

Inside the BOSS Linux VM desktop, open a terminal (**Terminal** from Applications menu or press `Ctrl+Alt+T`) and run:

```bash
whoami
hostname
uname -s
python3 --version
```
*Expected: `janhvi`, `boss`, `Linux`, `Python 3.11.x` (or system Python).*

Next, inspect where VirtualBox mounted the Windows project directory:

```bash
findmnt -t vboxsf
ls -la /media
```

- If you see `/media/sf_BOSS-BootGuard` (or similar), check if your user can read it:
  ```bash
  ls -la /media/sf_BOSS-BootGuard
  ```
- **Permission Pitfall:** If it reports `Permission denied`, VirtualBox shared folders require membership in group `vboxsf`. Add yourself and switch to that group:
  ```bash
  sudo usermod -aG vboxsf $USER
  newgrp vboxsf
  ```

---

## 2. Copy Project to a Linux-Native Working Directory

To avoid Windows filesystem locking and permission issues, copy the project into a Linux-local directory:

```bash
# Set shared folder path variable (adjust if mount name differs)
SHARED_DIR="/media/sf_BOSS-BootGuard"

# Create isolated Linux workspace
mkdir -p ~/BootGuard-linux-test
cd ~/BootGuard-linux-test

# Copy source, tests, and configuration (excluding git and host caches)
cp -r ${SHARED_DIR}/src .
cp -r ${SHARED_DIR}/tests .
cp -r ${SHARED_DIR}/config .
cp -r ${SHARED_DIR}/systemd .
cp ${SHARED_DIR}/requirements.txt .
cp ${SHARED_DIR}/README.md .

# Verify copied structure
find . -maxdepth 2 -type d
```

---

## 3. Prepare Isolated Virtual Environment & Install Dependencies

Do **not** use `sudo pip`. Use a clean local virtual environment:

```bash
# Create local virtual environment
python3 -m venv venv
source venv/bin/activate

# Verify Python in venv
which python
python --version

# Install dependencies (pytest) inside venv only
pip install -r requirements.txt
```

---

## 4. Run the Full Test Suite on BOSS Linux

Execute pytest inside the virtual environment:

```bash
python -m pytest -v tests
```

*Expected output: All 28 tests collected and passed.*

---

## 5. Execute Safe End-to-End CLI Demonstration

Run this complete sequence using temporary test files under `/tmp/bg_demo`. This does **not** touch `/boot` or any real system files:

```bash
# Step 1: Probe host capabilities
python -m src.cli audit-capabilities

# Step 2: Create temporary test directory structure
mkdir -p /tmp/bg_demo/boot /tmp/bg_demo/state/keys

# Step 3: Populate harmless test assets
echo "GENUINE_KERNEL_PAYLOAD_TEST_123" > /tmp/bg_demo/boot/vmlinuz-demo
echo "GENUINE_GRUB_CONFIG_TEST_456" > /tmp/bg_demo/boot/grub.cfg

# Step 4: Explicitly generate a 256-bit HMAC key in local temporary storage
python -m src.cli baseline keygen --out /tmp/bg_demo/state/keys/baseline.key

# Step 5: Inventory and cryptographically sign the baseline
python -m src.cli baseline create \
  --paths /tmp/bg_demo/boot \
  --out /tmp/bg_demo/state/baseline.json \
  --key /tmp/bg_demo/state/keys/baseline.key \
  --operator "janhvi" \
  --notes "Linux validation demo baseline"

# Step 6: Verify the authentic baseline signature
python -m src.cli baseline verify \
  --baseline /tmp/bg_demo/state/baseline.json \
  --key /tmp/bg_demo/state/keys/baseline.key
# Expected: Baseline signature is VALID (HMAC-SHA256).

# Step 7: Perform a clean baseline scan
python -m src.cli scan \
  --baseline /tmp/bg_demo/state/baseline.json \
  --key /tmp/bg_demo/state/keys/baseline.key \
  --db /tmp/bg_demo/state/demo.db
# Expected: SYSTEM BOOT TRUST SCORE: [##########] 100/100, STATUS: TRUSTED.

# Step 8: Tamper with a monitored file (unauthorized kernel modification)
echo "TROJAN_MODIFIED_PAYLOAD_TEST" > /tmp/bg_demo/boot/vmlinuz-demo

# Step 9: Re-scan to demonstrate detection
python -m src.cli scan \
  --baseline /tmp/bg_demo/state/baseline.json \
  --key /tmp/bg_demo/state/keys/baseline.key \
  --db /tmp/bg_demo/state/demo.db
# Expected: CRITICAL finding, Risk Score: 95/100, STATUS: INVESTIGATION_REQUIRED.

# Step 10: Demonstrate deletion detection
rm /tmp/bg_demo/boot/grub.cfg
python -m src.cli scan \
  --baseline /tmp/bg_demo/state/baseline.json \
  --key /tmp/bg_demo/state/keys/baseline.key \
  --db /tmp/bg_demo/state/demo.db
# Expected: DELETED finding, Risk Score: 95/100.

# Step 11: Demonstrate tampered baseline envelope rejection
cp /tmp/bg_demo/state/baseline.json /tmp/bg_demo/state/tampered_baseline.json
sed -i 's/vmlinuz-demo/vmlinuz-forged/g' /tmp/bg_demo/state/tampered_baseline.json
python -m src.cli baseline verify \
  --baseline /tmp/bg_demo/state/tampered_baseline.json \
  --key /tmp/bg_demo/state/keys/baseline.key
# Expected: Baseline Verification FAILED: INVALID_SIGNATURE.

# Step 12: Query stored security findings via CLI
python -m src.cli report --db /tmp/bg_demo/state/demo.db --severity CRITICAL

# Step 13: Clean up temporary demonstration files
rm -rf /tmp/bg_demo
```

---

## 6. Offline Systemd Validation

```bash
# Validate service and timer offline (no root required)
systemd-analyze verify systemd/bootguard.service systemd/bootguard-scan.timer
```
*(If `systemd-analyze` is installed, it will parse units and report syntax or dependency warnings).*
