# BootGuard: Known Issues & Environment-Specific Notes

**Date:** October 2026  
**Status:** Monitored  

---

## 1. Virtualization & Environment-Specific Observations

1. **VirtualBox Host vs. Guest Workspace Mapping:**
   - The workspace path `C:\BOSS-BootGuard` is the Windows hypervisor host directory mapped into the VirtualBox VM as a shared folder (`BOSS-BootGuard`).
   - The test suite execution in this session occurred on the Windows host (Python 3.13.7) due to pending SSH authentication into the guest. Test reproducibility inside the guest requires authorized public key authentication.

2. **VirtualBox NAT Port Forwarding (Port 2222) & SSH Automation:**
   - The VirtualBox VM is mapped to host port `2222` (`BOSS-SSH,tcp,,2222,,22`).
   - **RESOLVED & VERIFIED:** Passwordless SSH authentication has been successfully established and verified using `id_ed25519`. Automated execution directly from the host is fully functional.

3. **Absence of Virtual TPM in Default VirtualBox Profile:**
   - Standard VirtualBox default machine settings do not attach a virtual TPM 2.0 device.
   - Consequently, `/dev/tpm0` is absent and hardware quotes cannot be generated. BootGuard operates in verified software integrity mode and honestly reports TPM as `UNAVAILABLE`.

4. **Legacy BIOS vs. UEFI Secure Boot:**
   - The current virtual machine profile specifies `firmware="BIOS"` rather than `firmware="EFI"`.
   - As a result, the UEFI efivars interface (`/sys/firmware/efi`) is absent, and UEFI Secure Boot cannot be engaged.

---

## 2. Subsystem Behavior Notes

1. **DPKG Lock File Polling:**
   - On non-POSIX filesystems or in environments where `fcntl` is restricted, package manager lock checking falls back safely to log parsing.
   - When running on live Debian/BOSS systems with standard permissions, `fcntl.flock` on `/var/lib/dpkg/lock-frontend` provides instantaneous lock state detection.

2. **Inotify Event Queue Burst & Reconciliation Limitation:**
   - Inotify event monitoring can experience dropped events if thousands of file writes occur within milliseconds. BootGuard supplements event monitoring with periodic full reconciliation scans (`bootguard-scan.timer`) as defense-in-depth, but cannot guarantee consistency if periodic scans are interrupted, fail due to I/O or permission errors, or if tampering occurs between scan intervals.
