# BootGuard live demonstration

Use a disposable BOSS Linux VM snapshot. BootGuard uses real `/boot` events; never modify the active kernel, initramfs, or `grub.cfg` for a presentation.

1. Start the service and dashboard. Show the baseline, protected hashes, Trust Score, capability panel, and the live API summary.
2. Create a harmless controlled file: `sudo touch /boot/bootguard-demo-test`. The integrity result should be `UNTRACKED`; it is deterministic investigation evidence, not a malware verdict.
3. Write to that controlled file repeatedly to demonstrate real burst/anomaly evidence. Inspect the rule score, ML evidence, and readable timeline.
4. Create a controlled file under `/boot/grub/` (not `grub.cfg`) to demonstrate GRUB-area monitoring.
5. Show the React dashboard updating within its next polling interval. Use the finding filters/path search and expand raw timeline JSON only for technical discussion.
6. Explain the evidence: integrity status, deterministic risk rule, correlation context, ML anomaly evidence, and Trust Score factor. State that ML is observational and not an attack probability.

Restore the VM snapshot after the demonstration.
