# BootGuard threat model

| Threat | Detection | Limitation / mitigation |
|---|---|---|
| Kernel, initramfs, or GRUB modification | SHA-256 baseline, risk rules, context, ML evidence | Root can alter userspace evidence; use Secure Boot, TPM, IMA where actually available. |
| New `/boot` file | Inotify and untracked-file findings | Inotify can overflow; BootGuard rescans and records the gap. |
| Repeated modification | Burst/sequence rules and timeline | Does not identify the responsible process. |
| Baseline tampering | Baseline self-hash verification | Self-hash is not a trust root; protect baseline storage and use hardware-backed controls. |
| Monitoring bypass/log tampering | Service status, append logs, timeline gaps | Root can stop the agent or change logs; external log forwarding is future work. |
| TOCTOU | Explicit HASH_ERROR / limitation reporting | Userspace hashing cannot eliminate races. |

BootGuard reports evidence for investigation. It does not automatically remediate and an anomaly is not proof of malware.

The ML score is not an attack probability, and the Trust Score is a deterministic evidence summary rather than a security guarantee. Missing Secure Boot, TPM, IMA, or another observed capability is not proof that the host is compromised.
