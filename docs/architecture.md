# BootGuard architecture

BootGuard keeps detection and investigation separate. The Linux inotify monitor records raw, versioned integrity events without running ML. `incident_pipeline.py` then gathers timestamp-bounded APT/DPKG/journald evidence, applies deterministic rules and optional Isolation Forest evidence, writes incidents, and refreshes reports, timeline, trust, and capability artifacts.

Native BOSS/Linux capabilities (inotify, SHA-256, systemd, journald, APT/DPKG, IMA, Secure Boot, TPM) remain native capabilities. BootGuard adds the evidence-backed expected-versus-unexplained investigation layer.
