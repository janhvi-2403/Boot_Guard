# Limitations

Inotify cannot attribute a filesystem change to a process and can overflow; BootGuard records process attribution as unavailable and rescans on overflow. A baseline self-hash is not a root of trust and root can alter userspace evidence. IMA, Secure Boot, and TPM are detected but not represented as fabricated measurements. BootGuard performs no automatic remediation.
