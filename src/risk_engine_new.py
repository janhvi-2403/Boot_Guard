#!/usr/bin/env python3
"""
BootGuard Deterministic Risk Engine
=====================================
Maps integrity verification results to risk levels.

Design principles:
  - Fully deterministic: same input always produces same output.
  - Explainable: every decision has a documented reason string.
  - No probabilistic scoring, no ML, no "AI confidence".
  - Risk levels: CRITICAL > HIGH > MEDIUM > LOW > UNKNOWN
  - Risk scores are ordinal severity indicators, not probabilities.

Integrity statuses handled:
  MISSING    — protected file disappeared from filesystem
  MODIFIED   — SHA-256 mismatch vs. trusted baseline
  UNTRACKED  — file exists but is not in the trusted baseline
  UNCHANGED  — SHA-256 matches trusted baseline
  HASH_ERROR — file could not be read/hashed (permission denied, I/O error)

Path classification (for risk stratification):
  CRITICAL_FILES  — files whose modification immediately breaks boot
  HIGH_RISK paths — kernel and initramfs binaries
  Remaining paths use status-based generic rules
"""

# ---------------------------------------------------------------------------
# Path classification
# ---------------------------------------------------------------------------

# Files where any integrity violation is immediately boot-critical.
CRITICAL_FILES: frozenset[str] = frozenset({
    "/boot/grub/grub.cfg",
})

# Prefix patterns for kernel and initramfs binaries.
HIGH_RISK_PREFIXES: tuple[str, ...] = (
    "/boot/vmlinuz-",
    "/boot/initrd.img-",
)

# Prefix patterns for kernel symbol map and config.
MEDIUM_HIGH_PREFIXES: tuple[str, ...] = (
    "/boot/System.map-",
)

MEDIUM_PREFIXES: tuple[str, ...] = (
    "/boot/config-",
)


# ---------------------------------------------------------------------------
# Risk calculation
# ---------------------------------------------------------------------------

def calculate_risk(result: dict, event_names: list[str] | None = None) -> dict:
    """
    Convert an integrity result into a deterministic risk assessment.

    Args:
        result:      Dict with at minimum 'status' and 'path' keys.
        event_names: List of inotify event names (e.g. ['MODIFY', 'CLOSE_WRITE']).
                     Currently informational; reserved for future context weighting.

    Returns:
        Dict with keys: risk (str), score (int), reason (str).

    Note:
        Cryptographic verification (SHA-256 comparison) is the source of truth.
        The risk engine determines human-readable severity, not the verdict itself.
    """
    status: str = result.get("status", "")
    path: str = result.get("path", "")
    event_names = event_names or []

    # ------------------------------------------------------------------
    # HASH_ERROR — file could not be hashed
    # ------------------------------------------------------------------
    # This must be treated as HIGH, not ignored. If we cannot read a
    # protected file, we cannot assert its integrity. This could indicate
    # an attacker changed permissions to prevent detection.
    if status == "HASH_ERROR":
        if path in CRITICAL_FILES or path.startswith(HIGH_RISK_PREFIXES):
            return {
                "risk": "CRITICAL",
                "score": 90,
                "reason": (
                    "Critical boot file could not be hashed. "
                    "Integrity cannot be verified — permission or I/O error."
                ),
            }
        return {
            "risk": "HIGH",
            "score": 70,
            "reason": (
                "Protected boot file could not be hashed. "
                "Integrity cannot be verified — possible permission manipulation."
            ),
        }

    # ------------------------------------------------------------------
    # MISSING — protected file disappeared
    # ------------------------------------------------------------------
    if status == "MISSING":
        if path in CRITICAL_FILES:
            return {
                "risk": "CRITICAL",
                "score": 100,
                "reason": "Critical boot configuration (GRUB) is missing.",
            }
        if path.startswith(HIGH_RISK_PREFIXES):
            return {
                "risk": "CRITICAL",
                "score": 95,
                "reason": "Boot kernel or initramfs is missing.",
            }
        return {
            "risk": "HIGH",
            "score": 80,
            "reason": "Protected boot artifact is missing.",
        }

    # ------------------------------------------------------------------
    # MODIFIED — SHA-256 mismatch vs. trusted baseline
    # ------------------------------------------------------------------
    if status == "MODIFIED":
        if path in CRITICAL_FILES:
            return {
                "risk": "CRITICAL",
                "score": 100,
                "reason": "GRUB configuration hash changed — boot process may be compromised.",
            }
        if path.startswith(HIGH_RISK_PREFIXES):
            return {
                "risk": "CRITICAL",
                "score": 95,
                "reason": "Kernel or initramfs hash changed — boot integrity compromised.",
            }
        if path.startswith(MEDIUM_HIGH_PREFIXES):
            return {
                "risk": "HIGH",
                "score": 75,
                "reason": "System.map integrity changed — kernel symbol table modified.",
            }
        if path.startswith(MEDIUM_PREFIXES):
            return {
                "risk": "MEDIUM",
                "score": 60,
                "reason": "Kernel configuration file changed.",
            }
        return {
            "risk": "HIGH",
            "score": 80,
            "reason": "Protected boot artifact was modified.",
        }

    # ------------------------------------------------------------------
    # UNTRACKED — unknown file in /boot
    # ------------------------------------------------------------------
    if status == "UNTRACKED":
        return {
            "risk": "MEDIUM",
            "score": 50,
            "reason": "Unknown file appeared in the protected /boot area.",
        }

    # ------------------------------------------------------------------
    # UNCHANGED — SHA-256 matches trusted baseline
    # ------------------------------------------------------------------
    if status == "UNCHANGED":
        return {
            "risk": "LOW",
            "score": 0,
            "reason": "Protected file matches the trusted baseline.",
        }

    # ------------------------------------------------------------------
    # Unknown integrity state — defensive fallback
    # ------------------------------------------------------------------
    return {
        "risk": "UNKNOWN",
        "score": 0,
        "reason": f"BootGuard received an unrecognized integrity state: '{status}'.",
    }