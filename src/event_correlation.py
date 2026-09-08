
#!/usr/bin/env python3
"""
BootGuard Event Correlation
===========================

Phase 2 - Step 2

Correlates a real BootGuard /boot event with real system context
collected by system_context.py.

Supported context sources:

    - DPKG
    - APT
    - journald
    - package ownership
    - package status
    - boot information

Output:

    EXPECTED
    UNKNOWN
    UNEXPECTED

Important:
    Correlation does NOT decide whether something is malicious.

Integrity verification remains the source of truth.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any


# ============================================================================
# KEYWORDS
# ============================================================================

KERNEL_KEYWORDS = (
    "linux-image",
    "linux-headers",
    "linux-modules",
    "linux-kernel",
    "linux-base",
    "kernel",
    "initramfs",
    "initrd",
)

GRUB_KEYWORDS = (
    "grub",
    "grub2",
    "grub-pc",
    "grub-common",
    "grub-efi",
)

APT_DPKG_KEYWORDS = (
    "apt",
    "dpkg",
    "unpack",
    "install",
    "upgrade",
    "configure",
    "remove",
    "purge",
)


# ============================================================================
# UTILITY FUNCTIONS
# ============================================================================

def _safe_text(value: Any) -> str:
    """Safely convert a value to lowercase text."""

    if value is None:
        return ""

    return str(value).lower()


def _flatten_events(value: Any) -> list[str]:
    """
    Flatten nested dictionaries/lists into searchable text entries.
    """

    result: list[str] = []

    if value is None:
        return result

    if isinstance(value, str):
        if value.strip():
            result.append(value)

        return result

    if isinstance(value, list):

        for item in value:
            result.extend(
                _flatten_events(item)
            )

        return result

    if isinstance(value, dict):

        for key, item in value.items():

            # Ignore metadata fields.
            if key in {
                "available",
                "activity_found",
                "source",
                "sources",
                "error",
                "status",
                "version",
                "package",
                "path",
                "boot_time",
                "uptime_seconds",
            }:
                continue

            result.extend(
                _flatten_events(item)
            )

        return result

    result.append(str(value))

    return result


def _contains_keyword(
    events: list[str],
    keywords: tuple[str, ...],
) -> bool:
    """Return True if any event contains any supplied keyword."""

    for event in events:

        text = _safe_text(event)

        if any(
            keyword in text
            for keyword in keywords
        ):
            return True

    return False


# ============================================================================
# PACKAGE CONTEXT
# ============================================================================

def extract_package_events(
    context: dict[str, Any],
) -> list[str]:
    """
    Extract package activity from the REAL structure produced by
    system_context.py.

    Current structure:

        context["dpkg"]["events"]

        context["apt"]["events"]
    """

    events: list[str] = []

    # ------------------------------------------------------------------
    # DPKG
    # ------------------------------------------------------------------

    dpkg = context.get("dpkg", {})

    if isinstance(dpkg, dict):

        events.extend(
            _flatten_events(
                dpkg.get("events", [])
            )
        )

        # Compatibility with possible future structure.
        events.extend(
            _flatten_events(
                dpkg.get("recent_activity", [])
            )
        )

    # ------------------------------------------------------------------
    # APT
    # ------------------------------------------------------------------

    apt = context.get("apt", {})

    if isinstance(apt, dict):

        events.extend(
            _flatten_events(
                apt.get("events", [])
            )
        )

        # Compatibility with possible future structure.
        events.extend(
            _flatten_events(
                apt.get("recent_activity", [])
            )
        )

    return events


# ============================================================================
# JOURNAL CONTEXT
# ============================================================================

def extract_journal_events(
    context: dict[str, Any],
) -> list[str]:
    """
    Extract journal events from the REAL system_context.py structure.

    Current structure:

        context["journal"]["events"]
    """

    journal = context.get("journal", {})

    if not isinstance(journal, dict):
        return []

    events = _flatten_events(
        journal.get("events", [])
    )

    # Compatibility with categorized journal structures.
    events.extend(
        _flatten_events(
            journal.get("package_activity", [])
        )
    )

    events.extend(
        _flatten_events(
            journal.get("boot_activity", [])
        )
    )

    events.extend(
        _flatten_events(
            journal.get("kernel_activity", [])
        )
    )

    return events


# ============================================================================
# BOOT PATH CLASSIFICATION
# ============================================================================

def classify_boot_path(path: str) -> str:
    """
    Classify a /boot artifact.

    IMPORTANT:

        /boot/config-* is treated as KERNEL.

    Linux kernel packages commonly install:

        /boot/vmlinuz-*
        /boot/initrd.img-*
        /boot/config-*
        /boot/System.map-*
    """

    path_text = _safe_text(path)

    # Kernel artifacts.
    if (
        "vmlinuz" in path_text
        or "/config-" in path_text
        or "system.map" in path_text
    ):
        return "kernel"

    # Initramfs artifacts.
    if (
        "initrd" in path_text
        or "initramfs" in path_text
    ):
        return "initramfs"

    # GRUB artifacts.
    if (
        "/grub/" in path_text
        or path_text.endswith("/grub")
    ):
        return "grub"

    return "other"


# ============================================================================
# PACKAGE RELATIONSHIP
# ============================================================================

def determine_package_relationship(
    boot_component: str,
    package_events: list[str],
) -> dict[str, Any]:
    """
    Determine whether recent package activity is related to the
    affected boot component.
    """

    if not package_events:

        return {
            "package_activity": False,
            "related_package_activity": False,
            "reason": (
                "No package-manager events were collected."
            ),
        }

    # ------------------------------------------------------------------
    # Kernel / initramfs
    # ------------------------------------------------------------------

    if boot_component in {
        "kernel",
        "initramfs",
    }:

        related = _contains_keyword(
            package_events,
            KERNEL_KEYWORDS,
        )

        if related:

            return {
                "package_activity": True,
                "related_package_activity": True,
                "reason": (
                    "Recent DPKG/APT activity contains "
                    "kernel/initramfs-related package operations."
                ),
            }

        return {
            "package_activity": True,
            "related_package_activity": False,
            "reason": (
                "Package activity exists, but no "
                "kernel/initramfs-related operation was identified."
            ),
        }

    # ------------------------------------------------------------------
    # GRUB
    # ------------------------------------------------------------------

    if boot_component == "grub":

        related = _contains_keyword(
            package_events,
            GRUB_KEYWORDS,
        )

        if related:

            return {
                "package_activity": True,
                "related_package_activity": True,
                "reason": (
                    "Recent DPKG/APT activity contains "
                    "GRUB-related package operations."
                ),
            }

        return {
            "package_activity": True,
            "related_package_activity": False,
            "reason": (
                "Package activity exists, but no "
                "GRUB-related operation was identified."
            ),
        }

    # ------------------------------------------------------------------
    # Unknown boot artifact
    # ------------------------------------------------------------------

    return {
        "package_activity": True,
        "related_package_activity": False,
        "reason": (
            "Package activity exists, but the changed "
            "boot artifact has no known package relationship."
        ),
    }


# ============================================================================
# JOURNAL RELATIONSHIP
# ============================================================================

def analyze_journal(
    journal_events: list[str],
) -> dict[str, bool]:
    """
    Classify journal evidence.
    """

    return {
        "package_activity": _contains_keyword(
            journal_events,
            (
                "apt",
                "dpkg",
                "package",
            ),
        ),

        "boot_activity": _contains_keyword(
            journal_events,
            (
                "boot",
                "grub",
                "initramfs",
                "initrd",
            ),
        ),

        "kernel_activity": _contains_keyword(
            journal_events,
            (
                "kernel",
                "linux-image",
                "linux-headers",
                "initramfs",
                "initrd",
            ),
        ),
    }


# ============================================================================
# MAIN CORRELATION ENGINE
# ============================================================================

def correlate_event(
    boot_event: dict[str, Any],
    system_context: dict[str, Any],
) -> dict[str, Any]:
    """
    Correlate one BootGuard event with real system context.
    """

    path = boot_event.get(
        "path",
        "",
    )

    component = classify_boot_path(
        path
    )

    # ------------------------------------------------------------------
    # Extract real evidence
    # ------------------------------------------------------------------

    package_events = extract_package_events(
        system_context
    )

    journal_events = extract_journal_events(
        system_context
    )

    journal_analysis = analyze_journal(
        journal_events
    )

    package_relationship = (
        determine_package_relationship(
            component,
            package_events,
        )
    )

    # ------------------------------------------------------------------
    # Correct activity flags
    #
    # IMPORTANT:
    #
    # available != activity_found
    #
    # We must use activity_found here.
    # ------------------------------------------------------------------

    dpkg_context = system_context.get(
        "dpkg",
        {},
    )

    apt_context = system_context.get(
        "apt",
        {},
    )

    journal_context = system_context.get(
        "journal",
        {},
    )

    dpkg_activity = bool(
        isinstance(dpkg_context, dict)
        and dpkg_context.get(
            "activity_found",
            False,
        )
    )

    apt_activity = bool(
        isinstance(apt_context, dict)
        and apt_context.get(
            "activity_found",
            False,
        )
    )

    journal_available = bool(
        isinstance(journal_context, dict)
        and journal_context.get(
            "available",
            False,
        )
    )

    related_package_activity = (
        package_relationship[
            "related_package_activity"
        ]
    )

    journal_kernel_activity = (
        journal_analysis[
            "kernel_activity"
        ]
    )

    journal_package_activity = (
        journal_analysis[
            "package_activity"
        ]
    )

    journal_boot_activity = (
        journal_analysis[
            "boot_activity"
        ]
    )

    # ------------------------------------------------------------------
    # Package ownership evidence
    # ------------------------------------------------------------------

    package_owner = system_context.get(
        "package_owner",
        {},
    )

    package_managed = bool(
        isinstance(package_owner, dict)
        and package_owner.get(
            "owned",
            False,
        )
    )

    package_name = None
    package_status = system_context.get("package_status", {})

    if isinstance(package_owner, dict):
        package_name = package_owner.get(
            "package"
        )

    # ------------------------------------------------------------------
    # Correlation decision
    # ------------------------------------------------------------------

    if related_package_activity:

        classification = "EXPECTED"

        confidence = "HIGH"

        reason = (
            "The changed boot artifact is correlated "
            "with recent kernel/initramfs/GRUB package activity."
        )

    elif (
        journal_kernel_activity
        and component in {
            "kernel",
            "initramfs",
        }
    ):

        classification = "EXPECTED"

        confidence = "MEDIUM"

        reason = (
            "Kernel/initramfs-related journal activity "
            "was detected near the boot-chain change."
        )

    elif (
        package_managed
        and (
            dpkg_activity
            or apt_activity
        )
    ):

        classification = "EXPECTED"

        confidence = "MEDIUM"

        reason = (
            "The changed boot artifact is package-managed "
            "and package-manager activity was detected."
        )

    elif (
        dpkg_activity
        or apt_activity
        or journal_package_activity
    ):

        classification = "UNKNOWN"

        confidence = "LOW"

        reason = (
            "Package-manager activity exists, but it could "
            "not be directly correlated with this boot artifact."
        )

    else:

        classification = "UNEXPLAINED"

        confidence = "MEDIUM"

        reason = (
            "A boot-chain change was detected without meaningful "
            "corresponding package-manager or kernel activity. This is "
            "unexplained evidence, not a malware verdict."
        )

    # ------------------------------------------------------------------
    # Build result
    # ------------------------------------------------------------------

    result = {

        "schema_version": 1,

        "timestamp": (
            datetime.now(
                timezone.utc
            ).isoformat()
        ),

        "classification": classification,

        "confidence": confidence,

        "reason": reason,

        "boot_event": {

            "path": path,

            "status": boot_event.get(
                "status",
                "",
            ),

            "events": boot_event.get(
                "events",
                [],
            ),

            "risk": boot_event.get(
                "risk",
                {},
            ),
        },

        "boot_component": component,

        "package_context": {

            "dpkg_activity": dpkg_activity,

            "apt_activity": apt_activity,

            "related_package_activity": (
                related_package_activity
            ),

            "package_event_count": (
                len(package_events)
            ),

            "package_managed": (
                package_managed
            ),

            "package_name": package_name,
            "package_version": package_status.get("version") if isinstance(package_status, dict) else None,
            "package_install_status": package_status.get("status") if isinstance(package_status, dict) else None,

            "relationship_reason": (
                package_relationship[
                    "reason"
                ]
            ),
        },

        "journal_context": {

            "available": journal_available,

            "package_activity": (
                journal_package_activity
            ),

            "boot_activity": (
                journal_boot_activity
            ),

            "kernel_activity": (
                journal_kernel_activity
            ),

            "event_count": (
                len(journal_events)
            ),
        },

        "analysis": {

            "integrity_is_source_of_truth": True,

            "correlation_is_context": True,

            "ai_decision": False,

            "automated_remediation": False,
        },
    }

    return result


# ============================================================================
# HUMAN-READABLE DISPLAY
# ============================================================================

def print_correlation(
    result: dict[str, Any],
) -> None:
    """Print correlation result."""

    print()
    print("=" * 70)
    print("             BOOTGUARD EVENT CORRELATION")
    print("=" * 70)

    print(
        f"Classification : "
        f"{result['classification']}"
    )

    print(
        f"Confidence     : "
        f"{result['confidence']}"
    )

    print(
        f"Component      : "
        f"{result['boot_component']}"
    )

    print(
        f"Path           : "
        f"{result['boot_event']['path']}"
    )

    print(
        f"Reason         : "
        f"{result['reason']}"
    )

    print()
    print("PACKAGE CONTEXT")

    print(
        f"  DPKG activity       : "
        f"{result['package_context']['dpkg_activity']}"
    )

    print(
        f"  APT activity        : "
        f"{result['package_context']['apt_activity']}"
    )

    print(
        f"  Related activity    : "
        f"{result['package_context']['related_package_activity']}"
    )

    print(
        f"  Package managed     : "
        f"{result['package_context']['package_managed']}"
    )

    print(
        f"  Package             : "
        f"{result['package_context']['package_name']}"
    )

    print()
    print("JOURNAL CONTEXT")

    print(
        f"  Journal available   : "
        f"{result['journal_context']['available']}"
    )

    print(
        f"  Package activity    : "
        f"{result['journal_context']['package_activity']}"
    )

    print(
        f"  Boot activity       : "
        f"{result['journal_context']['boot_activity']}"
    )

    print(
        f"  Kernel activity     : "
        f"{result['journal_context']['kernel_activity']}"
    )

    print("=" * 70)
    print()


# ============================================================================
# STANDALONE MODE
# ============================================================================

if __name__ == "__main__":

    print("=" * 70)
    print("BootGuard Event Correlation")
    print("Phase 2 - Step 2")
    print("=" * 70)

    print()
    print("This module is the correlation engine.")
    print()
    print("It expects:")
    print("  1. A BootGuard /boot event")
    print("  2. system_context.py output")
    print()
    print("It produces:")
    print("  EXPECTED / UNKNOWN / UNEXPECTED")
    print()
    print("No automatic remediation is performed.")
    print("Integrity verification remains the source of truth.")
    print()

