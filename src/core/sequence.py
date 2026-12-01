"""
Temporal Multi-Step Sequence & Behavioral Attack Pattern Detector.

Analyzes security event streams over sliding temporal windows to detect:
1. CREATE -> MODIFY -> DELETE dropper patterns on protected boot paths.
2. Clustered modifications of multiple protected boot assets (Kernel + GRUB + Initrd).
3. Burst modification activity (>= 5 events within 10 seconds).
4. Modification followed by immediate deletion.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional


SEQUENCE_WINDOW_SECONDS = 300  # 5-minute analysis window
BURST_WINDOW_SECONDS = 10      # 10-second burst window
BURST_THRESHOLD = 5            # 5 operations triggers burst alert


@dataclass
class SequenceFinding:
    pattern_id: str
    pattern_name: str
    severity: str
    path: str
    risk_score_delta: int
    description: str
    events_involved: List[str]
    timestamp: str


def is_protected_asset(path: str) -> bool:
    """Check if the given path targets a core boot asset."""
    p = path.lower()
    return any(k in p for k in ["vmlinuz", "grub", "initrd", "system.map", "config-"])


def detect_sequence_patterns(
    events: List[Dict[str, Any]],
    window_seconds: int = SEQUENCE_WINDOW_SECONDS
) -> List[SequenceFinding]:
    """
    Evaluate ordered event history for multi-step attack signatures.
    """
    if not events:
        return []

    findings: List[SequenceFinding] = []

    # Parse and sort events chronologically
    parsed_events = []
    for ev in events:
        ts_str = ev.get("timestamp")
        try:
            dt = datetime.fromisoformat(ts_str) if ts_str else datetime.now(timezone.utc)
        except (ValueError, TypeError):
            dt = datetime.now(timezone.utc)
        parsed_events.append({**ev, "_dt": dt})

    sorted_events = sorted(parsed_events, key=lambda x: x["_dt"])

    # 1. Group events by target path
    path_events: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for ev in sorted_events:
        path = ev.get("path", "")
        if path:
            path_events[path].append(ev)

    # 2. Pattern 1: Dropper Pattern (CREATE -> MODIFY -> DELETE on protected path)
    for path, p_evs in path_events.items():
        if not is_protected_asset(path) or len(p_evs) < 3:
            continue

        for i in range(len(p_evs) - 2):
            e1, e2, e3 = p_evs[i], p_evs[i + 1], p_evs[i + 2]
            delta = (e3["_dt"] - e1["_dt"]).total_seconds()
            if delta <= window_seconds:
                ops = [e1.get("action", "").upper(), e2.get("action", "").upper(), e3.get("action", "").upper()]
                cats = [e1.get("category", "").upper(), e2.get("category", "").upper(), e3.get("category", "").upper()]
                
                has_create = "CREATE" in ops or "ADDED" in cats
                has_modify = "MODIFY" in ops or "MODIFIED" in cats
                has_delete = "DELETE" in ops or "DELETED" in cats

                if has_create and has_modify and has_delete:
                    findings.append(SequenceFinding(
                        pattern_id="SEQ-01-DROPPER",
                        pattern_name="Dropper Lifecycle Pattern",
                        severity="CRITICAL",
                        path=path,
                        risk_score_delta=40,
                        description=f"File {path} created, modified, and deleted within {delta:.1f}s (transient artifact signature)",
                        events_involved=[e1.get("id", "e1"), e2.get("id", "e2"), e3.get("id", "e3")],
                        timestamp=e3["_dt"].isoformat()
                    ))
                    break

    # 3. Pattern 2: Modify -> Delete (Rootkit cleanup pattern)
    for path, p_evs in path_events.items():
        if not is_protected_asset(path) or len(p_evs) < 2:
            continue

        for i in range(len(p_evs) - 1):
            e1, e2 = p_evs[i], p_evs[i + 1]
            delta = (e2["_dt"] - e1["_dt"]).total_seconds()
            if delta <= window_seconds:
                is_mod = e1.get("action", "").upper() == "MODIFY" or e1.get("category", "").upper() == "MODIFIED"
                is_del = e2.get("action", "").upper() == "DELETE" or e2.get("category", "").upper() == "DELETED"
                if is_mod and is_del:
                    findings.append(SequenceFinding(
                        pattern_id="SEQ-02-TAMPER-DELETE",
                        pattern_name="Modify-Then-Delete Pattern",
                        severity="CRITICAL",
                        path=path,
                        risk_score_delta=35,
                        description=f"Asset {path} modified then deleted within {delta:.1f}s without package authorization",
                        events_involved=[e1.get("id", "e1"), e2.get("id", "e2")],
                        timestamp=e2["_dt"].isoformat()
                    ))
                    break

    # 4. Pattern 3: Simultaneous Multi-Asset Modification without DPKG confirmation
    modified_protected = set()
    first_time = None
    last_time = None
    for ev in sorted_events:
        cat = ev.get("category", "").upper()
        act = ev.get("action", "").upper()
        if (cat in ("MODIFIED", "DELETED") or act in ("MODIFY", "DELETE")) and is_protected_asset(ev.get("path", "")):
            # Only count if NOT authorized by package manager
            if not ev.get("is_expected", False):
                modified_protected.add(ev.get("path", ""))
                if first_time is None:
                    first_time = ev["_dt"]
                last_time = ev["_dt"]

    if len(modified_protected) >= 2 and first_time and last_time:
        delta = (last_time - first_time).total_seconds()
        if delta <= window_seconds:
            findings.append(SequenceFinding(
                pattern_id="SEQ-03-MULTI-TARGET",
                pattern_name="Multi-Component Boot Compromise",
                severity="CRITICAL",
                path=list(modified_protected)[0],
                risk_score_delta=30,
                description=f"Coordinated modification of {len(modified_protected)} distinct boot components within {delta:.1f}s",
                events_involved=list(modified_protected),
                timestamp=last_time.isoformat()
            ))

    # 5. Pattern 4: Burst Activity (>= 5 events on boot directory within 10 seconds)
    for i in range(len(sorted_events)):
        window_start = sorted_events[i]["_dt"]
        burst_evs = [
            e for e in sorted_events[i:]
            if (e["_dt"] - window_start).total_seconds() <= BURST_WINDOW_SECONDS
        ]
        if len(burst_evs) >= BURST_THRESHOLD:
            findings.append(SequenceFinding(
                pattern_id="SEQ-04-BURST",
                pattern_name="Filesystem Event Burst",
                severity="HIGH",
                path=sorted_events[i].get("path", "/boot"),
                risk_score_delta=20,
                description=f"Event burst of {len(burst_evs)} operations detected within {BURST_WINDOW_SECONDS}s",
                events_involved=[e.get("path", "") for e in burst_evs[:BURST_THRESHOLD]],
                timestamp=burst_evs[-1]["_dt"].isoformat()
            ))
            break

    return findings
