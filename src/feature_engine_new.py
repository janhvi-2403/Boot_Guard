#!/usr/bin/env python3

import json
from collections import Counter
from pathlib import Path


EVENT_LOG = Path("/var/log/bootguard/events.jsonl")


def load_events():
    events = []

    if not EVENT_LOG.exists():
        return events

    with EVENT_LOG.open("r", encoding="utf-8") as file:
        for line in file:
            line = line.strip()

            if not line:
                continue

            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                continue

    return events


def extract_features(events):

    status_counts = Counter()
    risk_counts = Counter()
    event_counts = Counter()
    paths = set()

    for event in events:

        result = event.get("result", {})

        status = result.get("status")

        if status:
            status_counts[status] += 1

        risk = result.get("risk", {})

        risk_level = risk.get("risk")

        if risk_level:
            risk_counts[risk_level] += 1

        for event_name in event.get("events", []):
            event_counts[event_name] += 1

        path = result.get("path")

        if path:
            paths.add(path)

    features = {
        "total_events": len(events),

        "modified_files":
            status_counts.get("MODIFIED", 0),

        "missing_files":
            status_counts.get("MISSING", 0),

        "untracked_files":
            status_counts.get("UNTRACKED", 0),

        "unchanged_files":
            status_counts.get("UNCHANGED", 0),

        "critical_events":
            risk_counts.get("CRITICAL", 0),

        "high_risk_events":
            risk_counts.get("HIGH", 0),

        "medium_risk_events":
            risk_counts.get("MEDIUM", 0),

        "low_risk_events":
            risk_counts.get("LOW", 0),

        "create_events":
            event_counts.get("CREATE", 0),

        "modify_events":
            event_counts.get("MODIFY", 0),

        "delete_events":
            event_counts.get("DELETE", 0),

        "affected_paths":
            len(paths),
    }

    return features


def main():

    events = load_events()

    features = extract_features(events)

    print("=" * 60)
    print("        BOOTGUARD FEATURE VECTOR")
    print("=" * 60)

    print()

    for name, value in features.items():
        print(f"{name:25} : {value}")

    print()
    print("=" * 60)


if __name__ == "__main__":
    main()