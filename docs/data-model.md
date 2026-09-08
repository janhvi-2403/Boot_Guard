# Canonical data model

Runtime evidence is rooted at `/var/lib/bootguard`: `baseline/`, `incidents/`, `reports/`, `timeline/`, `models/`, and `state/`. Raw append-only events and alerts are `/var/log/bootguard/events.jsonl` and `alerts.jsonl`.

Every JSON artifact has `schema_version`. Raw monitor events use schema 2; the canonical baseline uses schema 3; incidents use schema 1; timeline uses schema 2. Legacy `reports/` repository artifacts are demonstration history only and are never read at runtime. The baseline migration command is explicit; regeneration from a known-good state is preferred.
