"""Measure local BootGuard analysis timing; no invented performance figures."""
from __future__ import annotations
import json, sys, time
try: import resource
except ImportError: resource=None
from datetime import datetime, timezone
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from event_loader import load_events, EVENT_LOG
from feature_engine import extract_features_with_context
from boot_baseline_new import discover_boot_files, collect_metadata
start=time.perf_counter(); files=discover_boot_files(); baseline_records=[collect_metadata(path) for path in files]; baseline_seconds=time.perf_counter()-start
start=time.perf_counter(); events,_=load_events(EVENT_LOG); load_seconds=time.perf_counter()-start
start=time.perf_counter(); features=extract_features_with_context(events); feature_seconds=time.perf_counter()-start
report={"schema_version":1,"generated_at":datetime.now(timezone.utc).isoformat(),"event_count":len(events),"baseline_file_count":len(baseline_records),"baseline_scan_seconds":baseline_seconds,"event_load_seconds":load_seconds,"feature_extraction_seconds":feature_seconds,"max_rss_kib":getattr(resource.getrusage(resource.RUSAGE_SELF),'ru_maxrss',None) if resource else None,"note":"Measurements are host-specific; event-to-incident latency requires a live BOSS VM run."}
out=Path("/var/lib/bootguard/reports/performance_report.json"); out.parent.mkdir(parents=True,exist_ok=True); out.write_text(json.dumps(report,indent=2),encoding="utf-8"); print(json.dumps(report,indent=2))
