"""
BootGuard Web Application server.

Runs inside BOSS Linux and serves the frontend (webapp/) plus a JSON API backed by the
real BootGuard engine. Start with:

    python3 -m src.webapp.server --host 0.0.0.0 --port 8085

Every successful API response is also saved to webapp/recorded/ so the frontend can
replay the last real BOSS session when the VM is offline.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
import threading
import time
import traceback
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qs, urlparse

from src.core.baseline import build_baseline_record, load_and_verify_baseline, save_signed_baseline
from src.core.capabilities import audit_host_capabilities
from src.core.correlation import is_package_manager_active
from src.core.scanner import scan_against_baseline
from src.core.storage import IncidentStore
from src.webapp import ml_eval
from src.webapp.lab import ATTACKS, AttackLab, NeedsAction, boot_transactions

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
WEBAPP_DIR = PROJECT_ROOT / "webapp"
RECORD_DIR = WEBAPP_DIR / "recorded"
CLIENT_HEADER = "X-BootGuard-Client"


def _read(path: str) -> Optional[str]:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return None


def _meminfo() -> Dict[str, int]:
    out: Dict[str, int] = {}
    txt = _read("/proc/meminfo") or ""
    for line in txt.splitlines():
        k, _, v = line.partition(":")
        try:
            out[k] = int(v.strip().split()[0])
        except (ValueError, IndexError):
            pass
    return out


def _rss_kb() -> Optional[int]:
    for line in (_read("/proc/self/status") or "").splitlines():
        if line.startswith("VmRSS:"):
            return int(line.split()[1])
    try:
        import resource
        return int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    except Exception:
        return None


class App:
    def __init__(self, state_root: Optional[Path] = None):
        self.lab = AttackLab(state_root) if state_root else AttackLab()
        self.started = time.time()
        self.train_lock = threading.Lock()
        self.training = False
        self.perf: List[Dict[str, Any]] = []
        self._detector = None
        self._report = None
        self._reload_ml()
        threading.Thread(target=self._perf_sampler, daemon=True).start()

    # ---------------------------------------------------------------- helpers
    def _reload_ml(self) -> None:
        try:
            self._report = ml_eval.load_report(self.lab)
            self._detector = ml_eval.load_detector(self.lab)
        except Exception:
            self._report, self._detector = None, None

    def _perf_sampler(self) -> None:
        last_cpu, last_t = sum(os.times()[:2]), time.time()
        while True:
            time.sleep(2)
            cpu, t = sum(os.times()[:2]), time.time()
            pct = max(0.0, (cpu - last_cpu) / max(1e-6, t - last_t) * 100.0)
            last_cpu, last_t = cpu, t
            self.perf.append({"t": datetime.now(timezone.utc).isoformat(), "cpu_pct": round(pct, 2),
                              "rss_mb": round((_rss_kb() or 0) / 1024, 1)})
            self.perf = self.perf[-90:]

    def sudo_available(self) -> bool:
        try:
            return subprocess.run(["sudo", "-n", "true"], capture_output=True, timeout=3).returncode == 0
        except (OSError, subprocess.SubprocessError):
            return False

    # ------------------------------------------------------------------ views
    def status(self) -> Dict[str, Any]:
        osr = {}
        for line in (_read("/etc/os-release") or "").splitlines():
            k, _, v = line.partition("=")
            osr[k] = v.strip('"')
        up = _read("/proc/uptime")
        mem = _meminfo()
        return {
            "status": "ONLINE", "mode": "LIVE", "service": "BootGuard Security Intelligence Engine",
            "version": "2.0.0", "os": osr.get("PRETTY_NAME", platform.platform()),
            "hostname": platform.node(), "kernel": platform.release(), "arch": platform.machine(),
            "python": platform.python_version(), "uptime_s": int(float(up.split()[0])) if up else None,
            "cpus": os.cpu_count(), "mem_total_mb": mem.get("MemTotal", 0) // 1024,
            "mem_available_mb": mem.get("MemAvailable", 0) // 1024,
            "server_uptime_s": int(time.time() - self.started), "time": datetime.now(timezone.utc).isoformat(),
            "is_boss": "BOSS" in osr.get("NAME", ""), "monitor": self.lab.monitor_mode(),
        }

    def overview(self) -> Dict[str, Any]:
        self.lab.ensure_ready()
        store = IncidentStore(self.lab.db_path)
        sessions = store.get_recent_sessions(100)
        findings = store.query_findings(limit=1000)
        sev = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for f in findings:
            sev[f["severity"]] = sev.get(f["severity"], 0) + 1
        last = self.lab.last_result
        caps = audit_host_capabilities()
        ml = None
        if self._report:
            m = self._report["metrics"]["isolation_forest"]
            ml = {"f1": m["f1"], "precision": m["precision"], "recall": m["recall"], "roc_auc": m["roc_auc"],
                  "samples": self._report["dataset"]["total_samples"], "generated_at": self._report["generated_at"]}
        trust = last["trust"] if last else None
        if trust is None and sessions:
            trust = {"trust_score": sessions[0]["trust_score"], "status": sessions[0]["status"]}
        return {
            "host": self.status(),
            "snapshot": self.lab.snapshot_info(),
            "trust": trust,
            "last_attack": {"id": last["attack"]["id"], "name": last["attack"]["name"], "verdict": last["verdict"],
                            "executed_at": last["executed_at"]} if last else None,
            "sessions": len(sessions), "trust_history": [{"t": s["started_at"], "score": s["trust_score"],
                                                         "session": s["session_id"]} for s in reversed(sessions[:40])],
            "severity_counts": sev, "alerts": self._alerts(8),
            "capabilities": {k: v.get("status") for k, v in caps.items()},
            "ml": ml, "monitor": self.lab.monitor_mode(),
        }

    def _alerts(self, n: int) -> List[Dict[str, Any]]:
        p = self.lab.alert_log
        if not p.is_file():
            return []
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()[-n:]
        out = []
        for line in reversed(lines):
            try:
                a = json.loads(line)
                out.append({k: a.get(k) for k in ("alert_id", "timestamp", "severity", "risk_score", "path",
                                                  "category", "reasons", "dispatched_channels")})
            except json.JSONDecodeError:
                continue
        return out

    def correlation(self) -> Dict[str, Any]:
        events = self.lab.dpkg_events()
        txs = boot_transactions(events)
        store = IncidentStore(self.lab.db_path)
        findings = store.query_findings(limit=300)
        counts: Dict[str, int] = {}
        recent = []
        for f in findings:
            st = (f.get("correlation") or {}).get("status")
            if not st:
                continue
            counts[st] = counts.get(st, 0) + 1
            if len(recent) < 25:
                recent.append({"path": f["path"], "category": f["category"], "status": st,
                               "rationale": f["correlation"].get("rationale"), "risk": f["risk_score"],
                               "timestamp": f["timestamp"], "session": f["session_id"]})
        per_day: Dict[str, int] = {}
        for e in events:
            d = e["dt"].date().isoformat()
            per_day[d] = per_day.get(d, 0) + 1
        return {
            "window_seconds": 120, "lock_active": is_package_manager_active(),
            "dpkg_total_events": len(events), "log_files": sorted(p.name for p in Path("/var/log").glob("dpkg.log*")),
            "transactions": [{"start": t["start"], "end": t["end"], "packages": t["packages"], "events": t["event_count"],
                              "sample": [f'{e["timestamp"][:19]} {e["action"]} {e["details"]}' for e in t["events"][:6]]}
                             for t in txs[-30:]],
            "per_day": [{"day": d, "events": c} for d, c in sorted(per_day.items())],
            "status_counts": counts, "recent": recent, "sudo_for_update_demo": self.sudo_available(),
            "recent_boot_event": bool(self.lab.recent_boot_package_event()),
        }

    def incidents(self) -> Dict[str, Any]:
        store = IncidentStore(self.lab.db_path)
        return {"sessions": store.get_recent_sessions(60), "findings": store.query_findings(limit=300),
                "alerts": self._alerts(60), "db_path": str(self.lab.db_path)}

    def capabilities(self) -> Dict[str, Any]:
        caps = audit_host_capabilities()
        extra = {
            "cmdline": _read("/proc/cmdline"),
            "lockdown": _read("/sys/kernel/security/lockdown"),
            "apparmor": _read("/sys/module/apparmor/parameters/enabled"),
            "firmware": "UEFI" if Path("/sys/firmware/efi").exists() else "BIOS / Legacy",
            "module_sig_enforce": _read("/sys/module/module/parameters/sig_enforce"),
            "kernel_taint": _read("/proc/sys/kernel/tainted"),
        }
        try:
            extra["virtualization"] = subprocess.run(["systemd-detect-virt"], capture_output=True, text=True,
                                                     timeout=3).stdout.strip() or "none"
        except (OSError, subprocess.SubprocessError):
            extra["virtualization"] = None
        return {"capabilities": caps, "platform": extra}

    def performance(self) -> Dict[str, Any]:
        self.lab.ensure_ready()
        with self.lab.lock:
            t0 = time.time()
            payload, vstatus, _ = load_and_verify_baseline(self.lab.baseline_path, self.lab.key_path)
            t1 = time.time()
            findings = scan_against_baseline(payload) if payload and vstatus == "VALID" else []
            t2 = time.time()
        total_bytes = sum(int(m.get("size") or 0) for m in (payload or {}).get("files", {}).values()
                          if m.get("type") == "REGULAR")
        scan_s = max(1e-6, t2 - t1)
        lat = [x["latency_ms"] for x in self.lab.latencies]
        load = (_read("/proc/loadavg") or "0 0 0").split()[:3]
        return {
            "verify_ms": round((t1 - t0) * 1000, 2), "scan_ms": round(scan_s * 1000, 1),
            "files": len(findings), "bytes_hashed": total_bytes,
            "throughput_mb_s": round(total_bytes / 1048576 / scan_s, 1),
            "rss_mb": round((_rss_kb() or 0) / 1024, 1), "perf_history": self.perf,
            "latencies": self.lab.latencies[-60:],
            "latency_stats": {"n": len(lat), "min": round(min(lat), 2) if lat else None,
                              "median": round(sorted(lat)[len(lat) // 2], 2) if lat else None,
                              "max": round(max(lat), 2) if lat else None},
            "loadavg": load, "monitor": self.lab.monitor_mode(), "cpus": os.cpu_count(),
            "ml_inference_us": (self._report or {}).get("model", {}).get("inference_us_per_sample"),
        }

    def ml(self) -> Dict[str, Any]:
        if self._report is None:
            return {"trained": False, "training": self.training}
        r = dict(self._report)
        r.pop("stats", None)
        r["trained"] = True
        r["training"] = self.training
        return r

    def train(self) -> Dict[str, Any]:
        if not self.train_lock.acquire(blocking=False):
            return {"status": "BUSY"}
        try:
            self.training = True
            report = ml_eval.train_and_evaluate(self.lab)
            self._reload_ml()
            return {"status": "TRAINED", "duration_s": report["duration_s"]}
        finally:
            self.training = False
            self.train_lock.release()

    def attack(self, attack_id: str) -> Dict[str, Any]:
        try:
            return self.lab.run_attack(attack_id, ml_detector=self._detector,
                                       ml_stats=(self._report or {}).get("stats"))
        except NeedsAction as e:
            return {"needs_action": True, "message": str(e), "command": e.command, "attack_id": attack_id}

    def accept_baseline(self) -> Dict[str, Any]:
        with self.lab.lock:
            record = build_baseline_record([self.lab.boot], operator=os.environ.get("USER", "bootguard"),
                                           notes="Re-baselined after verified legitimate update")
            ok, err = save_signed_baseline(record, self.lab.baseline_path, self.lab.key_path)
            store = IncidentStore(self.lab.db_path)
            store.log_audit_action("REBASELINE", os.environ.get("USER", "bootguard"),
                                   f"{record['file_count']} files re-signed", "SUCCESS" if ok else "FAILED")
            return {"status": "RESIGNED" if ok else "FAILED", "error": err, "files": record["file_count"]}


def make_handler(app: App):
    class Handler(SimpleHTTPRequestHandler):
        def __init__(self, *a, **kw):
            super().__init__(*a, directory=str(WEBAPP_DIR), **kw)

        def log_message(self, fmt, *args):  # quieter console
            if "/api/" in (args[0] if args else ""):
                sys.stderr.write("[api] " + (fmt % args) + "\n")

        def end_headers(self):
            if self.path.startswith("/api/"):
                self.send_header("Cache-Control", "no-store")
            super().end_headers()

        def _json(self, data: Any, status: int = 200, record: Optional[str] = None) -> None:
            body = json.dumps(data, default=str).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            if record and status == 200:
                try:
                    RECORD_DIR.mkdir(parents=True, exist_ok=True)
                    (RECORD_DIR / f"{record}.json").write_bytes(body)
                except OSError:
                    pass

        def _guard(self, fn, record: Optional[str] = None):
            try:
                self._json(fn(), record=record)
            except Exception as e:
                traceback.print_exc()
                self._json({"error": str(e), "type": type(e).__name__}, 500)

        def do_GET(self):
            u = urlparse(self.path)
            p = u.path.rstrip("/")
            q = parse_qs(u.query)
            routes = {
                "/api/status": (app.status, None), "/api/overview": (app.overview, "overview"),
                "/api/baseline": (app.lab.baseline_view, "baseline"),
                "/api/attacks": (lambda: {"attacks": ATTACKS}, "attacks"),
                "/api/correlation": (app.correlation, "correlation"), "/api/incidents": (app.incidents, "incidents"),
                "/api/capabilities": (app.capabilities, "capabilities"), "/api/ml": (app.ml, "ml"),
                "/api/performance": (app.performance, "performance"),
                "/api/last": (lambda: app.lab.last_result or {}, None),
            }
            if p in routes:
                fn, rec = routes[p]
                return self._guard(fn, rec)
            if p == "/api/events":
                since = int(q.get("since", ["0"])[0])
                return self._guard(lambda: {"events": [app.lab._public_event(e) for e in app.lab.events_since(since)][-200:],
                                            "seq": app.lab.event_seq, "mode": app.lab.monitor_mode()})
            if p == "/api/ml/dataset.csv":
                f = app.lab.ml_dir / "dataset.csv"
                if not f.is_file():
                    return self._json({"error": "No dataset yet"}, 404)
                data = f.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "text/csv")
                self.send_header("Content-Disposition", "attachment; filename=bootguard_boss_dataset.csv")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            if p.startswith("/api/"):
                return self._json({"error": "Not found"}, 404)
            return super().do_GET()

        def do_POST(self):
            if self.headers.get(CLIENT_HEADER) != "webapp":
                return self._json({"error": f"Missing {CLIENT_HEADER} header"}, 403)
            p = urlparse(self.path).path.rstrip("/")
            if p.startswith("/api/attack/"):
                aid = p.rsplit("/", 1)[-1]
                return self._guard(lambda: app.attack(aid), f"attack-{aid}")
            routes = {"/api/lab/reset": app.lab.reset, "/api/remediate": app.lab.remediate,
                      "/api/ml/train": app.train, "/api/baseline/accept": app.accept_baseline}
            if p in routes:
                return self._guard(routes[p])
            return self._json({"error": "Not found"}, 404)

    return Handler


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="BootGuard web application server")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8085)
    ap.add_argument("--state", default=None, help="State directory (default ~/.bootguard-web)")
    args = ap.parse_args(argv)
    app = App(Path(args.state) if args.state else None)
    app.lab.ensure_ready()
    httpd = ThreadingHTTPServer((args.host, args.port), make_handler(app))
    httpd.daemon_threads = True
    print(f"[*] BootGuard web app on http://{args.host}:{args.port}  (lab: {app.lab.boot}, monitor: {app.lab.monitor_mode()})", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        app.lab._stop_monitor()
    return 0


if __name__ == "__main__":
    sys.exit(main())
