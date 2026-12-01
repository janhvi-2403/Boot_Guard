"""BootGuard Primary Administrative Command-Line Interface."""

import argparse
import json
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

from src.core.baseline import (
    build_baseline_record,
    generate_baseline_key,
    load_and_verify_baseline,
    save_signed_baseline
)
from src.core.capabilities import audit_host_capabilities
from src.core.correlation import (
    correlate_finding,
    is_package_manager_active,
    parse_dpkg_log
)
from src.core.explain import generate_scan_summary_text
from src.core.risk import calculate_finding_risk, compute_system_trust_score
from src.core.scanner import scan_against_baseline
from src.core.storage import IncidentStore
from src.core.ml_model import IsolationForestAnomalyDetector, DEFAULT_MODEL_PATH, DEFAULT_METADATA_PATH


def cmd_keygen(args):
    key_path = Path(args.out)
    print(f"[*] Generating cryptographically secure HMAC baseline key at {key_path}...")
    key, err = generate_baseline_key(key_path)
    if not key:
        print(f"[!] Key generation failed: {err}", file=sys.stderr)
        return 1
    print(f"[+] Key generated successfully at {key_path} (32 bytes / 256 bits, mode 0600)")
    return 0


def cmd_create_baseline(args):
    paths = [Path(p.strip()) for p in args.paths.split(",")]
    out_path = Path(args.out)
    key_path = Path(args.key)

    if not key_path.exists():
        if args.auto_key:
            print(f"[*] Key missing at {key_path}. Initializing new baseline key (--auto-key enabled)...")
            key, key_err = generate_baseline_key(key_path)
            if not key:
                print(f"[!] Key initialization failed: {key_err}", file=sys.stderr)
                return 1
        else:
            print(f"[!] Key not found at {key_path}. Provide an existing key or use --auto-key to generate one explicitly.", file=sys.stderr)
            return 1

    print(f"[*] Inventorying target paths: {paths}...")
    record = build_baseline_record(paths, operator=args.operator, notes=args.notes)
    
    success, err = save_signed_baseline(record, out_path, key_path)
    if not success:
        print(f"[!] Error saving baseline: {err}", file=sys.stderr)
        return 1

    print(f"[+] Signed baseline created successfully: {out_path} ({record['file_count']} files)")
    print(f"[+] Authenticated with HMAC Key: {key_path}")
    return 0


def cmd_verify_baseline(args):
    base_path = Path(args.baseline)
    key_path = Path(args.key)
    print(f"[*] Verifying baseline signature at {base_path}...")
    payload, status, err = load_and_verify_baseline(base_path, key_path)

    if status == "VALID":
        print(f"[+] Baseline signature is VALID (HMAC-SHA256).")
        print(f"    Version: {payload.get('version')}, Created: {payload.get('created_at')}, Files: {payload.get('file_count')}")
        return 0
    elif status == "KEY_MISSING":
        print(f"[-] WARNING: Baseline loaded without cryptographic signature check: {err}")
        return 2
    else:
        print(f"[!] Baseline Verification FAILED: {status} - {err}", file=sys.stderr)
        return 1


def cmd_scan(args):
    base_path = Path(args.baseline)
    key_path = Path(args.key)
    db_path = Path(args.db)

    started_at = datetime.now(timezone.utc).isoformat()
    session_id = f"scan-{uuid.uuid4().hex[:8]}"

    payload, status, err = load_and_verify_baseline(base_path, key_path)
    if status == "KEY_MISSING":
        # Fail closed: without the key the baseline cannot be authenticated, so an
        # attacker could forge baseline hashes and delete the key to hide tampering.
        print(f"[!] Cannot perform scan: signing key unavailable, baseline cannot be authenticated ({err})", file=sys.stderr)
        print("[!] Possible tampering: restore the key from secure storage or re-create a trusted baseline.", file=sys.stderr)
        return 1
    if status != "VALID":
        print(f"[!] Cannot perform scan: baseline is invalid ({status}: {err})", file=sys.stderr)
        return 1

    print(f"[*] Running integrity scan (Session: {session_id})...")
    raw_findings = scan_against_baseline(payload)

    # Gather correlation context
    lock_active = is_package_manager_active()
    dpkg_events = parse_dpkg_log()

    evaluated_findings = []
    for f in raw_findings:
        corr = correlate_finding(
            f["path"],
            f.get("timestamp", started_at),
            dpkg_events,
            lock_active=lock_active
        )
        risk_score, severity, reasons = calculate_finding_risk(f, corr)
        f["correlation"] = corr
        f["risk_score"] = risk_score
        f["severity"] = severity
        f["reasons"] = reasons
        evaluated_findings.append(f)

    completed_at = datetime.now(timezone.utc).isoformat()
    trust_summary = compute_system_trust_score(evaluated_findings)

    # Record in SQLite store
    store = IncidentStore(db_path)
    store.record_scan_session(session_id, started_at, completed_at, trust_summary, evaluated_findings)

    if args.json:
        report_data = {
            "session_id": session_id,
            "started_at": started_at,
            "completed_at": completed_at,
            "trust_summary": trust_summary,
            "findings": evaluated_findings
        }
        print(json.dumps(report_data, indent=2))
    else:
        summary_text = generate_scan_summary_text(trust_summary, evaluated_findings)
        print(summary_text)

    # Exit non-zero if critical or high anomalies found
    if trust_summary["critical_count"] > 0 or trust_summary["high_count"] > 0:
        return 2
    return 0


def cmd_capabilities(args):
    print("[*] Probing host security capabilities...")
    caps = audit_host_capabilities()
    if args.json:
        print(json.dumps(caps, indent=2))
    else:
        print("===========================================================")
        print("           HOST SECURITY CAPABILITIES AUDIT                ")
        print("===========================================================")
        for cap_name, info in caps.items():
            print(f"[{info.get('status', 'UNKNOWN')}] {cap_name.upper()}:")
            print(f"  Details: {info.get('details')}")
        print("===========================================================")
    return 0


def cmd_report(args):
    store = IncidentStore(Path(args.db))
    findings = store.query_findings(severity=args.severity, limit=args.limit)
    if args.json:
        print(json.dumps(findings, indent=2))
    else:
        print(f"[*] Recent Findings in Store ({len(findings)} returned):")
        for f in findings:
            print(f"[{f['severity']}] {f['timestamp']} - {f['path']} ({f['category']}) - Risk: {f['risk_score']}")
            for r in f.get("reasons", []):
                print(f"    - {r}")
    return 0


def cmd_train_ml(args):
    model_path = Path(args.model)
    metadata_path = Path(args.metadata)
    data_path = Path(args.data) if args.data else None

    print(f"[*] Initializing Isolation Forest model training pipeline...")
    detector = IsolationForestAnomalyDetector(model_path=model_path, metadata_path=metadata_path)

    observations = []
    if data_path and data_path.is_file():
        print(f"[*] Reading observations from {data_path}...")
        try:
            with open(data_path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    record = json.loads(line)
                    finding = record.get("finding", record)
                    corr = record.get("correlation", {})
                    observations.append((finding, corr))
        except Exception as e:
            print(f"[!] Error parsing dataset: {e}", file=sys.stderr)
            return 1
    else:
        print("[*] Generating reference training telemetry from baseline system profiles...")
        # Synthesize legitimate administrative patterns for calibration
        now = datetime.now(timezone.utc).isoformat()
        for i in range(15):
            finding = {
                "category": "MODIFIED" if i % 3 == 0 else "UNCHANGED",
                "path": f"/boot/vmlinuz-6.1.0-5{i}-amd64",
                "risk_score": 10 if i % 3 == 0 else 0,
                "timestamp": now,
                "metadata_diff": {"size_change": 1024} if i % 3 == 0 else {}
            }
            corr = {
                "is_expected": True,
                "status": "EXPECTED_PACKAGE_UPDATE",
                "matched_package": "linux-image-6.1.0-amd64",
                "time_delta_seconds": 15.0 + i
            }
            observations.append((finding, corr))

    try:
        meta = detector.train(observations, contamination=args.contamination)
        print(f"[+] Isolation Forest trained successfully on {meta['training_samples']} samples!")
        print(f"    Model saved to: {model_path}")
        print(f"    Metadata saved to: {metadata_path}")
        print(f"    Feature vector dimension: {meta['feature_count']}")
        print(f"    Decision score bounds: [{meta['decision_bounds']['min']:.4f}, {meta['decision_bounds']['max']:.4f}]")
        return 0
    except Exception as e:
        print(f"[!] Training failed: {e}", file=sys.stderr)
        return 1


def cmd_dashboard(args):
    import webbrowser
    from src.server import create_server

    port = args.port
    dashboard_dir = Path(__file__).resolve().parent.parent / "dashboard"
    if not dashboard_dir.exists():
        print(f"[!] Dashboard directory not found at {dashboard_dir}", file=sys.stderr)
        return 1

    httpd = None
    target_port = port
    for p in [target_port, 8085, 8090, 5000, 3000]:
        try:
            httpd = create_server("127.0.0.1", p, dashboard_dir)
            port = p
            break
        except OSError:
            continue

    if not httpd:
        print(f"[!] Could not bind to port {target_port} or any fallback port.", file=sys.stderr)
        return 1

    print(f"[*] Starting BootGuard Web Dashboard on http://127.0.0.1:{port}...")
    print(f"[*] REST API Endpoints active: /api/scenario, /api/rebaseline, /api/capabilities, /api/status")
    print(f"[*] Serving files from: {dashboard_dir}")
    print("[*] Press Ctrl+C to stop the dashboard server.")

    if not args.no_browser:
        try:
            webbrowser.open(f"http://127.0.0.1:{port}")
        except Exception:
            pass

    try:
        with httpd:
            httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Dashboard server stopped.")
        return 0
    except OSError as e:
        print(f"[!] Server error on port {port}: {e}", file=sys.stderr)
        return 1


def main():
    parser = argparse.ArgumentParser(
        prog="bootguard",
        description="BootGuard: Linux Boot & Runtime Integrity Security System"
    )
    subparsers = parser.add_subparsers(dest="subcommand", help="Available subcommands")

    # Baseline subcommand
    p_base = subparsers.add_parser("baseline", help="Manage cryptographic integrity baselines")
    base_sub = p_base.add_subparsers(dest="base_action")
    
    p_base_keygen = base_sub.add_parser("keygen", help="Explicitly generate a new HMAC signing key")
    p_base_keygen.add_argument("--out", default="/var/lib/bootguard/keys/baseline.key", help="Key destination path")
    p_base_keygen.set_defaults(func=cmd_keygen)

    p_base_create = base_sub.add_parser("create", help="Create and sign a new integrity baseline")
    p_base_create.add_argument("--paths", default="/boot", help="Comma-separated paths to inventory")
    p_base_create.add_argument("--out", default="/var/lib/bootguard/baseline.json", help="Destination baseline path")
    p_base_create.add_argument("--key", default="/var/lib/bootguard/keys/baseline.key", help="HMAC signing key path")
    p_base_create.add_argument("--auto-key", action="store_true", help="Explicitly initialize key if missing")
    p_base_create.add_argument("--operator", default="root", help="Operator audit identity")
    p_base_create.add_argument("--notes", default="Administrative baseline generation", help="Baseline audit notes")
    p_base_create.set_defaults(func=cmd_create_baseline)

    p_base_verify = base_sub.add_parser("verify", help="Verify cryptographic baseline authenticity")
    p_base_verify.add_argument("--baseline", default="/var/lib/bootguard/baseline.json", help="Baseline path")
    p_base_verify.add_argument("--key", default="/var/lib/bootguard/keys/baseline.key", help="HMAC signing key path")
    p_base_verify.set_defaults(func=cmd_verify_baseline)

    # Scan subcommand
    p_scan = subparsers.add_parser("scan", help="Execute an integrity scan against baseline")
    p_scan.add_argument("--baseline", default="/var/lib/bootguard/baseline.json", help="Baseline path")
    p_scan.add_argument("--key", default="/var/lib/bootguard/keys/baseline.key", help="HMAC signing key path")
    p_scan.add_argument("--db", default="/var/lib/bootguard/bootguard.db", help="Incident store database path")
    p_scan.add_argument("--json", action="store_true", help="Output machine-readable JSON")
    p_scan.set_defaults(func=cmd_scan)

    # Capabilities subcommand
    p_caps = subparsers.add_parser("audit-capabilities", help="Audit host TPM, Secure Boot, and IMA support")
    p_caps.add_argument("--json", action="store_true", help="Output machine-readable JSON")
    p_caps.set_defaults(func=cmd_capabilities)

    # Report subcommand
    p_rep = subparsers.add_parser("report", help="Query stored security findings")
    p_rep.add_argument("--db", default="/var/lib/bootguard/bootguard.db", help="Incident store database path")
    p_rep.add_argument("--severity", choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"], help="Filter by severity")
    p_rep.add_argument("--limit", type=int, default=20, help="Maximum findings to return")
    p_rep.add_argument("--json", action="store_true", help="Output machine-readable JSON")
    p_rep.set_defaults(func=cmd_report)

    # Train ML subcommand
    p_train = subparsers.add_parser("train-ml", help="Train Isolation Forest anomaly detection model")
    p_train.add_argument("--data", help="Optional path to training observations JSONL")
    p_train.add_argument("--model", default=str(DEFAULT_MODEL_PATH), help="Destination joblib model path")
    p_train.add_argument("--metadata", default=str(DEFAULT_METADATA_PATH), help="Destination metadata JSON path")
    p_train.add_argument("--contamination", type=float, default=0.05, help="Expected outlier contamination rate")
    p_train.set_defaults(func=cmd_train_ml)

    # Dashboard subcommand
    p_dash = subparsers.add_parser("dashboard", help="Launch interactive security dashboard")
    p_dash.add_argument("--port", type=int, default=8080, help="HTTP server port (default: 8080)")
    p_dash.add_argument("--no-browser", action="store_true", help="Do not automatically open browser")
    p_dash.set_defaults(func=cmd_dashboard)

    args = parser.parse_args()
    if not hasattr(args, "func"):
        parser.print_help()
        return 1

    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
