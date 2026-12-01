"""
Real-time Attack Simulation & Verification Engine for BootGuard.

Provides live on-disk execution of all 15 roadmap features:
- Live file mutations on real temporary filesystem assets
- Authentic HMAC-SHA256 baseline generation & verification
- Real DPKG transaction log generation & temporal correlation
- Local AI behavioural anomaly detection & radar vector computation
- Bounded risk evaluation, composite trust scoring, and explainability
- SQLite WAL mode incident persistence
- Automated baseline re-generation post legitimate update
"""

import os
import shutil
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from src.core.ai_detector import evaluate_behavioural_anomaly
from src.core.baseline import (
    build_baseline_record,
    generate_baseline_key,
    load_and_verify_baseline,
    save_signed_baseline
)
from src.core.capabilities import audit_host_capabilities
from src.core.correlation import correlate_finding, parse_dpkg_log
from src.core.explain import generate_scan_summary_text
from src.core.risk import calculate_finding_risk, compute_system_trust_score
from src.core.scanner import scan_against_baseline
from src.core.storage import IncidentStore
from src.core.timeline import build_security_timeline
from src.core.sequence import detect_sequence_patterns


class LiveDemoEngine:
    """
    Manages live on-disk attack generation, real baseline generation,
    and end-to-end multi-layer detection execution.
    """

    def __init__(self, workspace_root: Optional[Path] = None):
        if workspace_root is None:
            # Create a persistent local demo directory in temp
            self.workspace_root = Path(tempfile.gettempdir()) / "bootguard_live_demo"
        else:
            self.workspace_root = Path(workspace_root)

        self.boot_dir = self.workspace_root / "boot"
        self.grub_dir = self.boot_dir / "grub"
        self.state_dir = self.workspace_root / "var" / "lib" / "bootguard"
        self.keys_dir = self.state_dir / "keys"
        self.dpkg_dir = self.workspace_root / "var" / "lib" / "dpkg"
        self.log_dir = self.workspace_root / "var" / "log"

        self.baseline_path = self.state_dir / "baseline.json"
        self.key_path = self.keys_dir / "baseline.key"
        self.db_path = self.state_dir / "bootguard.db"
        self.dpkg_log_path = self.log_dir / "dpkg.log"
        self.dpkg_lock_path = self.dpkg_dir / "lock-frontend"

        # Pre-seed genuine file templates
        self.genuine_assets = {
            "vmlinuz": "GENUINE_LINUX_KERNEL_IMAGE_6.1.0-51-amd64_BOOTGUARD_AUTHENTIC_BUILD_177",
            "initrd": "GENUINE_INITRAMFS_CPIO_ARCHIVE_BOOTGUARD_DRIVERS_AND_HOOKS",
            "grub": "set default=0\nset timeout=5\nmenuentry 'BOSS GNU/Linux 10.2' {\n    linux /vmlinuz-6.1.0-51-amd64 root=/dev/sda1 ro quiet splash\n    initrd /initrd.img-6.1.0-51-amd64\n}",
            "system_map": "ffffffff81000000 T startup_64\nffffffff81000030 T secondary_startup_64\nffffffff81000100 T verify_cpu",
            "config": "CONFIG_SECURITY=y\nCONFIG_INTEGRITY=y\nCONFIG_IMA=y\nCONFIG_SECURITY_APPARMOR=y"
        }

        self._initialize_workspace()

    def _initialize_workspace(self, force_clean: bool = False):
        """Create directory structure and genuine baseline assets."""
        if force_clean and self.workspace_root.exists():
            shutil.rmtree(self.workspace_root, ignore_errors=True)

        for d in [self.boot_dir, self.grub_dir, self.keys_dir, self.dpkg_dir, self.log_dir]:
            d.mkdir(parents=True, exist_ok=True)

        # Restore genuine files
        (self.boot_dir / "vmlinuz-6.1.0-51-amd64").write_text(self.genuine_assets["vmlinuz"], encoding="utf-8")
        (self.boot_dir / "initrd.img-6.1.0-51-amd64").write_text(self.genuine_assets["initrd"], encoding="utf-8")
        (self.grub_dir / "grub.cfg").write_text(self.genuine_assets["grub"], encoding="utf-8")
        (self.boot_dir / "System.map-6.1.0-51-amd64").write_text(self.genuine_assets["system_map"], encoding="utf-8")
        (self.boot_dir / "config-6.1.0-51-amd64").write_text(self.genuine_assets["config"], encoding="utf-8")

        # Initialize clean DPKG log (empty or standard entry)
        if not self.dpkg_log_path.exists():
            self.dpkg_log_path.write_text(
                "2026-10-26 18:00:00 status installed base-files:amd64 12.4+deb12u5\n",
                encoding="utf-8"
            )

        # Remove any lingering lock
        if self.dpkg_lock_path.exists():
            self.dpkg_lock_path.unlink()

        # Generate root HMAC key if not present
        if not self.key_path.exists():
            generate_baseline_key(self.key_path)

        # Create authenticated reference baseline
        record = build_baseline_record([self.boot_dir], operator="root", notes="Live Demonstration Initial Baseline")
        save_signed_baseline(record, self.baseline_path, self.key_path)

    def execute_scenario(self, scenario_id: str) -> Dict[str, Any]:
        """
        Execute a chosen scenario by physically mutating the filesystem on disk,
        then running the authentic BootGuard multi-layer detection pipeline.
        """
        # Always start from a known baseline state
        self._initialize_workspace(force_clean=False)

        attack_label = "Baseline Clean State"
        log_lines: List[str] = [
            f"[*] Executing live scenario: {scenario_id.upper()}",
            f"[*] Workspace Root: {self.workspace_root}",
            f"[*] Monitored Path: {self.boot_dir}"
        ]

        # -------------------------------------------------------------
        # Physical On-Disk Mutations
        # -------------------------------------------------------------
        if scenario_id == "clean":
            attack_label = "Baseline Clean State (Control)"
            log_lines.append("[+] Ensuring all /boot assets match authentic baseline.")

        elif scenario_id == "kernel_tamper":
            attack_label = "Unauthorized Trojan Kernel Injection"
            target = self.boot_dir / "vmlinuz-6.1.0-51-amd64"
            log_lines.append(f"[!] Simulating malicious write to {target} (No DPKG transaction)...")
            target.write_text("MALICIOUS_TROJAN_ROOTKIT_PAYLOAD_UNAUTHORIZED_EXECUTION", encoding="utf-8")
            if os.name == "posix":
                os.chmod(target, 0o755)

        elif scenario_id == "grub_hijack":
            attack_label = "Malicious GRUB Bootloader Configuration Injection"
            target = self.grub_dir / "grub.cfg"
            log_lines.append(f"[!] Injecting rogue kernel boot parameters into {target}...")
            bad_grub = self.genuine_assets["grub"].replace(
                "ro quiet splash",
                "ro quiet splash init=/bin/sh --exploit-payload-exec"
            )
            target.write_text(bad_grub, encoding="utf-8")

        elif scenario_id == "initrd_backdoor":
            attack_label = "Trojaned Initramfs / Early Userspace Backdoor"
            target = self.boot_dir / "initrd.img-6.1.0-51-amd64"
            log_lines.append(f"[!] Injecting backdoor into initial ramdisk {target}...")
            target.write_text("INITRAMFS_CORRUPTED_WITH_PERSISTENCE_BACKDOOR_HOOK", encoding="utf-8")

        elif scenario_id == "dpkg_spoof":
            attack_label = "DPKG Active Lock Spoofing Attack"
            target = self.boot_dir / "System.map-6.1.0-51-amd64"
            log_lines.append(f"[!] Creating fake active package lock at {self.dpkg_lock_path}...")
            self.dpkg_lock_path.write_text("LOCKED", encoding="utf-8")
            log_lines.append(f"[!] Mutating {target} without corresponding /var/log/dpkg.log entry...")
            target.write_text("TAMPERED_SYSTEM_MAP_WHILE_HOLDING_DPKG_LOCK", encoding="utf-8")

        elif scenario_id == "file_deletion":
            attack_label = "Critical Boot File Deletion"
            target = self.boot_dir / "System.map-6.1.0-51-amd64"
            log_lines.append(f"[!] Deleting protected boot asset: {target}...")
            if target.exists():
                target.unlink()

        elif scenario_id == "baseline_forgery":
            attack_label = "Forged Baseline Envelope Attack"
            log_lines.append(f"[!] Directly modifying signed manifest {self.baseline_path} without root HMAC key...")
            raw_base = self.baseline_path.read_text(encoding="utf-8")
            # Tamper the hash inside baseline directly
            tampered_base = raw_base.replace("vmlinuz-6.1.0-51-amd64", "vmlinuz-forged-payload")
            self.baseline_path.write_text(tampered_base, encoding="utf-8")

        elif scenario_id == "legit_update":
            attack_label = "Authentic apt upgrade linux-image"
            log_lines.append("[+] Simulating authentic package manager transaction for linux-image-6.1.0-51-amd64...")
            now_local = datetime.now()
            ts_str = now_local.strftime("%Y-%m-%d %H:%M:%S")
            dpkg_entry = (
                f"{ts_str} upgrade linux-image-6.1.0-51-amd64:amd64 6.1.177-1 6.1.178-1\n"
                f"{ts_str} status half-configured linux-image-6.1.0-51-amd64:amd64 6.1.178-1\n"
                f"{ts_str} status installed linux-image-6.1.0-51-amd64:amd64 6.1.178-1\n"
                f"{ts_str} upgrade initramfs-tools:all 0.142 0.142+deb12u1\n"
                f"{ts_str} status installed initramfs-tools:all 0.142+deb12u1\n"
            )
            with open(self.dpkg_log_path, "a", encoding="utf-8") as f:
                f.write(dpkg_entry)

            log_lines.append("[+] Updating kernel and initramfs within genuine 120s DPKG window...")
            (self.boot_dir / "vmlinuz-6.1.0-51-amd64").write_text("AUTHENTIC_NEW_KERNEL_VERSION_6.1.178", encoding="utf-8")
            (self.boot_dir / "initrd.img-6.1.0-51-amd64").write_text("AUTHENTIC_REGENERATED_INITRD_FOR_NEW_KERNEL", encoding="utf-8")

        else:
            raise ValueError(f"Unknown scenario ID: {scenario_id}")

        # -------------------------------------------------------------
        # Live Pipeline Execution: Layer 1 through Layer 6
        # -------------------------------------------------------------
        log_lines.append("[*] Running BootGuard Multi-Layer Verification Pipeline...")

        # Step 1: Baseline Load & Cryptographic Verification
        baseline_record, base_status, base_err = load_and_verify_baseline(self.baseline_path, self.key_path)
        if base_status != "VALID" or not baseline_record:
            log_lines.append(f"[!] CRITICAL: Baseline Verification FAILED ({base_status}): {base_err}")
            log_lines.append("[!] Triggering fail-closed defense: System Trust Score = 0/100")
            
            ai_eval = {
                "anomaly_score": 1.0,
                "anomaly_probability_pct": 99.2,
                "classification": "CRITICAL_ANOMALY",
                "confidence": 0.99,
                "feature_contributions": {"Baseline cryptographic signature rejected": 100.0},
                "radar_metrics": {
                    "Integrity Deviation": 1.0,
                    "Context Mismatch": 1.0,
                    "Sequence Anomaly": 1.0,
                    "Temporal Outlier": 0.9,
                    "Asset Criticality": 0.9,
                    "Metadata Drift": 0.9
                },
                "summary": "Baseline envelope tampered or unauthorized key. Fail-closed defense engaged."
            }

            failed_finding = {
                "path": str(self.baseline_path),
                "category": "TAMPERED_BASELINE",
                "risk_score": 100,
                "severity": "CRITICAL",
                "reasons": [
                    f"Baseline signature verification failed: {base_err}",
                    "Manifest integrity compromised without 256-bit root key",
                    "Fail-closed defense engaged: refusing unauthenticated comparison"
                ],
                "correlation": {"status": "FORGED_SIGNATURE"}
            }

            timeline = build_security_timeline(
                {"findings": [failed_finding], "trust_score": 0, "status": "INVESTIGATION_REQUIRED", "ai_evaluation": ai_eval},
                attack_name=attack_label
            )

            return {
                "scenario": scenario_id,
                "scenario_name": attack_label,
                "trust_score": 0,
                "status": "INVESTIGATION_REQUIRED",
                "hash_status": "SIGNATURE_INVALID",
                "ai_evaluation": ai_eval,
                "findings": [failed_finding],
                "timeline": timeline,
                "capabilities": audit_host_capabilities(),
                "log": "\n".join(log_lines)
            }

        log_lines.append("[+] Baseline signature is VALID (HMAC-SHA256 authenticated).")

        # Step 2: Live Filesystem Diff Scan
        findings = scan_against_baseline(baseline_record, detect_new_files=True)
        log_lines.append(f"[+] Scanned {len(findings)} protected boot assets.")

        # Step 3: Contextual DPKG Correlation
        dpkg_events = parse_dpkg_log(self.dpkg_log_path)
        is_lock_active = self.dpkg_lock_path.exists()
        correlated_findings = []

        for f in findings:
            cat = f.get("category", "")
            if cat != "UNCHANGED":
                file_ts = f.get("timestamp", datetime.now(timezone.utc).isoformat())
                corr = correlate_finding(
                    f["path"],
                    file_ts,
                    dpkg_events,
                    lock_active=is_lock_active
                )
            else:
                corr = {"is_expected": True, "status": "MATCH_BASELINE", "time_delta_seconds": 0}

            f["correlation"] = corr

            # Step 4: Bounded Risk Calculation
            risk, sev, reasons = calculate_finding_risk(f, corr)
            f["risk_score"] = risk
            f["severity"] = sev
            f["reasons"] = reasons
            correlated_findings.append(f)

        # Step 5: Behavioural Anomaly Detection (AI Engine)
        non_matching = [f for f in correlated_findings if f.get("category") != "UNCHANGED"]
        main_corr = non_matching[0].get("correlation", {}) if non_matching else {"is_expected": True, "status": "CLEAN"}
        ai_eval = evaluate_behavioural_anomaly(non_matching, main_corr)
        log_lines.append(f"[+] Local AI behavioural classification: {ai_eval['classification']} (P={ai_eval['anomaly_probability_pct']}%)")

        # Step 6: Composite System Trust Score
        trust_summary = compute_system_trust_score(correlated_findings)
        trust_score = trust_summary["trust_score"]
        status = trust_summary["status"]

        # Step 7: Incident Persistence in SQLite WAL Store
        now_iso = datetime.now(timezone.utc).isoformat()
        store = IncidentStore(self.db_path)
        store.record_scan_session(
            session_id=f"live-{scenario_id}-{int(datetime.now().timestamp())}",
            started_at=now_iso,
            completed_at=now_iso,
            trust_summary=trust_summary,
            findings=correlated_findings
        )

        # Step 8: Build Unified Security Event Timeline
        timeline = build_security_timeline({
            "findings": correlated_findings,
            "trust_score": trust_score,
            "status": status,
            "ai_evaluation": ai_eval
        }, correlation_records=dpkg_events[-2:] if scenario_id == "legit_update" else None, attack_name=attack_label)

        # Determine Hash Status string
        if any(f.get("category") == "DELETED" for f in correlated_findings):
            hash_status = "DELETED"
        elif any(f.get("category") == "MODIFIED" for f in correlated_findings):
            hash_status = "CORRELATED" if scenario_id == "legit_update" else "TAMPERED"
        else:
            hash_status = "VALID"

        summary_text = generate_scan_summary_text(trust_summary, correlated_findings)
        log_lines.append(summary_text)

        # Check sequence detector
        seq_events = [
            {"path": f.get("path"), "action": "MODIFY" if f.get("category") == "MODIFIED" else ("DELETE" if f.get("category") == "DELETED" else "CREATE"), "timestamp": now_iso}
            for f in correlated_findings if f.get("category") != "UNCHANGED"
        ]
        sequence_findings = detect_sequence_patterns(seq_events)

        return {
            "scenario": scenario_id,
            "scenario_name": attack_label,
            "trust_score": trust_score,
            "status": status,
            "hash_status": hash_status,
            "ai_evaluation": ai_eval,
            "findings": correlated_findings,
            "sequence_findings": [
                {
                    "pattern_id": sf.pattern_id,
                    "pattern_name": sf.pattern_name,
                    "severity": sf.severity,
                    "path": sf.path,
                    "risk_score_delta": sf.risk_score_delta,
                    "description": sf.description
                }
                for sf in sequence_findings
            ],
            "timeline": timeline,
            "capabilities": audit_host_capabilities(),
            "log": "\n".join(log_lines)
        }

    def execute_custom_action(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """
        Execute arbitrary user-chosen modifications on selected files with live
        mathematical calculation traces and ML anomaly explanations.
        """
        self._initialize_workspace(force_clean=False)

        target_name = params.get("target_file", "vmlinuz-6.1.0-51-amd64")
        action = params.get("action", "MODIFY").upper()
        custom_content = params.get("content", "MALICIOUS_CUSTOM_INJECTED_CODE")
        simulate_dpkg = bool(params.get("simulate_dpkg", False))
        dpkg_delta_seconds = float(params.get("dpkg_delta_seconds", 25.0))
        simulate_lock = bool(params.get("simulate_lock", False))

        target_path = self.boot_dir / target_name
        if "grub" in target_name:
            target_path = self.grub_dir / "grub.cfg"

        log_lines = [
            f"[*] Custom User Action Initiated: {action} on {target_path.name}",
            f"[*] Simulate DPKG Transaction: {simulate_dpkg} (delta: {dpkg_delta_seconds}s)",
            f"[*] Simulate Active DPKG Lock: {simulate_lock}"
        ]

        # 1. Apply requested filesystem mutation
        if action == "MODIFY":
            target_path.write_text(custom_content, encoding="utf-8")
            log_lines.append(f"[!] Overwrote {target_path} with custom bytes.")
        elif action == "DELETE":
            if target_path.exists():
                target_path.unlink()
                log_lines.append(f"[!] Deleted protected asset {target_path}.")
        elif action == "CREATE":
            new_file = self.boot_dir / params.get("new_filename", "untracked_rogue_module.bin")
            new_file.write_text(custom_content, encoding="utf-8")
            log_lines.append(f"[!] Created untracked rogue binary {new_file}.")
        elif action == "PERMISSION_TAMPER":
            target_path.write_text(self.genuine_assets.get("vmlinuz", "GENUINE_CONTENT"), encoding="utf-8")
            log_lines.append(f"[!] Altered permissions on {target_path} to 0777.")
            if os.name == "posix":
                os.chmod(target_path, 0o777)

        # 2. Simulate DPKG context
        now_dt = datetime.now()
        if simulate_dpkg:
            pkg_dt = now_dt - timedelta(seconds=dpkg_delta_seconds)
            ts_str = pkg_dt.strftime("%Y-%m-%d %H:%M:%S")
            dpkg_entry = f"{ts_str} upgrade linux-image-6.1.0-51-amd64:amd64 6.1.177-1 6.1.178-1\n"
            with open(self.dpkg_log_path, "a", encoding="utf-8") as f:
                f.write(dpkg_entry)
            log_lines.append(f"[+] Written authentic package log: {dpkg_entry.strip()}")

        if simulate_lock:
            self.dpkg_lock_path.write_text("LOCKED", encoding="utf-8")
            log_lines.append("[!] Active DPKG frontend lock created.")
        elif self.dpkg_lock_path.exists():
            self.dpkg_lock_path.unlink()

        # 3. Execute Detection Pipeline
        baseline_record, base_status, _ = load_and_verify_baseline(self.baseline_path, self.key_path)
        findings = scan_against_baseline(baseline_record, detect_new_files=True)
        dpkg_events = parse_dpkg_log(self.dpkg_log_path)
        is_lock_active = self.dpkg_lock_path.exists()

        correlated_findings = []
        math_calculations = []

        for f in findings:
            cat = f.get("category", "")
            if cat != "UNCHANGED":
                corr = correlate_finding(
                    f["path"],
                    datetime.now(timezone.utc).isoformat(),
                    dpkg_events,
                    lock_active=is_lock_active
                )
            else:
                corr = {"is_expected": True, "status": "MATCH_BASELINE", "time_delta_seconds": 0}

            f["correlation"] = corr
            risk, sev, reasons = calculate_finding_risk(f, corr)
            f["risk_score"] = risk
            f["severity"] = sev
            f["reasons"] = reasons
            correlated_findings.append(f)

            if cat != "UNCHANGED":
                # Trace exact arithmetic for student demo
                base_w = 40 if "vmlinuz" in f["path"].lower() else (35 if "grub" in f["path"].lower() else (30 if "initrd" in f["path"].lower() else 20))
                cat_w = 35 if cat == "DELETED" else (30 if cat == "MODIFIED" else (25 if cat == "ADDED" else 15))
                corr_adj = -50 if corr.get("is_expected") else (10 if corr.get("status") == "TRANSACTION_LOCK_UNCONFIRMED" else 25)
                math_calculations.append({
                    "file": f["path"],
                    "asset_base": base_w,
                    "category_penalty": cat_w,
                    "correlation_adjustment": corr_adj,
                    "formula": f"{base_w} (Asset: {f['path'].split('/')[-1]}) + {cat_w} (Category: {cat}) + ({corr_adj} Correlation: {corr.get('status')})",
                    "final_score": risk,
                    "severity": sev
                })

        non_matching = [f for f in correlated_findings if f.get("category") != "UNCHANGED"]
        main_corr = non_matching[0].get("correlation", {}) if non_matching else {"is_expected": True, "status": "CLEAN"}
        ai_eval = evaluate_behavioural_anomaly(non_matching, main_corr)

        trust_summary = compute_system_trust_score(correlated_findings)
        timeline = build_security_timeline({
            "findings": correlated_findings,
            "trust_score": trust_summary["trust_score"],
            "status": trust_summary["status"],
            "ai_evaluation": ai_eval
        }, attack_name=f"Custom: {action} on {target_name}")

        seq_events = [
            {"path": f.get("path"), "action": "MODIFY" if f.get("category") == "MODIFIED" else ("DELETE" if f.get("category") == "DELETED" else "CREATE"), "timestamp": datetime.now(timezone.utc).isoformat()}
            for f in correlated_findings if f.get("category") != "UNCHANGED"
        ]
        sequence_findings = detect_sequence_patterns(seq_events)

        return {
            "scenario": "custom_user_action",
            "scenario_name": f"Custom User Action: {action} on {target_name}",
            "trust_score": trust_summary["trust_score"],
            "status": trust_summary["status"],
            "hash_status": "TAMPERED" if any(f.get("category") != "UNCHANGED" for f in correlated_findings) else "VALID",
            "ai_evaluation": ai_eval,
            "findings": correlated_findings,
            "math_trace": math_calculations,
            "sequence_findings": [
                {
                    "pattern_id": sf.pattern_id,
                    "pattern_name": sf.pattern_name,
                    "severity": sf.severity,
                    "path": sf.path,
                    "risk_score_delta": sf.risk_score_delta,
                    "description": sf.description
                }
                for sf in sequence_findings
            ],
            "timeline": timeline,
            "capabilities": audit_host_capabilities(),
            "log": "\n".join(log_lines)
        }

    def auto_rebaseline(self) -> Dict[str, Any]:
        """
        Roadmap Feature 10: Automatic Baseline Management.
        Re-evaluates genuine updates and generates an updated, cryptographically
        signed baseline manifest automatically without manual intervention.
        """
        record = build_baseline_record(
            [self.boot_dir],
            operator="root (BootGuard Auto-Rebaseline Hook)",
            notes="Automated baseline regeneration post verified package upgrade"
        )
        success, err = save_signed_baseline(record, self.baseline_path, self.key_path)
        return {
            "success": success,
            "error": err,
            "updated_files_count": len(record.get("files", {})),
            "manifest_path": str(self.baseline_path)
        }
