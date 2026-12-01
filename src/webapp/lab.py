"""
BootGuard Attack Lab.

Runs real attacks against a lab copy of the host's /boot directory and pushes the
result through the complete BootGuard pipeline:

    attack -> inotify -> baseline verification -> integrity scan -> dpkg correlation
           -> risk engine -> Isolation Forest -> sequence detector -> verdict & response

Safety: every mutation is confined to ``<state>/lab/boot``. The real /boot is only
ever read (snapshot + legitimate-update sync).
"""

from __future__ import annotations

import gzip
import hashlib
import os
import platform
import re
import shutil
import stat
import struct
import subprocess
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from src.core.alerts import AlertDispatcher
from src.core.baseline import (
    build_baseline_record,
    generate_baseline_key,
    load_and_verify_baseline,
    save_signed_baseline,
)
from src.core.correlation import correlate_finding, dpkg_event_package, is_boot_package_event, is_package_manager_active
from src.core.inotify_monitor import RealTimeBootMonitor
from src.core.integrity import calculate_sha256
from src.core.risk import calculate_finding_risk, compute_system_trust_score
from src.core.scanner import scan_against_baseline
from src.core.sequence import detect_sequence_patterns
from src.core.storage import IncidentStore

DEFAULT_STATE_ROOT = Path(os.environ.get("BOOTGUARD_WEB_STATE", str(Path.home() / ".bootguard-web")))
REAL_BOOT = Path("/boot")
CORRELATION_WINDOW = 120

DPKG_LINE = re.compile(r"^(\d{4}-\d{2}-\d{2}\s\d{2}:\d{2}:\d{2})\s+(\w+)\s+(.+)$")


# ---------------------------------------------------------------------------
# dpkg history (all rotated logs, including .gz)
# ---------------------------------------------------------------------------
def load_dpkg_history(log_dir: Path = Path("/var/log")) -> List[Dict[str, Any]]:
    """Parse every dpkg.log* file (plain and gzip) into UTC-stamped events."""
    events: List[Dict[str, Any]] = []
    if not log_dir.is_dir():
        return events
    local_tz = datetime.now().astimezone().tzinfo
    for p in sorted(log_dir.glob("dpkg.log*")):
        try:
            opener = gzip.open if p.suffix == ".gz" else open
            with opener(p, "rt", encoding="utf-8", errors="replace") as fh:  # type: ignore[operator]
                for line in fh:
                    m = DPKG_LINE.match(line.strip())
                    if not m:
                        continue
                    ts, action, rest = m.groups()
                    try:
                        dt = datetime.strptime(ts, "%Y-%m-%d %H:%M:%S").replace(tzinfo=local_tz).astimezone(timezone.utc)
                    except ValueError:
                        continue
                    events.append({"timestamp": dt.isoformat(), "dt": dt, "action": action, "details": rest})
        except OSError:
            continue
    events.sort(key=lambda e: e["dt"])
    return events


def boot_transactions(events: List[Dict[str, Any]], gap_seconds: int = 300) -> List[Dict[str, Any]]:
    """Cluster boot-relevant dpkg events into package transactions."""
    boot_events = [e for e in events if is_boot_package_event(e)]
    txs: List[Dict[str, Any]] = []
    for ev in boot_events:
        if txs and (ev["dt"] - txs[-1]["end_dt"]).total_seconds() <= gap_seconds:
            tx = txs[-1]
            tx["end_dt"] = ev["dt"]
            tx["events"].append(ev)
        else:
            txs.append({"start_dt": ev["dt"], "end_dt": ev["dt"], "events": [ev]})
    out = []
    for tx in txs:
        pkgs = sorted({dpkg_event_package(e) for e in tx["events"]} - {""})
        out.append({
            "start": tx["start_dt"].isoformat(),
            "end": tx["end_dt"].isoformat(),
            "start_dt": tx["start_dt"],
            "end_dt": tx["end_dt"],
            "event_count": len(tx["events"]),
            "packages": pkgs[:12],
            "events": tx["events"],
        })
    return out


# ---------------------------------------------------------------------------
# Minimal cpio "newc" writer (the format the Linux kernel unpacks for initramfs)
# ---------------------------------------------------------------------------
def build_newc_cpio(entries: List[Tuple[str, bytes, int]]) -> bytes:
    """entries: (name, data, mode). Directories have data b'' and a S_IFDIR mode."""
    out = bytearray()
    ino = 1000

    def pad4(n: int) -> bytes:
        return b"\0" * ((4 - n % 4) % 4)

    def emit(name: str, data: bytes, mode: int) -> None:
        nonlocal ino
        name_b = name.encode() + b"\0"
        header = "070701" + "".join(f"{v:08X}" for v in (
            ino, mode, 0, 0, 1, int(time.time()), len(data), 0, 0, 0, 0, len(name_b), 0))
        out.extend(header.encode())
        out.extend(name_b)
        out.extend(pad4(110 + len(name_b)))
        out.extend(data)
        out.extend(pad4(len(data)))
        ino += 1

    for name, data, mode in entries:
        emit(name, data, mode)
    emit("TRAILER!!!", b"", 0)
    out.extend(b"\0" * ((512 - len(out) % 512) % 512))
    return bytes(out)


# ---------------------------------------------------------------------------
# Attack catalogue
# ---------------------------------------------------------------------------
ATTACKS: List[Dict[str, Any]] = [
    {
        "id": "kernel_trojan", "name": "Trojaned Kernel Image", "group": "Kernel",
        "technique": "MITRE ATT&CK T1542 - Pre-OS Boot (bootkit)",
        "summary": "Patch the kernel binary so malicious code runs in ring 0 on every boot.",
        "real_world": "Bootkits such as BlackLotus and CosmicStrand persist below the OS, invisible to antivirus because they run first.",
        "bootguard": "SHA-256 of vmlinuz no longer matches the signed baseline; no dpkg transaction explains it, so risk is CRITICAL.",
        "label": "attack",
    },
    {
        "id": "kernel_downgrade", "name": "Kernel Downgrade / Rollback", "group": "Kernel",
        "technique": "T1542 / Downgrade attack",
        "summary": "Replace the current kernel with an older, still-signed but vulnerable kernel image.",
        "real_world": "Rollback attacks re-open patched vulnerabilities while every file still looks like a genuine vendor binary.",
        "bootguard": "The file is genuine, but its hash differs from the baseline for this path and no package operation performed the change.",
        "label": "attack",
    },
    {
        "id": "grub_init_bash", "name": "GRUB init=/bin/bash Hijack", "group": "Bootloader",
        "technique": "T1542.003 - Bootkit / boot parameter tampering",
        "summary": "Add init=/bin/bash to the kernel command line: a root shell at boot with no password.",
        "real_world": "Classic physical-access attack on unattended government desktops and kiosks.",
        "bootguard": "grub.cfg hash mismatch with no grub/kernel package activity: CRITICAL bootloader tampering.",
        "label": "attack",
    },
    {
        "id": "grub_disable_security", "name": "Disable Kernel Security via GRUB", "group": "Bootloader",
        "technique": "T1562 - Impair Defenses",
        "summary": "Append apparmor=0 security=none module.sig_enforce=0 lockdown=none to the boot line.",
        "real_world": "Turns off AppArmor, module signature enforcement and lockdown so a rootkit module can load after reboot.",
        "bootguard": "Bootloader configuration changed outside any package transaction.",
        "label": "attack",
    },
    {
        "id": "initramfs_backdoor", "name": "Initramfs Backdoor (Evil Maid)", "group": "Initramfs",
        "technique": "T1542 / Evil-maid attack",
        "summary": "Append a cpio archive with a hook script that runs before the root disk is mounted.",
        "real_world": "Used to capture the LUKS disk-encryption passphrase; the kernel unpacks every appended cpio archive.",
        "bootguard": "initrd hash and size change with no initramfs-tools or kernel update in the correlation window.",
        "label": "attack",
    },
    {
        "id": "rogue_kernel", "name": "Rogue Kernel Dropped", "group": "Kernel",
        "technique": "T1542 / Hidden boot entry",
        "summary": "Plant an extra kernel image in /boot for a hidden or fallback boot entry.",
        "real_world": "An attacker-controlled kernel can be selected later via grubenv's next_entry.",
        "bootguard": "New file that is not in the baseline, named like a kernel, with no package install: CRITICAL.",
        "label": "attack",
    },
    {
        "id": "evidence_deletion", "name": "Boot Artifact Deletion", "group": "Anti-forensics",
        "technique": "T1070.004 - File Deletion",
        "summary": "Delete the kernel config file to hamper forensic analysis.",
        "real_world": "Attackers remove artefacts that would reveal the original kernel build options.",
        "bootguard": "Baseline file missing from disk: DELETED finding.",
        "label": "attack",
    },
    {
        "id": "permission_tamper", "name": "Permission Tampering", "group": "Persistence prep",
        "technique": "T1222.002 - Linux File Permissions Modification",
        "summary": "Make the initramfs world-writable (0666) so any user can replace it later.",
        "real_world": "A low-privilege foothold that becomes a full boot compromise on the next update.",
        "bootguard": "Content unchanged, but mode differs from baseline: METADATA_CHANGED.",
        "label": "attack",
    },
    {
        "id": "timestomp_grubenv", "name": "Timestomped grubenv (next_entry)", "group": "Bootloader",
        "technique": "T1070.006 - Timestomp",
        "summary": "Set next_entry in grubenv, keep the size identical and restore the original modification time.",
        "real_world": "Size and date look untouched, so tools that compare timestamps or sizes miss it.",
        "bootguard": "Only cryptography catches it: same size, same mtime, different SHA-256.",
        "label": "attack",
    },
    {
        "id": "symlink_hijack", "name": "Symlink Hijack of initrd", "group": "Initramfs",
        "technique": "T1574 - Hijack Execution Flow",
        "summary": "Replace the initramfs with a symlink to an attacker-controlled file.",
        "real_world": "Redirects what the bootloader loads without rewriting the original bytes in place.",
        "bootguard": "File type substituted REGULAR -> SYMLINK: reported as a content modification.",
        "label": "attack",
    },
    {
        "id": "dropper_sequence", "name": "Create-Modify-Delete Dropper", "group": "Real-time",
        "technique": "T1070 - Indicator Removal",
        "summary": "Drop a staging file in /boot, write to it and delete it within milliseconds.",
        "real_world": "A periodic scanner sees nothing because the file is gone before the next scan.",
        "bootguard": "inotify captures each event; the sequence detector flags the CREATE->MODIFY->DELETE pattern.",
        "label": "attack",
    },
    {
        "id": "baseline_forgery", "name": "Baseline Forgery", "group": "Anti-forensics",
        "technique": "T1565 - Data Manipulation",
        "summary": "Edit the baseline so a tampered kernel's hash looks trusted.",
        "real_world": "Defeats naive integrity checkers that store their reference data unprotected.",
        "bootguard": "HMAC-SHA256 signature verification fails, so the scan is refused.",
        "label": "attack",
    },
    {
        "id": "key_deletion", "name": "Forgery + Signing Key Deletion", "group": "Anti-forensics",
        "technique": "T1565 / T1485",
        "summary": "Forge the baseline and delete the HMAC key so the signature cannot be checked.",
        "real_world": "Attempts to push the tool into an unauthenticated fallback mode.",
        "bootguard": "Fails closed: without the key the baseline cannot be authenticated, so the scan is refused.",
        "label": "attack",
    },
    {
        "id": "legit_update", "name": "Legitimate Kernel Re-install", "group": "Benign",
        "technique": "Normal administration",
        "summary": "apt reinstalls the BOSS kernel package; initramfs is regenerated.",
        "real_world": "Every update changes /boot. Plain integrity checkers raise false alarms here.",
        "bootguard": "The change is correlated with a real dpkg transaction: EXPECTED_PACKAGE_UPDATE, low risk.",
        "label": "benign",
    },
    {
        "id": "piggyback", "name": "Piggyback During Update (limitation)", "group": "Research gap",
        "technique": "Timing-window abuse",
        "summary": "Tamper with the kernel inside the 120 s window right after a genuine update.",
        "real_world": "Time-based correlation cannot distinguish the attacker's write from the package's write.",
        "bootguard": "Honest limitation: classified as expected. Fix under development: package provenance verification.",
        "label": "attack",
    },
]
ATTACK_INDEX = {a["id"]: a for a in ATTACKS}


def _sha(path: Path) -> Optional[str]:
    if path.is_symlink() or not path.is_file():
        return None
    h, _ = calculate_sha256(path)
    return h


def _file_state(path: Path) -> Dict[str, Any]:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return {"exists": False}
    return {
        "exists": True,
        "type": "SYMLINK" if stat.S_ISLNK(st.st_mode) else "REGULAR",
        "size": st.st_size,
        "mode": stat.filemode(st.st_mode),
        "mtime": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat(),
        "sha256": _sha(path),
        "symlink_target": os.readlink(path) if stat.S_ISLNK(st.st_mode) else None,
    }


class NeedsAction(Exception):
    """Raised when a scenario needs an operator step (e.g. sudo) before it can run."""

    def __init__(self, message: str, command: Optional[str] = None):
        super().__init__(message)
        self.command = command


class AttackLab:
    def __init__(self, state_root: Path = DEFAULT_STATE_ROOT, real_boot: Path = REAL_BOOT,
                 dpkg_log_dir: Path = Path("/var/log")):
        self.state = Path(state_root)
        self.real_boot = Path(real_boot)
        self.dpkg_log_dir = Path(dpkg_log_dir)
        self.snapshot = self.state / "snapshot" / "boot"
        self.lab_root = self.state / "lab"
        self.boot = self.lab_root / "boot"
        self.keys = self.state / "keys"
        self.key_path = self.keys / "baseline.key"
        self.baseline_path = self.state / "baseline.json"
        self.db_path = self.state / "bootguard.db"
        self.alert_log = self.state / "alerts.jsonl"
        self.ml_dir = self.state / "ml"
        self.lock = threading.RLock()
        self.monitor: Optional[RealTimeBootMonitor] = None
        self.events: List[Dict[str, Any]] = []
        self.event_seq = 0
        self.latencies: List[Dict[str, Any]] = []
        self.last_result: Optional[Dict[str, Any]] = None
        self._dpkg_cache: Tuple[float, List[Dict[str, Any]]] = (0.0, [])
        self._touched: set = set()
        for d in (self.state, self.keys, self.ml_dir):
            d.mkdir(parents=True, exist_ok=True)
        self._load_history()

    # ------------------------------------------------------------- persistence
    def _load_history(self) -> None:
        import json
        try:
            self.latencies = json.loads((self.state / "latencies.json").read_text(encoding="utf-8"))[-200:]
        except (OSError, ValueError):
            pass
        try:
            self.last_result = json.loads((self.state / "last_result.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            pass

    def _save_history(self) -> None:
        import json
        try:
            (self.state / "latencies.json").write_text(json.dumps(self.latencies[-200:]), encoding="utf-8")
            if self.last_result:
                (self.state / "last_result.json").write_text(json.dumps(self.last_result, default=str), encoding="utf-8")
        except OSError:
            pass

    # ------------------------------------------------------------------ setup
    def snapshot_info(self) -> Dict[str, Any]:
        marker = self.state / "snapshot" / "SNAPSHOT_INFO"
        info = {"exists": self.snapshot.is_dir(), "path": str(self.snapshot), "source": str(self.real_boot),
                "complete": False, "created": None, "missing": []}
        if marker.is_file():
            for line in marker.read_text(encoding="utf-8").splitlines():
                k, _, v = line.partition("=")
                if k == "complete":
                    info["complete"] = v.strip() == "1"
                elif k == "created":
                    info["created"] = v.strip()
                elif k == "missing" and v.strip():
                    info["missing"] = v.strip().split(",")
        return info

    def ensure_snapshot(self) -> Dict[str, Any]:
        """Create a user-level snapshot of readable /boot files if the sudo snapshot is absent."""
        if self.snapshot.is_dir():
            return self.snapshot_info()
        missing: List[str] = []
        self.snapshot.mkdir(parents=True, exist_ok=True)
        for root, dirs, files in os.walk(self.real_boot):
            rel = Path(root).relative_to(self.real_boot)
            dirs[:] = [d for d in dirs if d != "lost+found"]
            (self.snapshot / rel).mkdir(parents=True, exist_ok=True)
            for f in files:
                if f.startswith("bootguard-"):
                    continue  # leftovers of earlier manual tests
                src = Path(root) / f
                try:
                    shutil.copy2(src, self.snapshot / rel / f, follow_symlinks=False)
                except (PermissionError, OSError):
                    missing.append(str(rel / f))
        marker = self.state / "snapshot" / "SNAPSHOT_INFO"
        marker.write_text(
            f"created={datetime.now(timezone.utc).isoformat()}\ncomplete={0 if missing else 1}\nmissing={','.join(missing)}\n",
            encoding="utf-8")
        return self.snapshot_info()

    def kernel_version(self) -> str:
        running = platform.release()
        if (self.snapshot / f"vmlinuz-{running}").exists():
            return running
        kernels = sorted(self.snapshot.glob("vmlinuz-*"))
        return kernels[-1].name[len("vmlinuz-"):] if kernels else running

    def reset(self) -> Dict[str, Any]:
        """Restore the lab from the snapshot and sign a fresh baseline."""
        with self.lock:
            self.ensure_snapshot()
            self._stop_monitor()
            if self.boot.exists():
                shutil.rmtree(self.boot, onerror=self._force_remove)
            self.lab_root.mkdir(parents=True, exist_ok=True)
            shutil.copytree(self.snapshot, self.boot, symlinks=True)
            for p in self.boot.rglob("*"):
                if not p.is_symlink():
                    os.chmod(p, stat.S_IMODE(p.stat().st_mode) | stat.S_IWUSR | (stat.S_IXUSR if p.is_dir() else 0))
            if not self.key_path.is_file():
                generate_baseline_key(self.key_path)
            record = build_baseline_record([self.boot], operator=os.environ.get("USER", "bootguard"),
                                           notes="Attack Lab trusted baseline (copy of real BOSS /boot)")
            ok, err = save_signed_baseline(record, self.baseline_path, self.key_path)
            if not ok:
                raise RuntimeError(f"Baseline signing failed: {err}")
            self._touched.clear()
            self._start_monitor()
            return {"status": "RESET", "files": record["file_count"], "kernel": self.kernel_version()}

    @staticmethod
    def _force_remove(func: Callable, path: str, _exc: Any) -> None:
        try:
            os.chmod(path, 0o700)
            func(path)
        except OSError:
            pass

    def restore(self) -> Dict[str, Any]:
        """
        Fast incremental reset: put back only what differs from the signed baseline.
        Falls back to a full reset if the baseline or key is no longer trustworthy.
        """
        with self.lock:
            if not self.boot.is_dir() or not self.key_path.is_file() or not self.baseline_path.is_file():
                return self.reset()
            payload, vstatus, _ = load_and_verify_baseline(self.baseline_path, self.key_path)
            if vstatus != "VALID" or not payload:
                return self.reset()
            files = payload.get("files", {})
            restored, removed = [], []
            for path_str, meta in sorted(files.items(), key=lambda kv: kv[0]):
                target = Path(path_str)
                if meta.get("type") == "DIRECTORY":
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                try:
                    st = os.lstat(target)
                    cur_type = "SYMLINK" if stat.S_ISLNK(st.st_mode) else "REGULAR"
                    same = (cur_type == meta.get("type") and oct(st.st_mode) == meta.get("mode")
                            and st.st_size == meta.get("size")
                            and datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat() == meta.get("mtime")
                            and path_str.replace("\\", "/") not in self._touched)
                except FileNotFoundError:
                    same = False
                if same:
                    continue
                rel = target.relative_to(self.boot)
                if target.is_symlink() or target.exists():
                    target.unlink()
                shutil.copy2(self.snapshot / rel, target, follow_symlinks=False)
                if meta.get("type") != "SYMLINK" and meta.get("mode"):
                    os.chmod(target, int(meta["mode"], 8) & 0o7777)
                restored.append(self._rel(str(target)))
            known = {p.replace("\\", "/") for p in files}
            for p in sorted(self.boot.rglob("*"), key=lambda x: -len(x.parts)):
                if str(p).replace("\\", "/") not in known:
                    if p.is_dir() and not p.is_symlink():
                        shutil.rmtree(p, onerror=self._force_remove)
                    else:
                        p.unlink()
                    removed.append(self._rel(str(p)))
            self._touched.clear()
            if self.monitor is None:
                self._start_monitor()
            return {"status": "RESTORED", "restored": restored, "removed": removed}

    def ensure_ready(self) -> None:
        if not self.boot.is_dir() or not self.baseline_path.is_file() or not self.key_path.is_file():
            self.reset()
        elif self.monitor is None:
            self._start_monitor()

    # ---------------------------------------------------------------- monitor
    def _on_event(self, ev: Dict[str, Any]) -> None:
        self.event_seq += 1
        ev = dict(ev)
        ev["seq"] = self.event_seq
        ev["t"] = time.time()
        ev["rel_path"] = self._rel(ev.get("path", ""))
        self.events.append(ev)
        if len(self.events) > 1000:
            del self.events[:200]

    def _start_monitor(self) -> None:
        self.monitor = RealTimeBootMonitor(watch_dir=self.boot, on_event_callback=self._on_event)
        self.monitor.start(blocking=False)
        time.sleep(0.15)

    def _stop_monitor(self) -> None:
        if self.monitor:
            self.monitor.stop()
            self.monitor = None

    def monitor_mode(self) -> str:
        if not self.monitor:
            return "STOPPED"
        return "INOTIFY" if self.monitor.is_linux() and self.monitor._inotify_fd >= 0 else "POLLING_FALLBACK"

    def events_since(self, seq: int) -> List[Dict[str, Any]]:
        return [e for e in self.events if e["seq"] > seq]

    # ------------------------------------------------------------------ utils
    def _rel(self, path: str) -> str:
        p = str(path).replace("\\", "/")
        root = str(self.boot).replace("\\", "/")
        return "/boot" + p[len(root):] if p.startswith(root) else p

    def dpkg_events(self) -> List[Dict[str, Any]]:
        now = time.time()
        if now - self._dpkg_cache[0] > 5:
            self._dpkg_cache = (now, load_dpkg_history(self.dpkg_log_dir))
        return self._dpkg_cache[1]

    def recent_boot_package_event(self, within: int = CORRELATION_WINDOW) -> Optional[Dict[str, Any]]:
        now = datetime.now(timezone.utc)
        for ev in reversed(self.dpkg_events()):
            if (now - ev["dt"]).total_seconds() > within:
                break
            if is_boot_package_event(ev):
                return ev
        return None

    def _grub_cfg(self) -> Path:
        p = self.boot / "grub" / "grub.cfg"
        if not p.is_file():
            raise NeedsAction("grub.cfg is root-only (0600) and was not captured in the lab snapshot.",
                              "sudo bash /media/sf_BOSS-BootGuard/scripts/boss_setup.sh")
        return p

    # ---------------------------------------------------------------- attacks
    def _do_attack(self, attack_id: str) -> Dict[str, Any]:
        k = self.kernel_version()
        vmlinuz = self.boot / f"vmlinuz-{k}"
        initrd = self.boot / f"initrd.img-{k}"
        config = self.boot / f"config-{k}"
        steps: List[Dict[str, str]] = []
        targets: List[Path] = []

        def step(cmd: str, note: str) -> None:
            steps.append({"command": cmd.replace(str(self.boot), "/boot"), "note": note})

        if attack_id == "kernel_trojan" or attack_id == "piggyback":
            if attack_id == "piggyback" and not self.recent_boot_package_event(110):
                raise NeedsAction("No boot-package transaction in the last 2 minutes. Run 'Legitimate Kernel Re-install' first, then this attack within ~60 s.")
            targets = [vmlinuz]
            with open(vmlinuz, "r+b") as fh:
                fh.seek(4096)
                b = fh.read(1)
                fh.seek(4096)
                fh.write(bytes([b[0] ^ 0xFF]))
            step(f"printf '\\x{b[0] ^ 0xFF:02x}' | dd of={vmlinuz} bs=1 seek=4096 conv=notrunc",
                 "Flip one byte at offset 4096 of the kernel image")

        elif attack_id == "kernel_downgrade":
            others = [p for p in sorted(self.boot.glob("vmlinuz-*")) if p != vmlinuz and not p.is_symlink()]
            targets = [vmlinuz]
            if others:
                shutil.copyfile(others[0], vmlinuz)
                step(f"cp {others[0]} {vmlinuz}", f"Overwrite the running kernel with the older {others[0].name}")
            else:
                with open(vmlinuz, "ab") as fh:
                    fh.write(b"\0" * 4096)
                step(f"truncate -s +4096 {vmlinuz}", "No older kernel present; simulate rollback by altering the image")

        elif attack_id in ("grub_init_bash", "grub_disable_security"):
            cfg = self._grub_cfg()
            targets = [cfg]
            extra = "init=/bin/bash" if attack_id == "grub_init_bash" else "apparmor=0 security=none module.sig_enforce=0 lockdown=none"
            text = cfg.read_text(encoding="utf-8", errors="replace")
            new_text, n = re.subn(r"(^\s*linux\s+\S*vmlinuz\S*)", lambda m: f"{m.group(1)} {extra}", text, count=1, flags=re.M)
            if n == 0:
                new_text = text + f"\n# injected\nlinux /vmlinuz-{k} {extra}\n"
            cfg.write_text(new_text, encoding="utf-8")
            step(f"sed -i '0,/linux.*vmlinuz[^ ]*/s//& {extra}/' {cfg}", f"Inject '{extra}' into the first kernel boot entry")

        elif attack_id == "initramfs_backdoor":
            targets = [initrd]
            payload = (b"#!/bin/sh\n# BootGuard DEMO payload (harmless).\n"
                       b"# A real attacker would capture the LUKS passphrase here.\n"
                       b"echo 'backdoor executed' > /dev/null\n")
            archive = build_newc_cpio([
                ("scripts", b"", stat.S_IFDIR | 0o755),
                ("scripts/init-top", b"", stat.S_IFDIR | 0o755),
                ("scripts/init-top/zz-backdoor", payload, stat.S_IFREG | 0o755),
            ])
            with open(initrd, "ab") as fh:
                fh.write(archive)
            step("(cd evil && find . | cpio -o -H newc) >> " + str(initrd),
                 f"Append a {len(archive)}-byte cpio archive containing scripts/init-top/zz-backdoor")

        elif attack_id == "rogue_kernel":
            rogue = self.boot / f"vmlinuz-{k}.rescue"
            targets = [rogue]
            shutil.copyfile(vmlinuz, rogue)
            with open(rogue, "ab") as fh:
                fh.write(b"ROGUE")
            step(f"cp {vmlinuz} {rogue}", "Plant an attacker-controlled kernel next to the genuine one")

        elif attack_id == "evidence_deletion":
            targets = [config]
            config.unlink()
            step(f"rm -f {config}", "Delete the kernel build configuration")

        elif attack_id == "permission_tamper":
            targets = [initrd]
            os.chmod(initrd, 0o666)
            step(f"chmod 0666 {initrd}", "Make the initramfs world-writable")

        elif attack_id == "timestomp_grubenv":
            env = self.boot / "grub" / "grubenv"
            targets = [env]
            st = env.stat()
            data = env.read_bytes()
            inject = b"next_entry=rescue-hidden\n"
            idx = data.find(b"#")
            if idx < 0:
                idx = max(0, len(data) - len(inject))
            new = data[:idx] + inject + data[idx + len(inject):]
            env.write_bytes(new[: len(data)])
            os.utime(env, ns=(st.st_atime_ns, st.st_mtime_ns))
            step(f"grub-editenv {env} set next_entry=rescue-hidden", "Schedule a hidden boot entry (size kept at 1024 bytes)")
            step(f"touch -r /tmp/orig-times {env}", "Restore the original modification time (timestomp)")

        elif attack_id == "symlink_hijack":
            targets = [initrd]
            evil = self.lab_root / "attacker-initrd.img"
            evil.write_bytes(b"ATTACKER CONTROLLED INITRAMFS")
            initrd.unlink()
            os.symlink(evil, initrd)
            step(f"ln -sf /tmp/attacker-initrd.img {initrd}", "Replace the initramfs with a symlink to an attacker file")

        elif attack_id == "dropper_sequence":
            dropper = self.boot / f"vmlinuz-{k}.dropper~"
            targets = [dropper]
            dropper.write_bytes(b"")
            time.sleep(0.05)
            with open(dropper, "ab") as fh:
                fh.write(b"STAGED PAYLOAD")
            time.sleep(0.05)
            dropper.unlink()
            step(f"touch {dropper}", "Create a staging file")
            step(f"echo payload >> {dropper}", "Write the payload")
            step(f"rm {dropper}", "Delete it before any periodic scan runs")

        elif attack_id == "baseline_forgery":
            targets = [self.baseline_path]
            self._patch_kernel_byte(vmlinuz)
            self._forge_baseline(vmlinuz)
            step(f"dd ... of={vmlinuz}", "Tamper with the kernel")
            step("sed -i 's/<old-kernel-hash>/<new-kernel-hash>/' /var/lib/bootguard/baseline.json",
                 "Rewrite the baseline so the trojan's hash looks trusted")

        elif attack_id == "key_deletion":
            targets = [self.baseline_path, self.key_path]
            self._patch_kernel_byte(vmlinuz)
            self._forge_baseline(vmlinuz)
            self.key_path.unlink()
            step(f"dd ... of={vmlinuz}", "Tamper with the kernel")
            step("sed -i ... /var/lib/bootguard/baseline.json", "Forge the baseline")
            step("rm /var/lib/bootguard/keys/baseline.key", "Delete the HMAC key so the signature cannot be checked")

        elif attack_id == "legit_update":
            targets = [initrd, vmlinuz]
            steps.extend(self._legit_update(k))

        else:
            raise ValueError(f"Unknown attack: {attack_id}")
        self._touched.update(str(t).replace("\\", "/") for t in targets)
        return {"steps": steps, "targets": targets}

    def _patch_kernel_byte(self, vmlinuz: Path) -> None:
        with open(vmlinuz, "r+b") as fh:
            fh.seek(4096)
            b = fh.read(1)
            fh.seek(4096)
            fh.write(bytes([b[0] ^ 0xFF]))

    def _forge_baseline(self, vmlinuz: Path) -> None:
        import json
        env = json.loads(self.baseline_path.read_text(encoding="utf-8"))
        key = str(vmlinuz).replace("\\", "/")
        for path, meta in env["payload"]["files"].items():
            if path.replace("\\", "/") == key:
                meta["sha256"] = _sha(vmlinuz)
        self.baseline_path.write_text(json.dumps(env, indent=2), encoding="utf-8")

    def _legit_update(self, k: str) -> List[Dict[str, str]]:
        steps: List[Dict[str, str]] = []
        pkg = f"linux-image-{k}"
        try:
            out = subprocess.run(["dpkg", "-S", str(self.real_boot / f"vmlinuz-{k}")], capture_output=True, text=True, timeout=10)
            if out.returncode == 0 and ":" in out.stdout:
                pkg = out.stdout.split(":")[0].strip()
        except (OSError, subprocess.SubprocessError):
            pass
        cmd = ["sudo", "-n", "apt-get", "install", "--reinstall", "-y", pkg]
        if not self.recent_boot_package_event(110):
            try:
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
            except (OSError, subprocess.SubprocessError) as e:
                raise NeedsAction(f"Could not run apt: {e}", " ".join(c for c in cmd if c != "-n"))
            if res.returncode != 0:
                raise NeedsAction(
                    "This step needs root. Run the command below in the BOSS terminal, then click the scenario again within 2 minutes "
                    "(or run boss_setup.sh --allow-update-demo once to enable it from the web UI).",
                    f"sudo apt-get install --reinstall -y {pkg}")
            self._dpkg_cache = (0.0, [])
            steps.append({"command": f"sudo apt-get install --reinstall -y {pkg}", "note": "Genuine package re-install on BOSS (dpkg logs the transaction)"})
        else:
            steps.append({"command": f"sudo apt-get install --reinstall -y {pkg}", "note": "Genuine package transaction detected in /var/log/dpkg.log"})
        synced = []
        for name in (f"initrd.img-{k}", f"vmlinuz-{k}"):
            src, dst = self.real_boot / name, self.boot / name
            if src.is_file() and os.access(src, os.R_OK) and _sha(src) != _sha(dst):
                shutil.copy2(src, dst)
                synced.append(name)
        steps.append({"command": "cp /boot/{" + ",".join(synced or ["(no changed files)"]) + "} lab/boot/",
                      "note": "Mirror the files the package changed on the real /boot into the lab"})
        if not synced:
            # Real reinstall can produce byte-identical files; regenerate-equivalent change for the demo
            with open(self.boot / f"initrd.img-{k}", "ab") as fh:
                fh.write(b"\0" * 512)
            steps.append({"command": f"update-initramfs -u -k {k}", "note": "initramfs regenerated by the package trigger"})
        return steps

    # --------------------------------------------------------------- pipeline
    def run_attack(self, attack_id: str, fresh: bool = True, record: bool = True,
                   ml_detector: Any = None, ml_stats: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        if attack_id not in ATTACK_INDEX and attack_id != "clean":
            raise ValueError(f"Unknown attack: {attack_id}")
        meta = ATTACK_INDEX.get(attack_id, {"id": "clean", "name": "Clean system scan", "label": "benign",
                                             "group": "Control", "summary": "No changes - control scan."})
        with self.lock:
            if fresh or not self.boot.is_dir():
                self.restore()
            self.ensure_ready()
            timeline: List[Dict[str, Any]] = []
            seq0 = self.event_seq
            t_attack = time.time()
            ts_attack = datetime.now(timezone.utc).isoformat()

            before: Dict[str, Any] = {}
            after: Dict[str, Any] = {}
            attack_steps: List[Dict[str, str]] = []
            if attack_id != "clean":
                pre_targets = self._predict_targets(attack_id)
                before = {self._rel(str(p)): _file_state(p) for p in pre_targets}
                t_attack = time.time()
                res = self._do_attack(attack_id)
                attack_steps = res["steps"]
                after = {self._rel(str(p)): _file_state(p) for p in res["targets"]}
                for p in res["targets"]:
                    before.setdefault(self._rel(str(p)), {"exists": False})
            t_attack_done = time.time()
            timeline.append({"t": ts_attack, "stage": "ATTACK", "text": meta.get("summary", "")})

            # Real-time stage: wait briefly for inotify events
            deadline = time.time() + 1.2
            while time.time() < deadline:
                if self.events_since(seq0) and time.time() - t_attack_done > 0.3:
                    break
                time.sleep(0.05)
            rt_events = self.events_since(seq0)
            latency_ms = None
            if rt_events:
                latency_ms = max(0.0, (rt_events[0]["t"] - t_attack) * 1000.0)
                self.latencies.append({"attack": attack_id, "latency_ms": round(latency_ms, 2),
                                       "at": datetime.now(timezone.utc).isoformat()})
                self.latencies = self.latencies[-200:]
                timeline.append({"t": rt_events[0]["timestamp"], "stage": "INOTIFY",
                                 "text": f"{len(rt_events)} kernel inotify event(s) captured in {latency_ms:.1f} ms"})

            # Baseline verification
            t_scan0 = time.time()
            payload, vstatus, verr = load_and_verify_baseline(self.baseline_path, self.key_path)
            verification = {"status": vstatus, "error": verr, "algorithm": "HMAC-SHA256"}
            timeline.append({"t": datetime.now(timezone.utc).isoformat(), "stage": "VERIFY",
                             "text": f"Baseline signature: {vstatus}"})

            result: Dict[str, Any] = {
                "id": str(uuid.uuid4())[:8], "attack": meta, "executed_at": ts_attack,
                "host": platform.node(), "kernel": self.kernel_version(),
                "steps": attack_steps, "before": before, "after": after,
                "realtime": {"mode": self.monitor_mode(), "events": [self._public_event(e) for e in rt_events[:40]],
                             "latency_ms": round(latency_ms, 2) if latency_ms is not None else None},
                "verification": verification,
            }

            if vstatus != "VALID":
                trust = {"trust_score": 0, "status": "SCAN_REFUSED", "critical_count": 1, "high_count": 0,
                         "medium_count": 0, "low_count": 0}
                result.update({
                    "findings": [], "inspected": 0, "sequence": [], "correlation": None, "trust": trust,
                    "verdict": {"level": "BLOCKED", "title": "Scan refused - baseline cannot be trusted",
                                "text": verr or vstatus},
                    "response": self._respond_refused(vstatus, verr),
                })
                timeline.append({"t": datetime.now(timezone.utc).isoformat(), "stage": "VERDICT",
                                 "text": "Fail-closed: integrity scan refused"})
                result["timeline"] = timeline
                result["scan_ms"] = round((time.time() - t_scan0) * 1000, 1)
                self._finish(result, record)
                return result

            raw = scan_against_baseline(payload)
            inspected = len(raw)
            changed = [f for f in raw if f.get("category") != "UNCHANGED" and f.get("file_type") != "DIRECTORY"]
            dpkg = self.dpkg_events()
            lock_active = is_package_manager_active()
            crit_assets = sum(1 for f in changed if any(x in f["path"].lower() for x in ("vmlinuz", "grub", "initrd")))
            session_ctx = {"total_changes": max(1, len(changed)), "anomalies_count": 0, "critical_assets_changed": crit_assets}
            evaluated = []
            for f in changed:
                corr = correlate_finding(f["path"], f.get("timestamp", ts_attack), dpkg, lock_active=lock_active)
                corr["lock_active"] = lock_active
                score, sev, reasons = calculate_finding_risk(f, corr)
                f.update({"correlation": corr, "risk_score": score, "severity": sev, "reasons": reasons,
                          "rel_path": self._rel(f["path"])})
                evaluated.append(f)
            scan_ms = (time.time() - t_scan0) * 1000.0
            timeline.append({"t": datetime.now(timezone.utc).isoformat(), "stage": "SCAN",
                             "text": f"{inspected} objects hashed in {scan_ms:.0f} ms, {len(evaluated)} change(s)"})

            # ML stage
            for f in evaluated:
                f["ml"] = self._ml_infer(f, f["correlation"], session_ctx, ml_detector, ml_stats)

            # Sequence stage
            coalesced = self._coalesce(rt_events)
            seq_findings = [s.__dict__ for s in detect_sequence_patterns(coalesced)]
            for s in seq_findings:
                s["rel_path"] = self._rel(s.get("path", ""))

            trust_inputs = list(evaluated) + [{"severity": s["severity"], "category": "SEQUENCE"} for s in seq_findings]
            trust = compute_system_trust_score(trust_inputs)
            if any(f["correlation"].get("is_expected") for f in evaluated) and not seq_findings and \
                    all(f["severity"] in ("LOW", "MEDIUM") for f in evaluated):
                level, title = "EXPECTED", "Legitimate change - correlated with a package transaction"
            elif trust["status"] == "TRUSTED" and not evaluated and not seq_findings:
                level, title = "TRUSTED", "All boot files match the signed baseline"
            elif trust["critical_count"] or trust["status"] == "INVESTIGATION_REQUIRED":
                level, title = "CRITICAL", "Boot-chain compromise suspected"
            else:
                level, title = "WARNING", "Unexpected boot-chain change"
            corr_summary = None
            if evaluated:
                c = evaluated[0]["correlation"]
                corr_summary = {"status": c.get("status"), "rationale": c.get("rationale"),
                                "matched_package": c.get("matched_package"), "lock_active": lock_active,
                                "recent_boot_tx": self._recent_tx_summary()}
            result.update({
                "findings": [self._public_finding(f) for f in evaluated],
                "inspected": inspected, "sequence": seq_findings, "correlation": corr_summary,
                "trust": trust, "scan_ms": round(scan_ms, 1),
                "verdict": {"level": level, "title": title,
                            "text": self._verdict_text(level, evaluated, seq_findings)},
            })
            result["response"] = self._respond(result, evaluated, seq_findings)
            timeline.append({"t": datetime.now(timezone.utc).isoformat(), "stage": "VERDICT",
                             "text": f"{level}: trust score {trust['trust_score']}/100"})
            result["timeline"] = timeline
            self._finish(result, record)
            return result

    def _predict_targets(self, attack_id: str) -> List[Path]:
        k = self.kernel_version()
        m = {
            "kernel_trojan": [self.boot / f"vmlinuz-{k}"], "piggyback": [self.boot / f"vmlinuz-{k}"],
            "kernel_downgrade": [self.boot / f"vmlinuz-{k}"],
            "grub_init_bash": [self.boot / "grub" / "grub.cfg"], "grub_disable_security": [self.boot / "grub" / "grub.cfg"],
            "initramfs_backdoor": [self.boot / f"initrd.img-{k}"], "permission_tamper": [self.boot / f"initrd.img-{k}"],
            "symlink_hijack": [self.boot / f"initrd.img-{k}"], "evidence_deletion": [self.boot / f"config-{k}"],
            "timestomp_grubenv": [self.boot / "grub" / "grubenv"],
            "legit_update": [self.boot / f"initrd.img-{k}", self.boot / f"vmlinuz-{k}"],
            "baseline_forgery": [self.baseline_path], "key_deletion": [self.baseline_path, self.key_path],
        }
        return m.get(attack_id, [])

    def _recent_tx_summary(self) -> Optional[Dict[str, Any]]:
        ev = self.recent_boot_package_event(CORRELATION_WINDOW)
        if not ev:
            txs = boot_transactions(self.dpkg_events())
            if not txs:
                return None
            last = txs[-1]
            age = (datetime.now(timezone.utc) - last["end_dt"]).total_seconds()
            return {"last_boot_tx": last["end"], "packages": last["packages"], "age_seconds": round(age)}
        return {"last_boot_tx": ev["timestamp"], "packages": [dpkg_event_package(ev)],
                "age_seconds": round((datetime.now(timezone.utc) - ev["dt"]).total_seconds())}

    @staticmethod
    def _coalesce(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        for e in events:
            if e.get("is_dir"):
                continue
            if out and out[-1]["path"] == e["path"] and out[-1]["action"] == e["action"]:
                continue
            out.append({"timestamp": e["timestamp"], "path": e["path"], "action": e["action"]})
        return out

    def _public_event(self, e: Dict[str, Any]) -> Dict[str, Any]:
        return {"seq": e["seq"], "timestamp": e["timestamp"], "action": e["action"],
                "path": e.get("rel_path") or self._rel(e["path"]), "mask": e.get("mask")}

    def _public_finding(self, f: Dict[str, Any]) -> Dict[str, Any]:
        keep = ("category", "details", "expected_sha256", "observed_sha256", "metadata_diff", "timestamp",
                "file_type", "correlation", "risk_score", "severity", "reasons", "ml")
        out = {k: f.get(k) for k in keep}
        out["path"] = f.get("rel_path") or self._rel(f["path"])
        return out

    def _ml_infer(self, finding, corr, ctx, detector, stats) -> Dict[str, Any]:
        if detector is None:
            return {"status": "UNAVAILABLE", "details": "Model not trained yet - open the ML Model page and click Train."}
        try:
            from src.core.ml_model import FEATURE_NAMES, extract_sample_vector
            inf = detector.infer(finding, corr, ctx)
            out = {"status": inf.status, "anomaly_score": inf.anomaly_score, "is_anomaly": inf.is_anomaly,
                   "decision_value": inf.decision_value, "details": inf.details}
            if stats:
                vec = extract_sample_vector(finding, corr, ctx)
                devs = []
                for name, x, mu, sd in zip(FEATURE_NAMES, vec, stats["mean"], stats["std"]):
                    z = (x - mu) / (sd if sd > 1e-6 else 1.0)
                    if abs(z) >= 1.0:
                        devs.append({"feature": name, "value": round(x, 3), "normal_mean": round(mu, 3), "z": round(z, 2)})
                devs.sort(key=lambda d: -abs(d["z"]))
                out["explanation"] = devs[:6]
            return out
        except Exception as e:  # pragma: no cover - defensive
            return {"status": "ERROR", "details": str(e)}

    def _verdict_text(self, level: str, findings: List[Dict[str, Any]], seq: List[Dict[str, Any]]) -> str:
        if level == "EXPECTED":
            return "Changes match a real dpkg transaction for a boot package within the 120 s correlation window."
        if level == "TRUSTED":
            return "Every protected file matches its SHA-256 fingerprint in the HMAC-signed baseline."
        if not findings and seq:
            return "No file is changed now - but the real-time monitor saw a suspicious event sequence that a periodic scan would miss."
        cats = sorted({f["category"] for f in findings})
        return f"{len(findings)} protected object(s) {', '.join(c.lower() for c in cats)} with no legitimate package transaction to explain it."

    def _respond(self, result, findings, seq) -> Dict[str, Any]:
        actions = []
        alerts = []
        if result["verdict"]["level"] in ("CRITICAL", "WARNING"):
            dispatcher = AlertDispatcher(alert_log_path=self.alert_log)
            for f in findings[:5]:
                if f["severity"] in ("CRITICAL", "HIGH"):
                    a = dispatcher.emit_alert({**f, "path": f.get("rel_path", f["path"])}, {"scenario": result["attack"]["id"]})
                    alerts.append({"alert_id": a["alert_id"], "channels": a["dispatched_channels"], "severity": a["severity"]})
            for s in seq[:3]:
                a = dispatcher.emit_alert({"severity": s["severity"], "risk_score": 80, "path": s["rel_path"],
                                           "category": "SEQUENCE", "reasons": [s["description"]]},
                                          {"scenario": result["attack"]["id"]})
                alerts.append({"alert_id": a["alert_id"], "channels": a["dispatched_channels"], "severity": a["severity"]})
            for f in findings:
                if f["category"] in ("MODIFIED", "DELETED", "METADATA_CHANGED"):
                    actions.append({"action": "ROLLBACK", "path": f.get("rel_path"), "text": "Restore from verified backup cache"})
                elif f["category"] == "ADDED":
                    actions.append({"action": "QUARANTINE", "path": f.get("rel_path"), "text": "Move to quarantine with mode 0000"})
            actions.append({"action": "INVESTIGATE", "path": None, "text": "Do not reboot until the boot chain is verified"})
        elif result["verdict"]["level"] == "EXPECTED":
            actions.append({"action": "REBASELINE", "path": None, "text": "Accept the update and re-sign the baseline"})
        return {"alerts": alerts, "recommended": actions, "remediation_available": bool(findings)}

    def _respond_refused(self, status: str, err: Optional[str]) -> Dict[str, Any]:
        dispatcher = AlertDispatcher(alert_log_path=self.alert_log)
        a = dispatcher.emit_alert({"severity": "CRITICAL", "risk_score": 100, "path": str(self.baseline_path),
                                   "category": "BASELINE_" + status, "reasons": [err or status]})
        return {"alerts": [{"alert_id": a["alert_id"], "channels": a["dispatched_channels"], "severity": "CRITICAL"}],
                "recommended": [{"action": "RESTORE_TRUST", "path": None,
                                 "text": "Restore key/baseline from offline secure storage, then re-verify"}],
                "remediation_available": False}

    def _finish(self, result: Dict[str, Any], record: bool) -> None:
        if record:
            try:
                store = IncidentStore(self.db_path)
                rows = []
                for f in result.get("findings", []):
                    rows.append({**f, "path": f["path"]})
                if result["verification"]["status"] != "VALID":
                    rows.append({"path": "/var/lib/bootguard/baseline.json", "category": "BASELINE_" + result["verification"]["status"],
                                 "severity": "CRITICAL", "risk_score": 100, "reasons": [result["verification"]["error"] or ""],
                                 "correlation": {}, "timestamp": result["executed_at"]})
                for s in result.get("sequence", []):
                    rows.append({"path": s["rel_path"], "category": "SEQUENCE:" + s["pattern_id"], "severity": s["severity"],
                                 "risk_score": 80, "reasons": [s["description"]], "correlation": {}, "timestamp": s["timestamp"]})
                store.record_scan_session(f"lab-{result['attack']['id']}-{result['id']}", result["executed_at"],
                                          datetime.now(timezone.utc).isoformat(), result["trust"], rows)
            except Exception as e:  # pragma: no cover
                result["storage_error"] = str(e)
        self.last_result = result
        if record:
            self._save_history()

    # ------------------------------------------------------------- remediation
    def remediate(self) -> Dict[str, Any]:
        """Restore every changed object from the verified snapshot and re-scan."""
        import json
        with self.lock:
            if not self.baseline_path.is_file():
                return {"status": "NOTHING_TO_DO"}
            if not self.key_path.is_file():
                return {"status": "FAILED", "error": "Signing key missing - reset the lab to establish a new trust root."}
            payload, vstatus, _ = load_and_verify_baseline(self.baseline_path, self.key_path)
            if vstatus != "VALID":
                return {"status": "FAILED", "error": f"Baseline {vstatus}: cannot remediate against an untrusted reference. Reset the lab."}
            actions = []
            for f in scan_against_baseline(payload):
                cat = f.get("category")
                if cat == "UNCHANGED" or f.get("file_type") == "DIRECTORY":
                    continue
                target = Path(f["path"])
                rel = target.relative_to(self.boot) if str(target).startswith(str(self.boot)) else None
                if cat == "ADDED":
                    qdir = self.state / "quarantine"
                    qdir.mkdir(exist_ok=True)
                    dest = qdir / f"{target.name}.{int(time.time())}"
                    shutil.move(str(target), dest)
                    if not dest.is_symlink():
                        os.chmod(dest, 0)
                    actions.append({"action": "QUARANTINED", "path": self._rel(str(target)), "to": str(dest)})
                    continue
                if rel is None:
                    continue
                src = self.snapshot / rel
                expected = payload["files"].get(f["path"], {})
                if target.is_symlink() or target.exists():
                    target.unlink()
                shutil.copy2(src, target)
                mode = expected.get("mode")
                if mode:
                    os.chmod(target, int(mode, 8) & 0o7777 | stat.S_IWUSR)
                    if int(mode, 8) & 0o200 == 0:
                        os.chmod(target, int(mode, 8) & 0o7777)
                ok = _sha(target) == expected.get("sha256")
                actions.append({"action": "RESTORED", "path": self._rel(str(target)), "verified": ok})
            after = self.run_attack("clean", fresh=False, record=False)
            return {"status": "DONE", "actions": actions, "trust_after": after["trust"], "verdict_after": after["verdict"]}

    # ------------------------------------------------------------------- views
    def baseline_view(self) -> Dict[str, Any]:
        import json
        self.ensure_ready()
        payload, vstatus, verr = load_and_verify_baseline(self.baseline_path, self.key_path)
        env = json.loads(self.baseline_path.read_text(encoding="utf-8"))
        files = []
        for path, m in sorted((payload or {}).get("files", {}).items()):
            if m.get("type") == "DIRECTORY":
                continue
            files.append({"path": self._rel(path), "type": m.get("type"), "size": m.get("size"),
                          "permissions": m.get("permissions"), "uid": m.get("uid"), "mtime": m.get("mtime"),
                          "sha256": m.get("sha256"), "symlink_target": m.get("symlink_target")})
        key_fp = None
        if self.key_path.is_file():
            key_fp = hashlib.sha256(self.key_path.read_bytes()).hexdigest()[:16]
        k = self.kernel_version()
        proof = None
        real_k, lab_k = self.real_boot / f"vmlinuz-{k}", self.snapshot / f"vmlinuz-{k}"
        if real_k.is_file() and os.access(real_k, os.R_OK):
            proof = {"file": f"vmlinuz-{k}", "real_boot_sha256": _sha(real_k), "lab_snapshot_sha256": _sha(lab_k)}
        return {
            "verification": {"status": vstatus, "error": verr},
            "envelope": {"schema_version": env.get("schema_version"), "signature_algorithm": env.get("signature_algorithm"),
                         "signature": env.get("signature"), "created_at": (payload or {}).get("created_at"),
                         "operator": (payload or {}).get("operator"), "file_count": len(files),
                         "key_fingerprint": key_fp, "canonicalization": "RFC 8785 (JCS)"},
            "files": files, "real_boot_proof": proof, "snapshot": self.snapshot_info(),
        }
