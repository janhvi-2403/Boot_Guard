"""
Real-time Linux inotify event monitor daemon for BootGuard.

Uses raw Linux inotify syscalls via ctypes on POSIX/Linux systems,
and provides a safe mock polling fallback on non-Linux platforms (e.g. Windows).

Monitored events:
- IN_MODIFY: Content changed
- IN_ATTRIB: Metadata/permission changed
- IN_CREATE: New file created
- IN_DELETE: File deleted
- IN_MOVED_FROM / IN_MOVED_TO: File renamed or replaced
- IN_Q_OVERFLOW: Inotify kernel queue overflow
"""

from __future__ import annotations

import ctypes
import ctypes.util
import logging
import os
import struct
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

logger = logging.getLogger("bootguard.inotify")

# Linux inotify event masks
IN_MODIFY = 0x00000002
IN_ATTRIB = 0x00000004
IN_CLOSE_WRITE = 0x00000008
IN_MOVED_FROM = 0x00000040
IN_MOVED_TO = 0x00000080
IN_CREATE = 0x00000100
IN_DELETE = 0x00000200
IN_DELETE_SELF = 0x00000400
IN_MOVE_SELF = 0x00000800
IN_Q_OVERFLOW = 0x00004000
IN_IGNORED = 0x00008000
IN_ISDIR = 0x40000000

ALL_BOOT_EVENTS = (
    IN_MODIFY | IN_ATTRIB | IN_CLOSE_WRITE |
    IN_MOVED_FROM | IN_MOVED_TO | IN_CREATE |
    IN_DELETE | IN_DELETE_SELF | IN_MOVE_SELF
)

EVENT_STRUCT = struct.Struct("iIII")


class RealTimeBootMonitor:
    """Real-time filesystem change monitor daemon."""

    def __init__(self, watch_dir: Path = Path("/boot"), on_event_callback: Optional[Callable[[Dict[str, Any]], None]] = None):
        self.watch_dir = Path(watch_dir)
        self.on_event = on_event_callback
        self.is_running = False
        self._thread: Optional[threading.Thread] = None
        self._libc: Any = None
        self._inotify_fd: int = -1
        self._watch_descriptors: Dict[int, Path] = {}
        self.recent_events: List[Dict[str, Any]] = []

    def is_linux(self) -> bool:
        return sys.platform.startswith("linux")

    def _init_linux_inotify(self) -> bool:
        if not self.is_linux():
            return False
        try:
            libc_path = ctypes.util.find_library("c")
            self._libc = ctypes.CDLL(libc_path, use_errno=True)
            self._inotify_fd = self._libc.inotify_init1(0x00080000)  # IN_CLOEXEC
            if self._inotify_fd < 0:
                logger.error("Failed to initialize inotify fd")
                return False
            return True
        except Exception as e:
            logger.error(f"Cannot load inotify libc primitives: {e}")
            return False

    def _add_watch_recursive(self, directory: Path) -> None:
        if self._inotify_fd < 0 or not self._libc:
            return
        c_path = str(directory).encode("utf-8")
        wd = self._libc.inotify_add_watch(self._inotify_fd, c_path, ALL_BOOT_EVENTS)
        if wd >= 0:
            self._watch_descriptors[wd] = directory
            logger.debug(f"Added inotify watch on {directory} (wd={wd})")

        # Recurse subdirectories
        try:
            for item in directory.iterdir():
                if item.is_dir() and not item.is_symlink():
                    self._add_watch_recursive(item)
        except (PermissionError, OSError):
            pass

    def start(self, blocking: bool = False) -> None:
        """Start the real-time monitoring loop."""
        self.is_running = True
        if blocking:
            self._run_loop()
        else:
            self._thread = threading.Thread(target=self._run_loop, daemon=True)
            self._thread.start()

    def stop(self) -> None:
        """Gracefully stop the monitor."""
        self.is_running = False
        if self._inotify_fd >= 0:
            try:
                os.close(self._inotify_fd)
            except OSError:
                pass
            self._inotify_fd = -1
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.0)

    def _run_loop(self) -> None:
        if self.is_linux() and self._init_linux_inotify() and self.watch_dir.exists():
            self._add_watch_recursive(self.watch_dir)
            logger.info(f"Linux inotify daemon watching {self.watch_dir}")
            self._linux_event_loop()
        else:
            logger.info(f"Starting fallback polling monitor for {self.watch_dir}")
            self._polling_fallback_loop()

    def _linux_event_loop(self) -> None:
        while self.is_running and self._inotify_fd >= 0:
            try:
                raw_data = os.read(self._inotify_fd, 4096)
                if not raw_data:
                    break
                
                offset = 0
                while offset + EVENT_STRUCT.size <= len(raw_data):
                    wd, mask, cookie, name_len = EVENT_STRUCT.unpack_from(raw_data, offset)
                    offset += EVENT_STRUCT.size
                    raw_name = raw_data[offset : offset + name_len]
                    offset += name_len
                    name = raw_name.split(b"\0", 1)[0].decode("utf-8", errors="replace")

                    parent_dir = self._watch_descriptors.get(wd, self.watch_dir)
                    target_path = parent_dir / name if name else parent_dir

                    action = "UNKNOWN"
                    if mask & (IN_MODIFY | IN_CLOSE_WRITE):
                        action = "MODIFY"
                    elif mask & (IN_CREATE | IN_MOVED_TO):
                        action = "CREATE"
                    elif mask & (IN_DELETE | IN_MOVED_FROM):
                        action = "DELETE"
                    elif mask & IN_ATTRIB:
                        action = "ATTRIB"
                    elif mask & IN_Q_OVERFLOW:
                        action = "OVERFLOW"

                    event_record = {
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "path": str(target_path).replace("\\", "/"),
                        "action": action,
                        "mask": mask,
                        "is_dir": bool(mask & IN_ISDIR)
                    }

                    self.recent_events.append(event_record)
                    if len(self.recent_events) > 500:
                        self.recent_events.pop(0)

                    if self.on_event:
                        self.on_event(event_record)
            except OSError:
                break

    def _polling_fallback_loop(self) -> None:
        """Fallback polling monitor for non-Linux hosts or tests."""
        snapshot: Dict[str, float] = {}

        def scan_mtimes() -> Dict[str, float]:
            res = {}
            if self.watch_dir.exists():
                for p in self.watch_dir.rglob("*"):
                    try:
                        res[str(p)] = p.stat().st_mtime
                    except (PermissionError, OSError):
                        pass
            return res

        snapshot = scan_mtimes()

        while self.is_running:
            time.sleep(0.5)
            curr = scan_mtimes()
            now_iso = datetime.now(timezone.utc).isoformat()

            # Detect created or modified
            for path_str, mtime in curr.items():
                if path_str not in snapshot:
                    event = {"timestamp": now_iso, "path": path_str.replace("\\", "/"), "action": "CREATE"}
                    self.recent_events.append(event)
                    if self.on_event:
                        self.on_event(event)
                elif mtime != snapshot[path_str]:
                    event = {"timestamp": now_iso, "path": path_str.replace("\\", "/"), "action": "MODIFY"}
                    self.recent_events.append(event)
                    if self.on_event:
                        self.on_event(event)

            # Detect deleted
            for path_str in snapshot:
                if path_str not in curr:
                    event = {"timestamp": now_iso, "path": path_str.replace("\\", "/"), "action": "DELETE"}
                    self.recent_events.append(event)
                    if self.on_event:
                        self.on_event(event)

            snapshot = curr
