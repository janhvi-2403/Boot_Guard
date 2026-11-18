"""Core cryptographic file integrity scanner and metadata extractor."""

import hashlib
import os
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


def calculate_sha256(file_path: Path, chunk_size: int = 65536) -> Tuple[Optional[str], Optional[str]]:
    """
    Calculate the SHA-256 digest of a regular file using 64KB chunk streaming.
    Returns (hex_digest, error_message).
    """
    hasher = hashlib.sha256()
    try:
        # Open with O_RDONLY and inspect descriptor to protect against TOCTOU
        fd = os.open(file_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                return None, f"Not a regular file: mode {oct(st.st_mode)}"
            with open(fd, "rb", closefd=False) as f:
                while True:
                    chunk = f.read(chunk_size)
                    if not chunk:
                        break
                    hasher.update(chunk)
            return hasher.hexdigest(), None
        finally:
            os.close(fd)
    except (PermissionError, FileNotFoundError, OSError) as e:
        return None, str(e)


def extract_file_metadata(file_path: Path, root_boundary: Optional[Path] = None) -> Dict[str, Any]:
    """
    Safely extract POSIX metadata for a file without blindly dereferencing symlinks.
    Enforces boundary checking if root_boundary is specified.
    """
    path_obj = Path(file_path)
    
    # Verify path traversal boundary if requested
    if root_boundary:
        try:
            # Check lexical and resolved relationship
            resolved_boundary = root_boundary.resolve()
            resolved_path = path_obj.resolve()
            if not (str(resolved_path) == str(resolved_boundary) or str(resolved_path).startswith(str(resolved_boundary) + os.sep)):
                # If it's a symlink pointing outside, we still examine the link itself if the link path is inside boundary
                if not (str(path_obj.absolute()).startswith(str(root_boundary.absolute()))):
                    return {
                        "path": str(file_path),
                        "status": "BOUNDARY_VIOLATION",
                        "error": "Path escapes designated boundary root"
                    }
        except (OSError, RuntimeError) as e:
            return {"path": str(file_path), "status": "ERROR", "error": str(e)}

    try:
        st = os.lstat(path_obj)
    except FileNotFoundError:
        return {"path": str(file_path), "status": "MISSING", "error": "File not found"}
    except PermissionError as e:
        return {"path": str(file_path), "status": "UNREADABLE", "error": f"Permission denied: {e}"}
    except OSError as e:
        return {"path": str(file_path), "status": "ERROR", "error": str(e)}

    # Determine file type
    file_type = "UNKNOWN"
    target = None
    sha256 = None
    error = None

    if stat.S_ISLNK(st.st_mode):
        file_type = "SYMLINK"
        try:
            target = os.readlink(path_obj)
        except OSError as e:
            error = f"Cannot read symlink target: {e}"
    elif stat.S_ISREG(st.st_mode):
        file_type = "REGULAR"
        sha256, error = calculate_sha256(path_obj)
    elif stat.S_ISDIR(st.st_mode):
        file_type = "DIRECTORY"
    elif stat.S_ISFIFO(st.st_mode):
        file_type = "FIFO"
    elif stat.S_ISCHR(st.st_mode):
        file_type = "CHARACTER_DEVICE"
    elif stat.S_ISBLK(st.st_mode):
        file_type = "BLOCK_DEVICE"
    elif stat.S_ISSOCK(st.st_mode):
        file_type = "SOCKET"

    mtime_dt = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc)

    result = {
        "path": str(path_obj).replace("\\", "/"),
        "type": file_type,
        "size": st.st_size if file_type != "DIRECTORY" else 0,
        "mode": oct(st.st_mode),
        "permissions": stat.filemode(st.st_mode),
        "uid": st.st_uid,
        "gid": st.st_gid,
        "mtime": mtime_dt.isoformat(),
        "sha256": sha256,
        "symlink_target": target,
        "status": "ACCESSIBLE" if not error else "PARTIAL",
        "error": error
    }
    return result


def scan_directory(
    root_dir: Path,
    recursive: bool = True,
    max_depth: int = 5
) -> Dict[str, Dict[str, Any]]:
    """
    Inventory a directory tree safely without crossing filesystem loops or arbitrary links.
    Returns a dictionary mapping relative/safe path to metadata.
    """
    root_path = Path(root_dir).resolve()
    records: Dict[str, Dict[str, Any]] = {}

    if not root_path.exists():
        return records

    # Top-level directory metadata
    records[str(root_path).replace("\\", "/")] = extract_file_metadata(root_path, root_boundary=root_path)

    base_depth = len(root_path.parts)

    for current_root, dirs, files in os.walk(root_path, topdown=True, followlinks=False):
        current_path = Path(current_root)
        current_depth = len(current_path.parts) - base_depth
        
        if current_depth > max_depth:
            dirs.clear()
            continue

        for d in dirs:
            dir_full = current_path / d
            meta = extract_file_metadata(dir_full, root_boundary=root_path)
            records[meta["path"]] = meta

        for f in files:
            file_full = current_path / f
            meta = extract_file_metadata(file_full, root_boundary=root_path)
            records[meta["path"]] = meta

    return records
