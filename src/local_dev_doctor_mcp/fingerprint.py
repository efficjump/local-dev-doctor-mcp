"""Bounded content fingerprinting for stale-profile detection."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

from local_dev_doctor_mcp.models import Fingerprint


class WorkspaceFingerprint:
    def __init__(self) -> None:
        self.maximum_bytes = int(os.getenv("LOCAL_DEV_DOCTOR_MAX_FINGERPRINT_BYTES", "50000000"))
        self.maximum_files = int(os.getenv("LOCAL_DEV_DOCTOR_MAX_FINGERPRINT_FILES", "20000"))
        ignored = os.getenv(
            "LOCAL_DEV_DOCTOR_IGNORED_DIRS",
            ".git,.venv,node_modules,build,dist,target,vendor,__pycache__,.local-dev-doctor",
        )
        self.ignored = {item.strip() for item in ignored.split(",") if item.strip()}
        if min(self.maximum_bytes, self.maximum_files) <= 0:
            raise ValueError("fingerprint limits must be positive")

    def calculate(self, root: Path) -> Fingerprint:
        digest = hashlib.sha256()
        total = 0
        count = 0
        truncated = False
        for path in self._files(root):
            if count >= self.maximum_files:
                truncated = True
                break
            data = path.read_bytes()
            remaining = self.maximum_bytes - total
            if remaining <= 0:
                truncated = True
                break
            relative = path.relative_to(root)
            digest.update(str(relative).encode())
            digest.update(b"\0")
            digest.update(data[:remaining])
            total += min(len(data), remaining)
            count += 1
            if len(data) > remaining:
                truncated = True
                break
        digest.update(f"files={count};bytes={total};truncated={truncated}".encode())
        return Fingerprint(
            value=digest.hexdigest(),
            file_count=count,
            content_bytes=total,
            truncated=truncated,
        )

    def _files(self, root: Path) -> list[Path]:
        files: list[Path] = []
        for directory, names, filenames in os.walk(root, followlinks=False):
            names[:] = sorted(name for name in names if name not in self.ignored)
            base = Path(directory)
            files.extend(
                base / name
                for name in sorted(filenames)
                if not (base / name).is_symlink() and (base / name).is_file()
            )
        return sorted(files)
