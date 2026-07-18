"""Path, environment, and secret boundaries."""

from __future__ import annotations

import os
import re
from pathlib import Path

SECRET_PATTERNS = (
    re.compile(r"(?i)(?P<prefix>authorization\s*[:=]\s*)(?:bearer\s+)?[^\s,;]+"),
    re.compile(r"(?i)(?P<prefix>\b(?:api[_-]?key|token|secret|password)\b\s*[:=]\s*)[^\s,;]+"),
    re.compile(r"(?P<prefix>)\b(?:ghp|github_pat|sk)-[A-Za-z0-9_-]{12,}\b"),
)
ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def allowed_roots() -> tuple[Path, ...]:
    configured = os.getenv("LOCAL_DEV_DOCTOR_ALLOWED_ROOTS")
    values = configured.split(os.pathsep) if configured else [str(Path.cwd())]
    return tuple(Path(value).expanduser().resolve() for value in values if value.strip())


def ensure_project_root(value: str | Path) -> Path:
    root = Path(value).expanduser().resolve(strict=True)
    if not root.is_dir():
        raise ValueError("project_root must be a directory")
    if not any(root == allowed or root.is_relative_to(allowed) for allowed in allowed_roots()):
        raise ValueError("project_root is outside LOCAL_DEV_DOCTOR_ALLOWED_ROOTS")
    return root


def resolve_relative_directory(root: Path, relative: str) -> Path:
    path = (root / relative).resolve(strict=True)
    if not path.is_relative_to(root) or not path.is_dir():
        raise ValueError("candidate working directory escapes project_root")
    return path


def redact(value: str) -> tuple[str, int]:
    result = value
    replacements = 0
    for pattern in SECRET_PATTERNS:
        result, count = pattern.subn(lambda match: f"{match.group('prefix')}[REDACTED]", result)
        replacements += count
    return result, replacements


def validate_env_names(values: list[str]) -> list[str]:
    normalized = list(dict.fromkeys(value.strip() for value in values))
    invalid = [value for value in normalized if not ENV_NAME.fullmatch(value)]
    if invalid:
        raise ValueError(f"invalid environment variable names: {invalid}")
    return normalized


def minimal_environment(extra_names: list[str]) -> dict[str, str]:
    base_names = {"PATH", "HOME", "TMPDIR", "TEMP", "TMP", "SYSTEMROOT", "COMSPEC", "PATHEXT"}
    names = base_names | set(validate_env_names(extra_names))
    missing = sorted(name for name in extra_names if name not in os.environ)
    if missing:
        raise ValueError(f"requested environment names are not set: {missing}")
    return {name: os.environ[name] for name in names if name in os.environ}
