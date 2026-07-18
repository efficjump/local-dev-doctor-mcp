from pathlib import Path

import pytest

from local_dev_doctor_mcp.fingerprint import WorkspaceFingerprint
from local_dev_doctor_mcp.security import (
    ensure_project_root,
    minimal_environment,
    redact,
    resolve_relative_directory,
    validate_env_names,
)


def test_redaction_and_environment_name_validation(monkeypatch: pytest.MonkeyPatch) -> None:
    text, count = redact("Authorization: Bearer abc token=hidden ghp-abcdefghijklmnop")
    assert count == 3
    assert "hidden" not in text
    assert validate_env_names(["APP_PORT", "APP_PORT"]) == ["APP_PORT"]
    with pytest.raises(ValueError, match="invalid"):
        validate_env_names(["BAD-NAME"])
    monkeypatch.setenv("APP_PORT", "9000")
    environment = minimal_environment(["APP_PORT"])
    assert environment["APP_PORT"] == "9000"
    with pytest.raises(ValueError, match="not set"):
        minimal_environment(["MISSING_VALUE"])


def test_project_boundaries(project: Path, tmp_path: Path) -> None:
    assert ensure_project_root(project) == project.resolve()
    assert resolve_relative_directory(project, "src").is_dir()
    outside = tmp_path / "outside"
    outside.mkdir()
    with pytest.raises(ValueError, match="escapes"):
        resolve_relative_directory(project, "../outside")


def test_fingerprint_changes_and_ignores_dependencies(project: Path) -> None:
    fingerprinter = WorkspaceFingerprint()
    first = fingerprinter.calculate(project)
    ignored = project / "node_modules"
    ignored.mkdir()
    (ignored / "large.js").write_text("ignored")
    assert fingerprinter.calculate(project).value == first.value
    (project / "doctorcheck.py").write_text("changed")
    assert fingerprinter.calculate(project).value != first.value


def test_invalid_fingerprint_limits(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LOCAL_DEV_DOCTOR_MAX_FINGERPRINT_FILES", "0")
    with pytest.raises(ValueError, match="positive"):
        WorkspaceFingerprint()
