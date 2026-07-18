import json
from pathlib import Path

import pytest

from local_dev_doctor_mcp.discovery import ProfileDiscovery
from local_dev_doctor_mcp.store import DiagnosisStore


def test_store_lifecycle(store: DiagnosisStore, diagnosis_id: str) -> None:
    assert store.get(diagnosis_id).name == "Local setup"
    assert store.profile(diagnosis_id) is None
    assert store.preflight(diagnosis_id) == []
    with pytest.raises(KeyError):
        store.get("diagnosis-deadbeef")
    with pytest.raises(ValueError, match="invalid"):
        store.get("../escape")


def test_dynamic_profile_discovery(project: Path, diagnosis_id: str) -> None:
    profile = ProfileDiscovery().discover(diagnosis_id, project)
    commands = {tuple(item.argv): item for item in profile.candidates}
    assert ("npm", "run", "verify") in commands
    assert commands[("npm", "run", "dev-server")].likely_long_running is True
    assert commands[("npm", "run", "format")].may_write_workspace is True
    assert ("python", "-m", "doctorcheck") in commands
    assert ("make", "verify") in commands
    assert any(item.argv[:2] == ["docker", "compose"] for item in profile.candidates)
    assert {"APP_PORT", "DATABASE_URL", "RUNTIME_NAME"}.issubset(profile.environment_names)
    services = {item.name: item for item in profile.services}
    assert set(services) == {"api", "database"}
    assert services["api"].dependencies == ["database"]
    assert {(item.service, item.host_port) for item in profile.ports} == {
        ("api", 65432),
        ("database", 65433),
    }
    assert {"docker", "make", "npm", "python"}.issubset(profile.required_executables)


def test_package_manager_is_derived_from_lockfile(project: Path, diagnosis_id: str) -> None:
    (project / "package-lock.json").unlink()
    (project / "pnpm-lock.yaml").write_text("lockfileVersion: 9")
    profile = ProfileDiscovery().discover(diagnosis_id, project)
    assert any(item.argv == ["pnpm", "run", "verify"] for item in profile.candidates)


def test_nested_compose_and_python_target_use_local_invocation(
    project: Path, diagnosis_id: str
) -> None:
    infra = project / "infra"
    infra.mkdir()
    (infra / "compose.yaml").write_text("services:\n  worker:\n    image: example/worker\n")
    pyproject = project / "pyproject.toml"
    pyproject.write_text(pyproject.read_text().replace("doctorcheck:main", "tools.health:main"))
    profile = ProfileDiscovery().discover(diagnosis_id, project)
    nested = next(
        item
        for item in profile.candidates
        if item.relative_cwd == "infra" and item.label == "validate compose configuration"
    )
    assert nested.argv == ["docker", "compose", "-f", "compose.yaml", "config", "--quiet"]
    assert any(item.argv == ["python", "-m", "tools.health"] for item in profile.candidates)


def test_invalid_manifests_and_limits(
    project: Path, diagnosis_id: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    (project / "package.json").write_text("not-json")
    (project / "pyproject.toml").write_text("not = [toml")
    profile = ProfileDiscovery().discover(diagnosis_id, project)
    assert not any("package script" in item.label for item in profile.candidates)
    monkeypatch.setenv("LOCAL_DEV_DOCTOR_MAX_DISCOVERY_FILE_BYTES", "0")
    with pytest.raises(ValueError, match="positive"):
        ProfileDiscovery()


def test_profile_persistence_and_clear_results(
    project: Path, store: DiagnosisStore, diagnosis_id: str
) -> None:
    profile = ProfileDiscovery().discover(diagnosis_id, project)
    store.save_profile(diagnosis_id, profile)
    assert store.profile(diagnosis_id) == profile
    store.clear_results(diagnosis_id)
    assert store.evidence(diagnosis_id) == []
    payload = json.loads((store.session_dir(diagnosis_id) / "profile.json").read_text())
    assert payload["diagnosis_id"] == diagnosis_id
