from pathlib import Path
from shutil import copytree

import pytest

from local_dev_doctor_mcp.store import DiagnosisStore


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    source = Path(__file__).parent / "fixtures" / "sample_project"
    target = tmp_path / "project"
    copytree(source, target)
    monkeypatch.setenv("LOCAL_DEV_DOCTOR_ALLOWED_ROOTS", str(tmp_path))
    return target


@pytest.fixture
def store(tmp_path: Path, project: Path) -> DiagnosisStore:
    value = DiagnosisStore(tmp_path / "state")
    value.create("Local setup", "Find why setup fails", str(project))
    return value


@pytest.fixture
def diagnosis_id(store: DiagnosisStore) -> str:
    return store.list_sessions()[0].diagnosis_id
