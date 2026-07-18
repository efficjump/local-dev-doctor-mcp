"""Atomic diagnosis state persistence."""

from __future__ import annotations

import json
import os
import tempfile
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import TypeVar
from uuid import uuid4

from pydantic import BaseModel

from local_dev_doctor_mcp.models import (
    DiagnosisRecord,
    DiagnosticIssue,
    PreflightCheck,
    ProbeEvidence,
    ProbePlan,
    ProjectProfile,
)
from local_dev_doctor_mcp.security import ensure_project_root, redact

T = TypeVar("T", bound=BaseModel)


def utc_now() -> str:
    return datetime.now(UTC).isoformat()


class DiagnosisStore:
    def __init__(self, root: Path | None = None) -> None:
        configured = os.getenv("LOCAL_DEV_DOCTOR_STATE_DIR")
        default = Path(configured).expanduser() if configured else Path.home() / ".local-dev-doctor"
        self.root = (root or default).resolve()
        self.root.mkdir(parents=True, exist_ok=True)

    def create(self, name: str, objective: str, project_root: str) -> DiagnosisRecord:
        project = ensure_project_root(project_root)
        timestamp = utc_now()
        record = DiagnosisRecord(
            diagnosis_id=f"diagnosis-{uuid4().hex[:16]}",
            name=redact(name.strip())[0],
            objective=redact(objective.strip())[0],
            project_root=str(project),
            created_at=timestamp,
            updated_at=timestamp,
        )
        if not record.name or not record.objective:
            raise ValueError("name and objective must not be empty")
        self.session_dir(record.diagnosis_id).mkdir(parents=True)
        self.write_model(self.session_dir(record.diagnosis_id) / "diagnosis.json", record)
        return record

    def session_dir(self, diagnosis_id: str) -> Path:
        if not diagnosis_id.startswith("diagnosis-") or not diagnosis_id[10:].isalnum():
            raise ValueError("invalid diagnosis_id")
        return self.root / diagnosis_id

    def get(self, diagnosis_id: str) -> DiagnosisRecord:
        path = self.session_dir(diagnosis_id) / "diagnosis.json"
        if not path.is_file():
            raise KeyError(f"unknown diagnosis_id: {diagnosis_id}")
        return self.read_model(path, DiagnosisRecord)

    def list_sessions(self) -> list[DiagnosisRecord]:
        records = [
            self.read_model(path, DiagnosisRecord)
            for path in self.root.glob("diagnosis-*/diagnosis.json")
        ]
        return sorted(records, key=lambda item: item.created_at, reverse=True)

    def save_profile(self, diagnosis_id: str, value: ProjectProfile) -> None:
        self._save_model(diagnosis_id, "profile.json", value)

    def profile(self, diagnosis_id: str) -> ProjectProfile | None:
        self.get(diagnosis_id)
        path = self.session_dir(diagnosis_id) / "profile.json"
        return self.read_model(path, ProjectProfile) if path.is_file() else None

    def save_preflight(self, diagnosis_id: str, values: list[PreflightCheck]) -> None:
        self._save_list(diagnosis_id, "preflight.json", values)

    def preflight(self, diagnosis_id: str) -> list[PreflightCheck]:
        return self._load_list(diagnosis_id, "preflight.json", PreflightCheck)

    def save_plan(self, value: ProbePlan) -> None:
        self._save_model(value.diagnosis_id, f"plans/{value.plan_id}.json", value)

    def plan(self, diagnosis_id: str, plan_id: str) -> ProbePlan:
        if not plan_id.startswith("plan-") or not plan_id[5:].isalnum():
            raise ValueError("invalid plan_id")
        path = self.session_dir(diagnosis_id) / "plans" / f"{plan_id}.json"
        if not path.is_file():
            raise KeyError(f"unknown plan_id: {plan_id}")
        return self.read_model(path, ProbePlan)

    def save_evidence(self, diagnosis_id: str, values: list[ProbeEvidence]) -> None:
        self._save_list(diagnosis_id, "evidence.json", values)

    def evidence(self, diagnosis_id: str) -> list[ProbeEvidence]:
        return self._load_list(diagnosis_id, "evidence.json", ProbeEvidence)

    def save_issues(self, diagnosis_id: str, values: list[DiagnosticIssue]) -> None:
        self._save_list(diagnosis_id, "issues.json", values)

    def issues(self, diagnosis_id: str) -> list[DiagnosticIssue]:
        return self._load_list(diagnosis_id, "issues.json", DiagnosticIssue)

    def clear_results(self, diagnosis_id: str) -> None:
        for relative in ("preflight.json", "evidence.json", "issues.json"):
            (self.session_dir(diagnosis_id) / relative).unlink(missing_ok=True)
        plans = self.session_dir(diagnosis_id) / "plans"
        if plans.is_dir():
            for path in plans.glob("*.json"):
                path.unlink()
        self.touch(diagnosis_id)

    def touch(self, diagnosis_id: str) -> None:
        record = self.get(diagnosis_id)
        self.write_model(
            self.session_dir(diagnosis_id) / "diagnosis.json",
            record.model_copy(update={"updated_at": utc_now()}),
        )

    def _save_model(self, diagnosis_id: str, relative: str, value: BaseModel) -> None:
        self.get(diagnosis_id)
        self.write_model(self.session_dir(diagnosis_id) / relative, value)
        self.touch(diagnosis_id)

    def _save_list(self, diagnosis_id: str, relative: str, values: Sequence[BaseModel]) -> None:
        self.get(diagnosis_id)
        self.write_json(
            self.session_dir(diagnosis_id) / relative,
            [value.model_dump(mode="json") for value in values],
        )
        self.touch(diagnosis_id)

    def _load_list(self, diagnosis_id: str, relative: str, model: type[T]) -> list[T]:
        self.get(diagnosis_id)
        path = self.session_dir(diagnosis_id) / relative
        if not path.is_file():
            return []
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, list):
            raise ValueError(f"invalid persisted list: {relative}")
        return [model.model_validate(item) for item in raw]

    @staticmethod
    def read_model(path: Path, model: type[T]) -> T:
        return model.model_validate_json(path.read_text(encoding="utf-8"))

    def write_model(self, path: Path, value: BaseModel) -> None:
        self.write_json(path, value.model_dump(mode="json"))

    @staticmethod
    def write_text(path: Path, value: str) -> None:
        DiagnosisStore._atomic_write(path, value)

    @staticmethod
    def write_json(path: Path, value: object) -> None:
        DiagnosisStore._atomic_write(
            path, json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
        )

    @staticmethod
    def _atomic_write(path: Path, value: str) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                handle.write(value)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, path)
        except Exception:
            Path(temporary).unlink(missing_ok=True)
            raise
