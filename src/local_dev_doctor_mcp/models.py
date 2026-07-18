"""Versioned diagnosis records."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

CheckStatus = Literal["pass", "fail", "unknown"]
Severity = Literal["low", "medium", "high"]


class DiagnosisRecord(BaseModel):
    schema_version: int = 1
    diagnosis_id: str
    name: str
    objective: str
    project_root: str
    created_at: str
    updated_at: str


class Fingerprint(BaseModel):
    value: str
    file_count: int
    content_bytes: int
    truncated: bool


class CommandCandidate(BaseModel):
    candidate_id: str
    label: str
    argv: list[str] = Field(min_length=1)
    relative_cwd: str
    source_path: str
    line: int = Field(ge=1)
    implementation_hint: str
    likely_long_running: bool
    may_write_workspace: bool


class ServiceNode(BaseModel):
    name: str
    source_path: str
    line: int = Field(ge=1)
    dependencies: list[str] = Field(default_factory=list)


class PortNode(BaseModel):
    service: str
    host: str
    host_port: int = Field(ge=1, le=65535)
    container_port: int | None = Field(default=None, ge=1, le=65535)
    protocol: Literal["tcp", "udp"] = "tcp"
    source_path: str
    line: int = Field(ge=1)


class ProjectProfile(BaseModel):
    diagnosis_id: str
    fingerprint: Fingerprint
    candidates: list[CommandCandidate]
    required_executables: list[str]
    environment_names: list[str]
    services: list[ServiceNode]
    ports: list[PortNode]
    source_files: list[str]


class PreflightCheck(BaseModel):
    check_id: str
    kind: Literal["executable", "environment", "port"]
    subject: str
    status: CheckStatus
    summary: str
    evidence: dict[str, Any] = Field(default_factory=dict)
    observed_at: str


class ProbePlan(BaseModel):
    plan_id: str
    diagnosis_id: str
    candidate_id: str
    argv: list[str]
    relative_cwd: str
    timeout_seconds: float
    env_names: list[str]
    token_hash: str
    workspace_fingerprint: str
    likely_long_running: bool
    may_write_workspace: bool
    consumed: bool = False
    created_at: str


class ProbeEvidence(BaseModel):
    evidence_id: str
    diagnosis_id: str
    candidate_id: str
    plan_id: str
    status: CheckStatus
    exit_code: int | None
    timed_out: bool
    elapsed_ms: float
    output: str
    output_truncated: bool
    redaction_count: int
    workspace_fingerprint: str
    observed_at: str


class DiagnosticIssueInput(BaseModel):
    severity: Severity
    summary: str = Field(min_length=1, max_length=1000)
    hypothesis: str = Field(min_length=1, max_length=3000)
    check_ids: list[str] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)
    next_candidate_ids: list[str] = Field(default_factory=list)

    @field_validator("check_ids", "evidence_ids", "next_candidate_ids")
    @classmethod
    def unique_ids(cls, values: list[str]) -> list[str]:
        return list(dict.fromkeys(values))


class DiagnosticIssue(DiagnosticIssueInput):
    issue_id: str
    origin: Literal["deterministic", "host-sampling"]


class DiagnosisSnapshot(BaseModel):
    diagnosis: DiagnosisRecord
    profile: ProjectProfile | None
    preflight: list[PreflightCheck]
    evidence: list[ProbeEvidence]
    issues: list[DiagnosticIssue]
