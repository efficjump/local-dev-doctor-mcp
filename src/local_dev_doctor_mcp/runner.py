"""Approval-bound command probe planning and execution."""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import signal
import subprocess
import threading
import time
from contextlib import suppress
from pathlib import Path
from uuid import uuid4

from local_dev_doctor_mcp.fingerprint import WorkspaceFingerprint
from local_dev_doctor_mcp.models import ProbeEvidence, ProbePlan, ProjectProfile
from local_dev_doctor_mcp.security import (
    minimal_environment,
    redact,
    resolve_relative_directory,
    validate_env_names,
)
from local_dev_doctor_mcp.store import DiagnosisStore, utc_now


class ProbeRunner:
    def __init__(
        self,
        store: DiagnosisStore,
        fingerprints: WorkspaceFingerprint,
    ) -> None:
        self.store = store
        self.fingerprints = fingerprints
        self.maximum_output_bytes = int(os.getenv("LOCAL_DEV_DOCTOR_MAX_OUTPUT_BYTES", "262144"))
        self.output_drain_seconds = float(os.getenv("LOCAL_DEV_DOCTOR_OUTPUT_DRAIN_SECONDS", "0.5"))
        if self.maximum_output_bytes <= 0 or self.output_drain_seconds <= 0:
            raise ValueError("output limits must be positive")

    def prepare(
        self,
        diagnosis_id: str,
        profile: ProjectProfile,
        candidate_id: str,
        timeout_seconds: float,
        env_names: list[str],
    ) -> tuple[ProbePlan, str]:
        diagnosis = self.store.get(diagnosis_id)
        current = self.fingerprints.calculate(Path(diagnosis.project_root))
        if current.value != profile.fingerprint.value:
            raise ValueError("project changed after discovery; run discover_profile again")
        candidate = next(
            (item for item in profile.candidates if item.candidate_id == candidate_id), None
        )
        if candidate is None:
            raise ValueError("candidate_id was not produced by discover_profile")
        if not 0.1 <= timeout_seconds <= 3600:
            raise ValueError("timeout_seconds must be between 0.1 and 3600")
        names = validate_env_names(env_names)
        undiscovered = set(names) - set(profile.environment_names)
        if undiscovered:
            raise ValueError(
                f"env_names were not discovered from the project: {sorted(undiscovered)}"
            )
        token = secrets.token_urlsafe(32)
        plan = ProbePlan(
            plan_id=f"plan-{uuid4().hex[:16]}",
            diagnosis_id=diagnosis_id,
            candidate_id=candidate.candidate_id,
            argv=candidate.argv,
            relative_cwd=candidate.relative_cwd,
            timeout_seconds=timeout_seconds,
            env_names=names,
            token_hash=hashlib.sha256(token.encode()).hexdigest(),
            workspace_fingerprint=current.value,
            likely_long_running=candidate.likely_long_running,
            may_write_workspace=candidate.may_write_workspace,
            created_at=utc_now(),
        )
        self.store.save_plan(plan)
        return plan, token

    def execute(
        self,
        diagnosis_id: str,
        plan_id: str,
        token: str,
        *,
        approve_long_running: bool,
        approve_workspace_writes: bool,
    ) -> ProbeEvidence:
        diagnosis = self.store.get(diagnosis_id)
        plan = self.store.plan(diagnosis_id, plan_id)
        if plan.consumed:
            raise ValueError("probe plan token has already been consumed")
        if not hmac.compare_digest(hashlib.sha256(token.encode()).hexdigest(), plan.token_hash):
            raise ValueError("invalid one-time probe token")
        if plan.likely_long_running and not approve_long_running:
            raise ValueError("candidate is likely long-running and needs explicit approval")
        if plan.may_write_workspace and not approve_workspace_writes:
            raise ValueError("candidate may write the workspace and needs explicit approval")
        root = Path(diagnosis.project_root)
        current = self.fingerprints.calculate(root)
        if current.value != plan.workspace_fingerprint:
            raise ValueError("project changed after probe planning; prepare a new probe")
        working_directory = resolve_relative_directory(root, plan.relative_cwd)
        environment = minimal_environment(plan.env_names)
        self.store.save_plan(plan.model_copy(update={"consumed": True}))
        started = time.monotonic()
        creationflags = int(getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))
        try:
            process = subprocess.Popen(  # noqa: S603 - approval-bound discovered argv, no shell
                plan.argv,
                cwd=working_directory,
                env=environment,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                start_new_session=os.name != "nt",
                creationflags=creationflags if os.name == "nt" else 0,
            )
        except OSError as exc:
            output, redaction_count = redact(f"Failed to start probe: {exc}")
            evidence = ProbeEvidence(
                evidence_id=f"evidence-{uuid4().hex[:16]}",
                diagnosis_id=diagnosis_id,
                candidate_id=plan.candidate_id,
                plan_id=plan.plan_id,
                status="fail",
                exit_code=None,
                timed_out=False,
                elapsed_ms=round((time.monotonic() - started) * 1000, 3),
                output=output,
                output_truncated=False,
                redaction_count=redaction_count,
                workspace_fingerprint=current.value,
                observed_at=utc_now(),
            )
            self._save_evidence(evidence)
            return evidence
        captured = bytearray()
        truncated = False

        def drain() -> None:
            nonlocal truncated
            assert process.stdout is not None
            while chunk := process.stdout.read(8192):
                remaining = self.maximum_output_bytes - len(captured)
                if remaining > 0:
                    captured.extend(chunk[:remaining])
                if len(chunk) > remaining:
                    truncated = True

        reader = threading.Thread(target=drain, daemon=True)
        reader.start()
        timed_out = False
        try:
            process.wait(timeout=plan.timeout_seconds)
        except subprocess.TimeoutExpired:
            timed_out = True
            self._terminate(process)
            process.wait(timeout=5)
        reader.join(timeout=self.output_drain_seconds)
        if reader.is_alive():
            self._terminate(process)
            reader.join(timeout=1)
            truncated = True
        elapsed_ms = (time.monotonic() - started) * 1000
        output, redaction_count = redact(captured.decode("utf-8", errors="replace"))
        evidence = ProbeEvidence(
            evidence_id=f"evidence-{uuid4().hex[:16]}",
            diagnosis_id=diagnosis_id,
            candidate_id=plan.candidate_id,
            plan_id=plan.plan_id,
            status="pass" if process.returncode == 0 and not timed_out else "fail",
            exit_code=process.returncode,
            timed_out=timed_out,
            elapsed_ms=round(elapsed_ms, 3),
            output=output,
            output_truncated=truncated,
            redaction_count=redaction_count,
            workspace_fingerprint=current.value,
            observed_at=utc_now(),
        )
        self._save_evidence(evidence)
        return evidence

    def _save_evidence(self, evidence: ProbeEvidence) -> None:
        values = self.store.evidence(evidence.diagnosis_id)
        values.append(evidence)
        self.store.save_evidence(evidence.diagnosis_id, values)
        self.store.save_issues(evidence.diagnosis_id, [])

    @staticmethod
    def _terminate(process: subprocess.Popen[bytes]) -> None:
        if os.name == "posix":
            with suppress(ProcessLookupError):
                os.killpg(process.pid, signal.SIGKILL)
        elif process.poll() is None:
            process.kill()
