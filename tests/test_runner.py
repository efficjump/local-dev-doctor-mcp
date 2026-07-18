import sys
from pathlib import Path

import pytest

from local_dev_doctor_mcp.discovery import ProfileDiscovery, stable_id
from local_dev_doctor_mcp.fingerprint import WorkspaceFingerprint
from local_dev_doctor_mcp.models import CommandCandidate
from local_dev_doctor_mcp.runner import ProbeRunner
from local_dev_doctor_mcp.store import DiagnosisStore


def prepared_runner(
    project: Path,
    store: DiagnosisStore,
    diagnosis_id: str,
) -> tuple[ProbeRunner, object]:
    fingerprints = WorkspaceFingerprint()
    profile = ProfileDiscovery(fingerprints).discover(diagnosis_id, project)
    store.save_profile(diagnosis_id, profile)
    return ProbeRunner(store, fingerprints), profile


def test_execute_probe_redacts_output_and_consumes_token(
    project: Path,
    store: DiagnosisStore,
    diagnosis_id: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("APP_PORT", "9010")
    runner, raw_profile = prepared_runner(project, store, diagnosis_id)
    profile = raw_profile
    candidate = next(
        item for item in profile.candidates if item.label == "python script doctorcheck"
    )
    plan, token = runner.prepare(diagnosis_id, profile, candidate.candidate_id, 5, ["APP_PORT"])
    evidence = runner.execute(
        diagnosis_id,
        plan.plan_id,
        token,
        approve_long_running=False,
        approve_workspace_writes=False,
    )
    assert evidence.status == "pass"
    assert "9010" in evidence.output
    assert "supersecretvalue" not in evidence.output
    assert evidence.redaction_count == 1
    with pytest.raises(ValueError, match="already been consumed"):
        runner.execute(
            diagnosis_id,
            plan.plan_id,
            token,
            approve_long_running=False,
            approve_workspace_writes=False,
        )


def test_probe_approval_and_stale_boundaries(
    project: Path, store: DiagnosisStore, diagnosis_id: str
) -> None:
    runner, profile = prepared_runner(project, store, diagnosis_id)
    long_candidate = next(item for item in profile.candidates if item.likely_long_running)
    long_plan, token = runner.prepare(diagnosis_id, profile, long_candidate.candidate_id, 1, [])
    with pytest.raises(ValueError, match="long-running"):
        runner.execute(
            diagnosis_id,
            long_plan.plan_id,
            token,
            approve_long_running=False,
            approve_workspace_writes=False,
        )
    write_candidate = next(item for item in profile.candidates if item.may_write_workspace)
    write_plan, write_token = runner.prepare(
        diagnosis_id, profile, write_candidate.candidate_id, 1, []
    )
    with pytest.raises(ValueError, match="workspace"):
        runner.execute(
            diagnosis_id,
            write_plan.plan_id,
            write_token,
            approve_long_running=False,
            approve_workspace_writes=False,
        )
    stable_candidate = next(
        item for item in profile.candidates if item.label == "python script doctorcheck"
    )
    stale_plan, stale_token = runner.prepare(
        diagnosis_id, profile, stable_candidate.candidate_id, 1, []
    )
    (project / "doctorcheck.py").write_text("changed")
    with pytest.raises(ValueError, match="changed after probe planning"):
        runner.execute(
            diagnosis_id,
            stale_plan.plan_id,
            stale_token,
            approve_long_running=False,
            approve_workspace_writes=False,
        )


def test_prepare_rejects_invalid_candidate_environment_and_token(
    project: Path, store: DiagnosisStore, diagnosis_id: str
) -> None:
    runner, profile = prepared_runner(project, store, diagnosis_id)
    with pytest.raises(ValueError, match="candidate_id"):
        runner.prepare(diagnosis_id, profile, "missing", 1, [])
    candidate = profile.candidates[0]
    with pytest.raises(ValueError, match="not discovered"):
        runner.prepare(diagnosis_id, profile, candidate.candidate_id, 1, ["UNDISCOVERED"])
    plan, _ = runner.prepare(diagnosis_id, profile, candidate.candidate_id, 1, [])
    with pytest.raises(ValueError, match="invalid one-time"):
        runner.execute(
            diagnosis_id,
            plan.plan_id,
            "wrong",
            approve_long_running=True,
            approve_workspace_writes=True,
        )


def test_launch_failure_becomes_evidence(
    project: Path, store: DiagnosisStore, diagnosis_id: str
) -> None:
    runner, profile = prepared_runner(project, store, diagnosis_id)
    candidate = CommandCandidate(
        candidate_id=stable_id("candidate", "missing"),
        label="missing executable",
        argv=["definitely-not-a-real-executable-12345"],
        relative_cwd=".",
        source_path="pyproject.toml",
        line=1,
        implementation_hint="missing",
        likely_long_running=False,
        may_write_workspace=False,
    )
    profile = profile.model_copy(update={"candidates": [*profile.candidates, candidate]})
    plan, token = runner.prepare(diagnosis_id, profile, candidate.candidate_id, 1, [])
    evidence = runner.execute(
        diagnosis_id,
        plan.plan_id,
        token,
        approve_long_running=False,
        approve_workspace_writes=False,
    )
    assert evidence.status == "fail"
    assert evidence.exit_code is None
    assert "Failed to start" in evidence.output


def test_timeout_kills_process_group(
    project: Path, store: DiagnosisStore, diagnosis_id: str
) -> None:
    runner, profile = prepared_runner(project, store, diagnosis_id)
    candidate = CommandCandidate(
        candidate_id=stable_id("candidate", "timeout"),
        label="timeout",
        argv=[
            sys.executable,
            "-c",
            "import subprocess,sys,time; "
            "subprocess.Popen([sys.executable,'-c','import time; time.sleep(10)']); "
            "time.sleep(10)",
        ],
        relative_cwd=".",
        source_path="pyproject.toml",
        line=1,
        implementation_hint="timeout",
        likely_long_running=True,
        may_write_workspace=False,
    )
    profile = profile.model_copy(update={"candidates": [*profile.candidates, candidate]})
    plan, token = runner.prepare(diagnosis_id, profile, candidate.candidate_id, 0.15, [])
    evidence = runner.execute(
        diagnosis_id,
        plan.plan_id,
        token,
        approve_long_running=True,
        approve_workspace_writes=False,
    )
    assert evidence.timed_out is True
    assert evidence.status == "fail"
    assert evidence.elapsed_ms < 3000


def test_output_is_hard_capped(
    project: Path,
    store: DiagnosisStore,
    diagnosis_id: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LOCAL_DEV_DOCTOR_MAX_OUTPUT_BYTES", "32")
    runner, profile = prepared_runner(project, store, diagnosis_id)
    candidate = CommandCandidate(
        candidate_id=stable_id("candidate", "large-output"),
        label="large output",
        argv=[sys.executable, "-c", "print('x' * 10000)"],
        relative_cwd=".",
        source_path="pyproject.toml",
        line=1,
        implementation_hint="large",
        likely_long_running=False,
        may_write_workspace=False,
    )
    profile = profile.model_copy(update={"candidates": [*profile.candidates, candidate]})
    plan, token = runner.prepare(diagnosis_id, profile, candidate.candidate_id, 2, [])
    evidence = runner.execute(
        diagnosis_id,
        plan.plan_id,
        token,
        approve_long_running=False,
        approve_workspace_writes=False,
    )
    assert evidence.output_truncated is True
    assert len(evidence.output.encode()) <= 32


def test_exited_parent_cannot_leave_pipe_holding_child(
    project: Path,
    store: DiagnosisStore,
    diagnosis_id: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LOCAL_DEV_DOCTOR_OUTPUT_DRAIN_SECONDS", "0.1")
    runner, profile = prepared_runner(project, store, diagnosis_id)
    candidate = CommandCandidate(
        candidate_id=stable_id("candidate", "orphan-pipe"),
        label="orphan pipe",
        argv=[
            sys.executable,
            "-c",
            "import subprocess,sys; "
            "subprocess.Popen([sys.executable,'-c','import time; time.sleep(10)'])",
        ],
        relative_cwd=".",
        source_path="pyproject.toml",
        line=1,
        implementation_hint="orphan",
        likely_long_running=False,
        may_write_workspace=False,
    )
    profile = profile.model_copy(update={"candidates": [*profile.candidates, candidate]})
    plan, token = runner.prepare(diagnosis_id, profile, candidate.candidate_id, 2, [])
    evidence = runner.execute(
        diagnosis_id,
        plan.plan_id,
        token,
        approve_long_running=False,
        approve_workspace_writes=False,
    )
    assert evidence.status == "pass"
    assert evidence.output_truncated is True
    assert evidence.elapsed_ms < 3000
