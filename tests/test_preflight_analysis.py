import pytest

from local_dev_doctor_mcp.analysis import FailureAnalyzer
from local_dev_doctor_mcp.discovery import ProfileDiscovery
from local_dev_doctor_mcp.models import DiagnosticIssueInput, ProbeEvidence
from local_dev_doctor_mcp.preflight import PreflightRunner


def test_preflight_never_records_environment_values(
    project, diagnosis_id: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    profile = ProfileDiscovery().discover(diagnosis_id, project)
    monkeypatch.setenv("APP_PORT", "secret-port-value")
    monkeypatch.setattr("shutil.which", lambda name: f"/bin/{name}" if name == "python" else None)
    monkeypatch.setattr(PreflightRunner, "_is_listening", lambda *_: False)
    checks = PreflightRunner().run(profile)
    app = next(item for item in checks if item.subject == "APP_PORT")
    assert app.status == "pass"
    assert "secret-port-value" not in str(app.model_dump())
    assert any(item.status == "fail" and item.kind == "executable" for item in checks)
    assert any(item.status == "unknown" and item.kind == "port" for item in checks)


def test_udp_and_non_loopback_are_unknown() -> None:
    assert PreflightRunner._is_listening("127.0.0.1", 1, "udp") is None
    assert PreflightRunner._is_listening("192.0.2.1", 1, "tcp") is None


def test_deterministic_and_sampled_analysis(project, diagnosis_id: str) -> None:
    profile = ProfileDiscovery().discover(diagnosis_id, project)
    checks = PreflightRunner().run(profile)
    failed = next(item for item in checks if item.status == "fail")
    evidence = ProbeEvidence(
        evidence_id="evidence-one",
        diagnosis_id=diagnosis_id,
        candidate_id=profile.candidates[0].candidate_id,
        plan_id="plan-one",
        status="fail",
        exit_code=2,
        timed_out=False,
        elapsed_ms=1,
        output="failed",
        output_truncated=False,
        redaction_count=0,
        workspace_fingerprint=profile.fingerprint.value,
        observed_at="now",
    )
    analyzer = FailureAnalyzer()
    deterministic = analyzer.deterministic(checks, [evidence])
    assert deterministic
    sampled = analyzer.validate_sampled(
        profile,
        checks,
        [evidence],
        [
            DiagnosticIssueInput(
                severity="medium",
                summary="Probe failed",
                hypothesis="Executable or configuration mismatch",
                check_ids=[failed.check_id],
                evidence_ids=[evidence.evidence_id],
                next_candidate_ids=[profile.candidates[0].candidate_id],
            )
        ],
    )
    assert sampled[0].origin == "host-sampling"
    with pytest.raises(ValueError, match="at least one"):
        analyzer.validate_sampled(
            profile,
            checks,
            [evidence],
            [DiagnosticIssueInput(severity="low", summary="No citation", hypothesis="Guess")],
        )
