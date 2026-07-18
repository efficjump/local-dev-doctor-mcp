"""Evidence-ID-bound diagnostic issue construction."""

from __future__ import annotations

from local_dev_doctor_mcp.discovery import stable_id
from local_dev_doctor_mcp.models import (
    DiagnosticIssue,
    DiagnosticIssueInput,
    PreflightCheck,
    ProbeEvidence,
    ProjectProfile,
    Severity,
)
from local_dev_doctor_mcp.security import redact


class FailureAnalyzer:
    def deterministic(
        self,
        checks: list[PreflightCheck],
        evidence: list[ProbeEvidence],
    ) -> list[DiagnosticIssue]:
        issues: list[DiagnosticIssue] = []
        for check in checks:
            if check.status != "fail":
                continue
            severity: Severity = "high" if check.kind == "executable" else "medium"
            issues.append(
                DiagnosticIssue(
                    issue_id=stable_id("issue", check.check_id),
                    severity=severity,
                    summary=f"Preflight {check.kind} check failed for {check.subject}.",
                    hypothesis=check.summary,
                    check_ids=[check.check_id],
                    origin="deterministic",
                )
            )
        for item in evidence:
            if item.status == "pass":
                continue
            issues.append(
                DiagnosticIssue(
                    issue_id=stable_id("issue", item.evidence_id),
                    severity="high" if item.timed_out else "medium",
                    summary=f"Probe {item.candidate_id} did not pass.",
                    hypothesis=(
                        "The command exceeded its approved timeout."
                        if item.timed_out
                        else f"The command exited with code {item.exit_code}."
                    ),
                    evidence_ids=[item.evidence_id],
                    origin="deterministic",
                )
            )
        return issues

    def validate_sampled(
        self,
        profile: ProjectProfile,
        checks: list[PreflightCheck],
        evidence: list[ProbeEvidence],
        values: list[DiagnosticIssueInput],
    ) -> list[DiagnosticIssue]:
        check_ids = {item.check_id for item in checks}
        evidence_ids = {item.evidence_id for item in evidence}
        candidate_ids = {item.candidate_id for item in profile.candidates}
        issues: list[DiagnosticIssue] = []
        for value in values:
            if not value.check_ids and not value.evidence_ids:
                raise ValueError("sampled issue must cite at least one check or probe evidence ID")
            if not set(value.check_ids).issubset(check_ids):
                raise ValueError("sampled issue cites unknown preflight checks")
            if not set(value.evidence_ids).issubset(evidence_ids):
                raise ValueError("sampled issue cites unknown probe evidence")
            if not set(value.next_candidate_ids).issubset(candidate_ids):
                raise ValueError("sampled issue cites unknown next probe candidates")
            issues.append(
                DiagnosticIssue(
                    issue_id=stable_id(
                        "issue", *value.check_ids, *value.evidence_ids, value.summary
                    ),
                    severity=value.severity,
                    summary=redact(value.summary)[0],
                    hypothesis=redact(value.hypothesis)[0],
                    check_ids=value.check_ids,
                    evidence_ids=value.evidence_ids,
                    next_candidate_ids=value.next_candidate_ids,
                    origin="host-sampling",
                )
            )
        return issues
