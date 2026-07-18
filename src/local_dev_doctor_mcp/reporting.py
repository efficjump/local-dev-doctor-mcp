"""Evidence-linked local development runbook generation."""

from __future__ import annotations

from pathlib import Path

from local_dev_doctor_mcp.models import DiagnosisSnapshot
from local_dev_doctor_mcp.security import redact
from local_dev_doctor_mcp.store import DiagnosisStore


def build_runbook(snapshot: DiagnosisSnapshot, store: DiagnosisStore) -> tuple[str, Path]:
    lines = [
        f"# Local development runbook: {redact(snapshot.diagnosis.name)[0]}",
        "",
        f"- Diagnosis: `{snapshot.diagnosis.diagnosis_id}`",
        f"- Objective: {redact(snapshot.diagnosis.objective)[0]}",
        "- Environment values are intentionally omitted.",
        "",
        "## Dependency profile",
        "",
    ]
    profile = snapshot.profile
    if profile is None:
        lines.append("No profile has been discovered.")
    else:
        executables = ", ".join(f"`{item}`" for item in profile.required_executables) or "—"
        environment_names = ", ".join(f"`{item}`" for item in profile.environment_names) or "—"
        lines.extend(
            [
                f"- Fingerprint: `{profile.fingerprint.value}`",
                f"- Required executables: {executables}",
                f"- Environment names: {environment_names}",
                "",
                "### Services",
                "",
            ]
        )
        for service in profile.services:
            dependencies = ", ".join(service.dependencies) or "none observed"
            lines.append(
                f"- `{service.name}` ({service.source_path}:{service.line}); "
                f"depends on {dependencies}"
            )
        lines.extend(["", "### Approved probe candidates", ""])
        for candidate in profile.candidates:
            command = " ".join(candidate.argv)
            lines.append(
                f"- `{candidate.candidate_id}`: `{command}` in `{candidate.relative_cwd}` "
                f"(long-running={candidate.likely_long_running}, "
                f"writes={candidate.may_write_workspace})"
            )
    lines.extend(["", "## Preflight evidence", ""])
    for check in snapshot.preflight:
        lines.append(
            f"- **{check.status}** `{check.check_id}` {check.kind} "
            f"`{check.subject}` — {check.summary}"
        )
    if not snapshot.preflight:
        lines.append("No preflight checks have been run.")
    lines.extend(["", "## Command probe evidence", ""])
    for evidence in snapshot.evidence:
        lines.extend(
            [
                f"### {evidence.evidence_id} — {evidence.status}",
                "",
                f"- Candidate: `{evidence.candidate_id}`",
                f"- Exit/timed out: `{evidence.exit_code}` / `{evidence.timed_out}`",
                f"- Fingerprint: `{evidence.workspace_fingerprint}`",
                "",
                "```text",
                redact(evidence.output)[0],
                "```",
                "",
            ]
        )
    if not snapshot.evidence:
        lines.append("No command probes have been executed.")
    lines.extend(["", "## Diagnostic issues and next probes", ""])
    for issue in snapshot.issues:
        next_steps = ", ".join(f"`{item}`" for item in issue.next_candidate_ids) or "none"
        lines.extend(
            [
                f"### {issue.severity}: {redact(issue.summary)[0]}",
                "",
                f"- Origin: `{issue.origin}`",
                f"- Evidence: {', '.join([*issue.check_ids, *issue.evidence_ids])}",
                f"- Hypothesis: {redact(issue.hypothesis)[0]}",
                f"- Suggested next candidate IDs: {next_steps}",
                "",
            ]
        )
    if not snapshot.issues:
        lines.append("No diagnostic issues have been recorded.")
    lines.extend(
        [
            "",
            "## Safety note",
            "",
            "Review every candidate plan before execution. This report does not authorize "
            "installs, "
            "configuration edits, migrations, deployments, or background service startup.",
        ]
    )
    markdown = "\n".join(lines).rstrip() + "\n"
    path = store.session_dir(snapshot.diagnosis.diagnosis_id) / "reports" / "local-dev-runbook.md"
    store.write_text(path, markdown)
    store.write_json(path.with_suffix(".json"), snapshot.model_dump(mode="json"))
    return markdown, path
