"""FastMCP surface for evidence-first local development diagnostics."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated, Any

from mcp.server.fastmcp import Context, FastMCP
from mcp.server.session import ServerSession
from mcp.types import SamplingMessage, TextContent, ToolAnnotations
from pydantic import Field

from local_dev_doctor_mcp.analysis import FailureAnalyzer
from local_dev_doctor_mcp.discovery import ProfileDiscovery
from local_dev_doctor_mcp.fingerprint import WorkspaceFingerprint
from local_dev_doctor_mcp.models import (
    DiagnosisSnapshot,
    DiagnosticIssueInput,
)
from local_dev_doctor_mcp.preflight import PreflightRunner
from local_dev_doctor_mcp.reporting import build_runbook
from local_dev_doctor_mcp.runner import ProbeRunner
from local_dev_doctor_mcp.security import ensure_project_root, redact
from local_dev_doctor_mcp.store import DiagnosisStore

INSTRUCTIONS = """
Discover a fresh profile before diagnosing. Preflight checks never expose environment values.
Command probes require a reviewed plan and one-time token; long-running and workspace-writing risks
need separate approvals. Do not infer a root cause without cited check or evidence IDs. This server
does not install dependencies, edit configuration, or start services automatically.
""".strip()

DiagnosisId = Annotated[str, Field(description="Identifier returned by start_diagnosis.")]
DiagnosisName = Annotated[
    str, Field(min_length=1, description="Human-readable local diagnosis name.")
]
Objective = Annotated[
    str, Field(min_length=1, description="Observed local development problem and desired outcome.")
]
ProjectRoot = Annotated[
    str, Field(description="Local project directory inside LOCAL_DEV_DOCTOR_ALLOWED_ROOTS.")
]
CandidateId = Annotated[
    str, Field(description="Discovered command identifier from discover_profile.")
]
Timeout = Annotated[
    float, Field(ge=0.1, le=3600, description="Maximum command probe duration in seconds.")
]
EnvironmentNames = Annotated[
    list[str],
    Field(
        description=(
            "Discovered environment variable names to pass at execution; values are never stored."
        )
    ),
]
PlanId = Annotated[str, Field(description="Identifier returned by prepare_probe.")]
ApprovalToken = Annotated[str, Field(description="One-time token returned by prepare_probe.")]
LongApproval = Annotated[
    bool, Field(description="Explicit approval for a candidate marked likely long-running.")
]
WriteApproval = Annotated[
    bool,
    Field(description="Explicit approval for a candidate marked as possibly workspace-writing."),
]
UseSampling = Annotated[
    bool, Field(description="Ask the MCP host model for additional evidence-bound hypotheses.")
]


def create_server(
    *, host: str = "127.0.0.1", port: int = 8769, store: DiagnosisStore | None = None
) -> FastMCP:
    diagnosis_store = store or DiagnosisStore()
    fingerprints = WorkspaceFingerprint()
    discovery = ProfileDiscovery(fingerprints)
    preflight_runner = PreflightRunner()
    probe_runner = ProbeRunner(diagnosis_store, fingerprints)
    analyzer = FailureAnalyzer()
    mcp = FastMCP(
        "Local Dev Doctor MCP",
        instructions=INSTRUCTIONS,
        host=host,
        port=port,
        json_response=True,
        stateless_http=True,
    )

    def snapshot(diagnosis_id: str) -> DiagnosisSnapshot:
        return DiagnosisSnapshot(
            diagnosis=diagnosis_store.get(diagnosis_id),
            profile=diagnosis_store.profile(diagnosis_id),
            preflight=diagnosis_store.preflight(diagnosis_id),
            evidence=diagnosis_store.evidence(diagnosis_id),
            issues=diagnosis_store.issues(diagnosis_id),
        )

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False))
    def start_diagnosis(
        name: DiagnosisName, objective: Objective, project_root: ProjectRoot
    ) -> dict[str, Any]:
        """Create a bounded, secret-redacted local development diagnosis session."""

        return diagnosis_store.create(name, objective, project_root).model_dump(mode="json")

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False))
    def list_diagnoses() -> list[dict[str, Any]]:
        """List persisted diagnosis sessions without reading their projects."""

        return [item.model_dump(mode="json") for item in diagnosis_store.list_sessions()]

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False))
    def get_diagnosis(diagnosis_id: DiagnosisId) -> dict[str, Any]:
        """Return the profile, preflight checks, probe evidence, and cited issues."""

        return snapshot(diagnosis_id).model_dump(mode="json")

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False))
    def discover_profile(diagnosis_id: DiagnosisId) -> dict[str, Any]:
        """Refresh the dynamic dependency profile and invalidate stale diagnostic results."""

        diagnosis = diagnosis_store.get(diagnosis_id)
        profile = discovery.discover(diagnosis_id, ensure_project_root(diagnosis.project_root))
        diagnosis_store.save_profile(diagnosis_id, profile)
        diagnosis_store.clear_results(diagnosis_id)
        return profile.model_dump(mode="json")

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False))
    def run_preflight(diagnosis_id: DiagnosisId) -> dict[str, Any]:
        """Check executable, environment-name, and loopback port state without command execution."""

        diagnosis = diagnosis_store.get(diagnosis_id)
        profile = diagnosis_store.profile(diagnosis_id)
        if profile is None:
            raise ValueError("run discover_profile before preflight")
        current = fingerprints.calculate(Path(diagnosis.project_root))
        if current.value != profile.fingerprint.value:
            raise ValueError("project changed after discovery; run discover_profile again")
        checks = preflight_runner.run(profile)
        diagnosis_store.save_preflight(diagnosis_id, checks)
        diagnosis_store.save_issues(diagnosis_id, [])
        return {
            "diagnosis_id": diagnosis_id,
            "check_count": len(checks),
            "pass_count": sum(item.status == "pass" for item in checks),
            "fail_count": sum(item.status == "fail" for item in checks),
            "unknown_count": sum(item.status == "unknown" for item in checks),
            "checks": [item.model_dump(mode="json") for item in checks],
        }

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False))
    def prepare_probe(
        diagnosis_id: DiagnosisId,
        candidate_id: CandidateId,
        timeout_seconds: Timeout,
        env_names: EnvironmentNames,
    ) -> dict[str, Any]:
        """Create an exact discovered-command plan and a one-time approval token."""

        profile = diagnosis_store.profile(diagnosis_id)
        if profile is None:
            raise ValueError("run discover_profile before preparing probes")
        plan, token = probe_runner.prepare(
            diagnosis_id, profile, candidate_id, timeout_seconds, env_names
        )
        payload = plan.model_dump(mode="json", exclude={"token_hash"})
        payload["approval_token"] = token
        return payload

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False))
    def execute_probe(
        diagnosis_id: DiagnosisId,
        plan_id: PlanId,
        approval_token: ApprovalToken,
        approve_long_running: LongApproval,
        approve_workspace_writes: WriteApproval,
    ) -> dict[str, Any]:
        """Execute one approved argv probe and persist bounded, redacted output evidence."""

        return probe_runner.execute(
            diagnosis_id,
            plan_id,
            approval_token,
            approve_long_running=approve_long_running,
            approve_workspace_writes=approve_workspace_writes,
        ).model_dump(mode="json")

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False))
    async def analyze_failures(
        diagnosis_id: DiagnosisId,
        use_sampling: UseSampling,
        ctx: Context[ServerSession, None],
    ) -> dict[str, Any]:
        """Build deterministic issues and optional host hypotheses bound to known evidence IDs."""

        profile = diagnosis_store.profile(diagnosis_id)
        if profile is None:
            raise ValueError("run discover_profile before failure analysis")
        checks = diagnosis_store.preflight(diagnosis_id)
        evidence = diagnosis_store.evidence(diagnosis_id)
        deterministic = analyzer.deterministic(checks, evidence)
        sampled = []
        sampling_status = "disabled"
        sampling_error: str | None = None
        if use_sampling:
            try:
                payload = await _sample_json(
                    ctx,
                    "Diagnose only from supplied evidence. Return JSON {issues:[...]}; each issue "
                    "needs severity, summary, hypothesis, check_ids, evidence_ids, and "
                    "next_candidate_ids. Cite at least one known check/evidence ID and use only "
                    "known candidate IDs. Do not propose installs or edits as completed actions.\n"
                    + json.dumps(
                        {
                            "profile": profile.model_dump(mode="json"),
                            "checks": [item.model_dump(mode="json") for item in checks],
                            "evidence": [item.model_dump(mode="json") for item in evidence],
                        },
                        ensure_ascii=False,
                    ),
                    maximum_tokens=5000,
                )
                values = [
                    DiagnosticIssueInput.model_validate(item) for item in payload.get("issues", [])
                ]
                sampled = analyzer.validate_sampled(profile, checks, evidence, values)
                sampling_status = "completed"
            except Exception as exc:
                sampling_status = "unavailable"
                sampling_error = redact(str(exc))[0]
        issues = list({item.issue_id: item for item in [*deterministic, *sampled]}.values())
        diagnosis_store.save_issues(diagnosis_id, issues)
        return {
            "diagnosis_id": diagnosis_id,
            "issue_count": len(issues),
            "deterministic_count": len(deterministic),
            "sampled_count": len(sampled),
            "sampling_status": sampling_status,
            "sampling_error": sampling_error,
            "issues": [item.model_dump(mode="json") for item in issues],
        }

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False))
    def build_runbook_report(diagnosis_id: DiagnosisId) -> dict[str, Any]:
        """Write a redacted Markdown and JSON runbook in the external state directory."""

        markdown, path = build_runbook(snapshot(diagnosis_id), diagnosis_store)
        return {
            "diagnosis_id": diagnosis_id,
            "report_path": str(path),
            "characters": len(markdown),
        }

    @mcp.resource("local-dev-doctor://diagnosis/{diagnosis_id}", mime_type="application/json")
    def diagnosis_resource(diagnosis_id: str) -> str:
        return json.dumps(
            snapshot(diagnosis_id).model_dump(mode="json"), ensure_ascii=False, indent=2
        )

    @mcp.prompt(title="Diagnose a local development environment")
    def diagnosis_prompt(diagnosis_id: str) -> str:
        return (
            f"Diagnose {diagnosis_id}. Refresh discovery, run secret-free preflight, review exact "
            "probe plans before requesting approvals, bind every hypothesis to evidence IDs, and "
            "never claim that an install, edit, migration, or service start was performed."
        )

    return mcp


async def _sample_json(
    ctx: Context[ServerSession, None], prompt: str, *, maximum_tokens: int
) -> dict[str, Any]:
    response = await ctx.session.create_message(
        messages=[SamplingMessage(role="user", content=TextContent(type="text", text=prompt))],
        max_tokens=maximum_tokens,
        temperature=0.1,
        include_context="thisServer",
    )
    content = response.content
    text = content.text if getattr(content, "type", None) == "text" else str(content)
    return _parse_json(text)


def _parse_json(text: str) -> dict[str, Any]:
    stripped = text.strip()
    if stripped.startswith("```"):
        lines = stripped.splitlines()
        stripped = "\n".join(lines[1:-1]).strip()
    try:
        value = json.loads(stripped)
    except json.JSONDecodeError:
        start, end = stripped.find("{"), stripped.rfind("}")
        if start < 0 or end <= start:
            raise ValueError("sampling response did not contain JSON") from None
        value = json.loads(stripped[start : end + 1])
    if not isinstance(value, dict):
        raise ValueError("sampling response must be a JSON object")
    return value
