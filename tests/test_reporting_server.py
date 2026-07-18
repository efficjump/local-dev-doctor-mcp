import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from mcp.server.fastmcp.exceptions import ToolError

from local_dev_doctor_mcp.server import _parse_json, create_server
from local_dev_doctor_mcp.store import DiagnosisStore


def structured(result: object) -> Any:
    assert isinstance(result, tuple)
    payload = result[1]
    assert isinstance(payload, dict)
    return payload["result"] if set(payload) == {"result"} else payload


async def start(server: Any, project: Path) -> str:
    diagnosis = structured(
        await server.call_tool(
            "start_diagnosis",
            {"name": "Doctor", "objective": "Diagnose setup", "project_root": str(project)},
        )
    )
    return diagnosis["diagnosis_id"]


@pytest.mark.asyncio
async def test_complete_server_workflow(tmp_path: Path, project: Path) -> None:
    store = DiagnosisStore(tmp_path / "server-state")
    server = create_server(store=store)
    diagnosis_id = await start(server, project)
    assert (
        structured(await server.call_tool("list_diagnoses", {}))[0]["diagnosis_id"] == diagnosis_id
    )
    profile = structured(await server.call_tool("discover_profile", {"diagnosis_id": diagnosis_id}))
    preflight = structured(await server.call_tool("run_preflight", {"diagnosis_id": diagnosis_id}))
    candidate = next(
        item for item in profile["candidates"] if item["label"] == "python script doctorcheck"
    )
    plan = structured(
        await server.call_tool(
            "prepare_probe",
            {
                "diagnosis_id": diagnosis_id,
                "candidate_id": candidate["candidate_id"],
                "timeout_seconds": 5,
                "env_names": [],
            },
        )
    )
    assert "token_hash" not in plan
    evidence = structured(
        await server.call_tool(
            "execute_probe",
            {
                "diagnosis_id": diagnosis_id,
                "plan_id": plan["plan_id"],
                "approval_token": plan["approval_token"],
                "approve_long_running": False,
                "approve_workspace_writes": False,
            },
        )
    )
    analysis = structured(
        await server.call_tool(
            "analyze_failures", {"diagnosis_id": diagnosis_id, "use_sampling": False}
        )
    )
    report = structured(
        await server.call_tool("build_runbook_report", {"diagnosis_id": diagnosis_id})
    )
    snapshot = structured(await server.call_tool("get_diagnosis", {"diagnosis_id": diagnosis_id}))
    resource = await server.read_resource(f"local-dev-doctor://diagnosis/{diagnosis_id}")
    assert preflight["check_count"] > 0
    assert evidence["status"] == "pass"
    assert analysis["sampling_status"] == "disabled"
    assert Path(report["report_path"]).is_file()
    assert Path(report["report_path"]).with_suffix(".json").is_file()
    assert snapshot["profile"]["diagnosis_id"] == diagnosis_id
    assert diagnosis_id in resource[0].content


@pytest.mark.asyncio
async def test_profile_is_required(tmp_path: Path, project: Path) -> None:
    server = create_server(store=DiagnosisStore(tmp_path / "required-state"))
    diagnosis_id = await start(server, project)
    with pytest.raises(ToolError, match="discover_profile"):
        await server.call_tool("run_preflight", {"diagnosis_id": diagnosis_id})


@pytest.mark.asyncio
async def test_sampling_analysis_is_evidence_bound(tmp_path: Path, project: Path) -> None:
    store = DiagnosisStore(tmp_path / "sampling-state")
    server = create_server(store=store)
    diagnosis_id = await start(server, project)
    await server.call_tool("discover_profile", {"diagnosis_id": diagnosis_id})
    await server.call_tool("run_preflight", {"diagnosis_id": diagnosis_id})
    check = store.preflight(diagnosis_id)[0]
    candidate = store.profile(diagnosis_id).candidates[0]  # type: ignore[union-attr]
    tool = server._tool_manager.get_tool("analyze_failures")
    assert tool is not None

    class Session:
        async def create_message(self, **_: Any) -> Any:
            return SimpleNamespace(
                content=SimpleNamespace(
                    type="text",
                    text=json.dumps(
                        {
                            "issues": [
                                {
                                    "severity": "medium",
                                    "summary": "Check needs attention",
                                    "hypothesis": "The observed check may block setup.",
                                    "check_ids": [check.check_id],
                                    "evidence_ids": [],
                                    "next_candidate_ids": [candidate.candidate_id],
                                }
                            ]
                        }
                    ),
                )
            )

    result = await tool.run(
        {"diagnosis_id": diagnosis_id, "use_sampling": True},
        context=SimpleNamespace(session=Session()),  # type: ignore[arg-type]
        convert_result=False,
    )
    assert result["sampling_status"] == "completed"
    assert result["sampled_count"] == 1


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ('{"a":1}', {"a": 1}),
        ('```json\n{"b":2}\n```', {"b": 2}),
        ('prefix {"c":3} suffix', {"c": 3}),
    ],
)
def test_parse_json(value: str, expected: dict[str, int]) -> None:
    assert _parse_json(value) == expected


@pytest.mark.parametrize("value", ["[]", "none"])
def test_parse_json_rejects(value: str) -> None:
    with pytest.raises(ValueError):
        _parse_json(value)
