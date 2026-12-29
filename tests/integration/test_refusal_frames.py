"""Exercise existing guards and their legacy callbacks through real SDK stdio."""

from __future__ import annotations

import asyncio
import json
import os
import sqlite3
import sys
from pathlib import Path

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

CALLS = {
    "list_baselines": {},
    "list_violations": {},
    "get_remediation": {"violation_id": "v"},
    "list_drift_events": {},
    "get_baseline_rules": {"baseline_id": "fixture"},
    "scan_target": {"target": "lab", "baseline": "Error fixture benign"},
    "list_stig_controls": {},
    "describe_stig_content_sync": {},
}
FIXTURE = Path(__file__).parents[1] / "fixtures" / "harden_refusal_server.py"
SECRET = "controlled-refusal-opaque-sentinel"


@pytest.mark.parametrize("mode", ["policy", "budget", "success"])
def test_legacy_refusals_have_failed_frames_with_one_real_audit(tmp_path, mode):
    home, ops = tmp_path / "home", tmp_path / "ops"
    home.mkdir()
    ops.mkdir()
    rules = "deny: []\n"
    if mode == "policy":
        rules = (
            "deny:\n - name: controlled-refusal\n   operations: ["
            + ", ".join(CALLS)
            + "]\n   environments: [local]\n   reason: "
            + SECRET
            + "\n"
        )
    (ops / "rules.yaml").write_text(rules, encoding="utf-8")
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("VMWARE_", "VCENTER_", "OPS_", "PYTHONPATH")) and k != "PYTHONHOME"
    }
    env.update(HOME=str(home), USERPROFILE=str(home), OPS_HOME=str(ops), PYTHONNOUSERSITE="1")
    if mode == "budget":
        env["VMWARE_MAX_TOOL_CALLS"] = "0"

    async def call_all():
        frames = []
        with (tmp_path / "stderr.log").open("w", encoding="utf-8") as stderr:
            params = StdioServerParameters(
                command=sys.executable,
                args=[str(FIXTURE), str(tmp_path), mode],
                env=env,
                cwd=str(tmp_path),
            )
            async with stdio_client(params, errlog=stderr) as (reader, writer):
                async with ClientSession(reader, writer) as session:
                    await session.initialize()
                    for name, arguments in CALLS.items():
                        result = await session.call_tool(name, arguments)
                        frames.append(result)
        return frames

    frames = asyncio.run(asyncio.wait_for(call_all(), timeout=60))
    counters = json.loads((tmp_path / "counters.json").read_text(encoding="utf-8"))
    assert counters["network_attempts"] == 0
    with sqlite3.connect(f"file:{ops / 'audit.db'}?mode=ro", uri=True) as connection:
        rows = connection.execute(
            "SELECT tool, status, surface, params FROM audit_log ORDER BY id"
        ).fetchall()
    assert len(rows) == len(CALLS)
    status = {"policy": "denied", "budget": "budget_exceeded", "success": "ok"}[mode]
    for (name, arguments), frame, row in zip(CALLS.items(), frames, rows, strict=True):
        assert row[0:3] == (name, status, "mcp-stdio")
        recorded = json.loads(row[3])
        assert all(recorded[key] == value for key, value in arguments.items())
        assert counters["tool_body_entries"][name] == (1 if mode == "success" else 0)
        serialized = frame.model_dump_json()
        assert SECRET not in serialized
        assert frame.isError is (mode != "success"), (mode, name, serialized)
        if mode == "success":
            assert "Error fixture benign" in serialized
        else:
            assert "inspect" in serialized and "Traceback" not in serialized
