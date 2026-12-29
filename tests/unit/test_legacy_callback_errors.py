"""Legacy callback teaching errors and normal data keep their existing shape."""

from __future__ import annotations

import json

import pytest

from vmware_harden.mcp import stig, tools
from vmware_harden.mcp_server.server import build_server

CALLS = [
    ("list_baselines", {}),
    ("list_violations", {}),
    ("get_remediation", {"violation_id": "v"}),
    ("list_drift_events", {}),
    ("get_baseline_rules", {"baseline_id": "fixture"}),
    ("scan_target", {"target": "lab"}),
    ("list_stig_controls", {}),
    ("describe_stig_content_sync", {}),
]


@pytest.mark.parametrize(("name", "arguments"), CALLS)
@pytest.mark.parametrize("success", [True, False])
def test_other_callback_results_keep_their_existing_contract(monkeypatch, name, arguments, success):
    value = {"detail": "Error fixture benign", "data": [1, 2]}

    def backend(*args, **kwargs):
        if success:
            return value
        raise RuntimeError("Authorization: Bearer controlled-backend-secret")

    module = stig if name in {"list_stig_controls", "describe_stig_content_sync"} else tools
    monkeypatch.setattr(module, name, backend)
    callback = build_server()._tool_manager.get_tool(name).fn
    result = callback(**arguments)
    if success:
        assert result is value
    else:
        assert result["error"] and result["hint"]
        assert "controlled-backend-secret" not in json.dumps(result)
        assert "Traceback" not in json.dumps(result)
