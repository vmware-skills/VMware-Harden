import asyncio
from unittest.mock import patch
import pytest
from vmware_harden.mcp_server import server

@pytest.mark.parametrize("depth", ["summary", "standard", "full"])
def test_public_mcp_posture_depth_reaches_report_projection(depth):
    mcp = server.build_server()
    tools = {t.name: t for t in asyncio.run(mcp.list_tools())}
    assert "depth" in tools["list_violations"].inputSchema["properties"]
    with patch.object(server.t, "list_violations", return_value={"depth": depth}) as report:
        result = mcp._tool_manager.get_tool("list_violations").fn(depth=depth)
    report.assert_called_once_with(None, limit=50, offset=0, depth=depth)
    assert result["depth"] == depth
