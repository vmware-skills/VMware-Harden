"""Private SDK fixture; real guard/audit, local Twin, no remote requests."""

import atexit
import inspect
import json
import socket
import sys
import threading
from pathlib import Path
from types import SimpleNamespace


def main():
    work = Path(sys.argv[1])
    mode = sys.argv[2]
    counts = {}
    network = []

    def stop_net(*a, **k):
        network.append("socket/DNS")
        raise RuntimeError("fixture prohibits network")

    socket.socket.connect = stop_net
    socket.getaddrinfo = stop_net
    from vmware_harden.mcp import stig, tools

    names = [
        "list_baselines",
        "list_violations",
        "get_remediation",
        "list_drift_events",
        "get_baseline_rules",
        "scan_target",
        "list_stig_controls",
        "describe_stig_content_sync",
    ]
    funcs = {n: inspect.unwrap(getattr(stig if n in names[-2:] else tools, n)) for n in names}
    codes = {f.__code__: n for n, f in funcs.items()}
    counts = {n: 0 for n in names}

    def profile(frame, event, arg):
        if event == "call" and frame.f_code in codes:
            counts[codes[frame.f_code]] += 1

    if mode == "success":
        from vmware_harden.store.twin import Twin

        db = work / "fixture.duckdb"
        t = Twin(db)
        t.conn.execute(
            "INSERT INTO snapshots(id,target,scan_started_at,scan_finished_at,status,time_basis) "
            "VALUES ('s','lab','2026-12-29 06:00','2026-12-29 06:01','completed','utc_naive')"
        )
        t.conn.execute(
            "INSERT INTO nodes(id,type,target,name,attrs) "
            "VALUES ('lab::host','host','lab','Error fixture benign','{}')"
        )
        t.write_node_state("s", "lab::host", {"ssh_enabled": True})
        t.record_collection("s", ["host"], [], {"host": 1})
        t.conn.execute(
            "INSERT INTO violation(id,snapshot_id,baseline_id,rule_id,node_id,severity,evidence) "
            "VALUES ('v','s','fixture','r','lab::host','high',?)",
            [json.dumps({"title": "Error fixture benign"})],
        )
        t.conn.execute(
            "INSERT INTO change_event(id,snapshot_id,node_id,field,"
            "old_value,new_value,detected_at) "
            "VALUES ('d','s','lab::host','Error fixture benign','false','true','2026-12-29 06:00')"
        )
        t.close()
        from vmware_harden.baselines import loader

        rule = SimpleNamespace(
            id="r", title="Error fixture benign", severity="high", category="fixture"
        )
        loader.list_builtins = lambda: ["fixture"]
        loader.load_builtin = lambda n: SimpleNamespace(
            id="fixture",
            name="Error fixture benign",
            version="1",
            applies_to=["host"],
            rules=[rule],
            status=None,
        )
        from vmware_harden.baselines import stig as basestig

        basestig.stig_catalog = lambda: [{"id": "fixture", "title": "Error fixture benign"}]
        basestig.describe_content_sync = lambda: {
            "why_no_api": "Error fixture benign",
            "compliance_api_available": False,
        }
        Twin.get_suggestion = lambda self, vid: SimpleNamespace(
            model_dump=lambda **k: {
                "summary": "Error fixture benign",
                "execution_plan": {"steps": []},
            }
        )
        from vmware_harden.cli import runner

        runner.run_scan = lambda **k: "s"
    else:
        db = work / "missing.duckdb"
    from vmware_policy.serve import run_server

    from vmware_harden.mcp_server.server import build_server

    server = build_server(db)

    def finish():
        sys.setprofile(None)
        threading.setprofile(None)
        (work / "counters.json").write_text(
            json.dumps({"tool_body_entries": counts, "network_attempts": len(network)})
        , encoding="utf-8")

    atexit.register(finish)
    sys.setprofile(profile)
    threading.setprofile(profile)
    try:
        run_server(server, skill="harden", expose="read")
    finally:
        finish()


if __name__ == "__main__":
    main()
