"""Selected historical evidence is distinct from current security or complete coverage."""

import hashlib
import json
from datetime import datetime, timezone

import duckdb
import pytest

from vmware_harden.security_report import SecurityReportError, report_from_file
from vmware_harden.store.twin import Twin

NOW = datetime(2026, 12, 28, 12, tzinfo=timezone.utc)
IDS = ["lab::good", "lab::bad", "lab::gap"]


@pytest.fixture
def database(tmp_path):
    path = tmp_path / "history.duckdb"
    twin = Twin(path)
    twin.conn.execute(
        "INSERT INTO snapshots(id,target,scan_started_at,scan_finished_at,status,time_basis) "
        "VALUES ('s','lab','2026-12-28 10:00','2026-12-28 10:01','completed','utc_naive')"
    )
    for node in IDS:
        state = {"ssh_enabled": node.endswith("bad")}
        twin.conn.execute(
            "INSERT INTO nodes(id,type,target,name,attrs) VALUES (?,?,?,?,?)",
            [node, "host", "lab", "display-" + node, json.dumps(state)],
        )
        twin.write_node_state("s", node, state)
    twin.record_collection("s", ["host"], [], {"host": 3})
    comparison = {"fact_kind": "baseline", "rule_fingerprint": "a" * 64, "judged_node_ids": IDS[:2]}
    twin.conn.execute(
        "INSERT INTO rule_outcome(id,snapshot_id,baseline_id,rule_id,outcome,"
        "nodes_in_scope,nodes_undetermined,comparison_evidence) VALUES (?,?,?,?,?,?,?,?)",
        ["r", "s", "base", "ssh", "evaluated", 3, 1, json.dumps(comparison)],
    )
    twin.conn.execute(
        "INSERT INTO rule_node_gap(id,snapshot_id,baseline_id,rule_id,node_id,missing_attributes) "
        "VALUES (?,?,?,?,?,?)",
        ["g", "s", "base", "ssh", IDS[2], "ssh_enabled"],
    )
    twin.conn.execute(
        "INSERT INTO violation(id,snapshot_id,baseline_id,rule_id,node_id,severity,evidence) "
        "VALUES (?,?,?,?,?,?,?)",
        [
            "v",
            "s",
            "base",
            "ssh",
            IDS[1],
            "high",
            '{"title":"SSH open","password":"PRIVATE-EVIDENCE-SENTINEL"}',
        ],
    )
    twin.close()
    return path


def change(path, query, args=None):
    conn = duckdb.connect(str(path))
    try:
        conn.execute(query, args or [])
    finally:
        conn.close()


def read(path, **kwargs):
    return report_from_file(path, "s", target="lab", asset_ids=IDS, evaluated_at=NOW, **kwargs)


def test_measured_pass_failure_and_missing_data_are_separate(database):
    value = read(database)
    assert value["schema_version"] == 1
    assert value["scope"] == "historical_selected_snapshot"
    assert value["current_effective"] == "unknown"
    assert [a["baseline_status"] for a in value["assets"]] == ["pass", "fail", "unknown"]
    assert value["selected_coverage"]["requested_assets"] == 3
    assert value["selected_coverage"]["counts"] == {
        "pass": 1,
        "fail": 1,
        "unknown": 1,
        "not_applicable": 0,
    }
    assert value["snapshot_coverage"]["scope"] == "whole_snapshot_not_selected_inventory"
    assert value["snapshot_coverage"]["data"]["node_checks_undetermined"] == 1
    assert "PRIVATE-EVIDENCE-SENTINEL" not in json.dumps(value)
    assert all(a["identity"]["cross_run_status"] == "unknown" for a in value["assets"])
    assert all(a["facts"]["patch"]["status"] == "unknown" for a in value["assets"])


def test_snapshot_target_mismatch_refuses_without_other_target_data(database):
    with pytest.raises(SecurityReportError):
        report_from_file(database, "s", target="other", asset_ids=IDS, evaluated_at=NOW)


def test_read_only_does_not_migrate_or_create_database(database, tmp_path):
    change(database, "DROP TABLE rule_outcome")
    before = hashlib.sha256(database.read_bytes()).hexdigest()
    value = read(database)
    assert value["snapshot_coverage"]["rule_denominator"] is None
    assert all(a["baseline_status"] == "unknown" for a in value["assets"])
    assert hashlib.sha256(database.read_bytes()).hexdigest() == before
    missing = tmp_path / "missing.duckdb"
    with pytest.raises(SecurityReportError):
        read(missing)
    assert not missing.exists()


@pytest.mark.parametrize("mode", ["time", "fingerprint", "judged", "collection", "hash"])
def test_missing_proof_never_becomes_a_pass(database, mode):
    if mode == "time":
        change(database, "UPDATE snapshots SET time_basis=NULL")
    if mode in {"fingerprint", "judged"}:
        meta = {"fact_kind": "baseline", "rule_fingerprint": "a" * 64, "judged_node_ids": IDS[:2]}
        meta.pop("rule_fingerprint" if mode == "fingerprint" else "judged_node_ids")
        change(database, "UPDATE rule_outcome SET comparison_evidence=?", [json.dumps(meta)])
    if mode == "collection":
        change(
            database,
            "UPDATE snapshots SET failed_collectors=?",
            [
                json.dumps(
                    [
                        {
                            "node_types": ["host"],
                            "reason": "permission denied password=PRIVATE-COLLECTOR-SENTINEL",
                        }
                    ]
                )
            ],
        )
    if mode == "hash":
        change(database, "UPDATE node_state SET state_hash='wrong'")
    value = read(database)
    assert value["assets"][0]["baseline_status"] == "unknown"
    assert "PRIVATE-COLLECTOR-SENTINEL" not in json.dumps(value)


def test_foreign_node_binding_is_not_used(database):
    change(database, "UPDATE nodes SET target=? WHERE id=?", ["other", IDS[0]])
    value = read(database)
    assert value["assets"][0]["baseline_status"] == "unknown"
    assert value["assets"][0]["observed"] is False


def test_absent_requested_asset_is_unobserved_not_deleted(database):
    value = report_from_file(
        database, "s", target="lab", asset_ids=["lab::absent"], evaluated_at=NOW
    )
    assert value["assets"][0]["baseline_status"] == "unknown"
    assert value["assets"][0]["observed"] is False
    assert value["selected_coverage"]["counts"]["unknown"] == 1


def test_selected_node_gap_keeps_its_missing_field_locator(database):
    value = read(database)
    check = value["assets"][2]["checks"][0]
    assert check["node_gap"]["missing_attributes"] == "ssh_enabled"
    assert check["reason_code"] == "node_data_gap"


def test_duplicate_rule_outcomes_are_ambiguous_not_a_second_pass(database):
    change(
        database,
        "INSERT INTO rule_outcome SELECT "
        "id||'-duplicate',snapshot_id,baseline_id,rule_id,outcome,reason,evaluated_at,comparison_evidence,nodes_in_scope,nodes_undetermined"
        " FROM rule_outcome",
    )
    assert read(database)["assets"][0]["baseline_status"] == "unknown"


@pytest.mark.parametrize("at", ["", False, "2026-12-28T12:00:00"])
def test_evaluation_time_requires_an_explicit_aware_value(database, at):
    with pytest.raises(SecurityReportError):
        report_from_file(database, "s", target="lab", asset_ids=IDS, evaluated_at=at)


def test_nonfinite_freshness_is_not_treated_as_fresh(database):
    with pytest.raises(SecurityReportError):
        read(database, max_age_hours=float("nan"))


def source_for(path, *, snapshot="s", node=IDS[2], when="2026-12-28T10:00:30Z", na=True):
    conn = duckdb.connect(str(path), read_only=True)
    try:
        digest = conn.execute(
            "SELECT state_hash FROM node_state WHERE snapshot_id=? AND node_id=?", [snapshot, node]
        ).fetchone()[0]
    finally:
        conn.close()
    return {
        "schema_version": 1,
        "kind": "security_report_evidence",
        "source_id": "synthetic.rep-fixture",
        "target": "lab",
        "snapshot_id": snapshot,
        "observed_at_utc": when,
        "assets": [
            {
                "asset_id": node,
                "state_hash": digest,
                "identity": {
                    "vcenter_instance_uuid": "11111111-1111-4111-8111-111111111111",
                    "entity_type": "HostSystem",
                    "entity_id": "host-42",
                },
                "not_applicable_rules": [
                    {
                        "baseline_id": "base",
                        "rule_id": "ssh",
                        "rule_fingerprint": "a" * 64,
                        "basis": "object_kind_outside_rule_applicability",
                        "evidence_ref": "fixture:na-1",
                    }
                ]
                if na
                else [],
            }
        ],
    }


def test_explicit_bound_na_is_scoped_historical_and_keeps_original_outcome(database):
    value = read(database, source_reports=[source_for(database)])
    asset = value["assets"][2]
    assert asset["baseline_status"] == "not_applicable"
    assert asset["checks"][0]["original_outcome"] == "evaluated"
    assert asset["checks"][0]["status_scope"] == "provided_unverified_historical"
    assert value["current_effective"] == "unknown"
    assert value["selected_coverage"]["counts"]["not_applicable"] == 1


@pytest.mark.parametrize(
    "fault", ["target", "asset", "state", "fingerprint", "time", "flag", "missing", "no-target"]
)
def test_na_claim_without_exact_record_binding_does_not_fill_missing_data(database, fault):
    source = source_for(database)
    if fault == "target":
        source["target"] = "other"
    if fault == "asset":
        source["assets"][0]["asset_id"] = "lab::unselected"
    if fault == "state":
        source["assets"][0]["state_hash"] = "c" * 64
    if fault == "fingerprint":
        source["assets"][0]["not_applicable_rules"][0]["rule_fingerprint"] = "b" * 64
    if fault == "time":
        source["observed_at_utc"] = "2026-12-29T10:00:30Z"
    if fault == "flag":
        source["verified"] = True
    if fault == "missing":
        source["assets"][0]["not_applicable_rules"][0].pop("evidence_ref")
    if fault == "no-target":
        change(database, "DELETE FROM node_state WHERE node_id=?", [IDS[2]])
    value = read(database, source_reports=[source])
    assert value["assets"][2]["baseline_status"] == "unknown"
    assert value["selected_coverage"]["counts"]["not_applicable"] == 0


def test_na_conflict_retains_recorded_finding_and_does_not_declare_na(database):
    value = read(database, source_reports=[source_for(database, node=IDS[1])])
    check = value["assets"][1]["checks"][0]
    assert check["status"] == "unknown" and check["original_projection_status"] == "fail"
    assert check["findings"]


def before_snapshot(path):
    conn = duckdb.connect(str(path))
    try:
        conn.execute(
            "INSERT INTO snapshots SELECT 'before',target,TIMESTAMP '2026-12-28 "
            "09:00',TIMESTAMP '2026-12-28 "
            "09:01',status,time_basis,covered_types,failed_collectors,collected_counts,diff_scope"
            " FROM snapshots WHERE id='s'"
        )
        conn.execute(
            "INSERT INTO node_state SELECT 'before',node_id,state_hash,state_json FROM "
            "node_state WHERE snapshot_id='s'"
        )
        conn.execute(
            "INSERT INTO rule_outcome SELECT "
            "id||'-before','before',baseline_id,rule_id,outcome,reason,evaluated_at,comparison_evidence,nodes_in_scope,nodes_undetermined"
            " FROM rule_outcome WHERE snapshot_id='s'"
        )
        state = json.dumps({"ssh_enabled": True}, sort_keys=True)
        conn.execute(
            "UPDATE node_state SET state_json=?,state_hash=? "
            "WHERE snapshot_id='before' AND node_id=?",
            [state, hashlib.sha256(state.encode()).hexdigest(), IDS[0]],
        )
        conn.execute(
            "INSERT INTO "
            "violation(id,snapshot_id,baseline_id,rule_id,node_id,severity,evidence) "
            "VALUES ('old','before','base','ssh',?,'high','{}')",
            [IDS[0]],
        )
    finally:
        conn.close()


def test_cross_snapshot_claims_are_conditional_on_provided_identity_and_records(database):
    before_snapshot(database)
    sources = [
        source_for(database, snapshot="before", node=IDS[0], when="2026-12-28T09:00:30Z", na=False),
        source_for(database, node=IDS[0], na=False),
    ]
    value = read(database, before_snapshot_id="before", source_reports=sources)
    comparison = value["comparison"]
    original = next(r for r in comparison["original_care"]["changes"] if r["node_id"] == IDS[0])
    projected = next(r for r in comparison["changes"] if r["node_id"] == IDS[0])
    assert original["change"] == "resolved"
    assert projected["change"] == "resolved_in_provided_history"
    assert projected["scope"] == "provided_unverified_historical"
    assert comparison["current_effective"] == "unknown"


@pytest.mark.parametrize("fault", ["identity", "fingerprint", "time", "source", "asset"])
def test_incompatible_cross_snapshot_evidence_stays_unknown(database, fault):
    before_snapshot(database)
    sources = [
        source_for(database, snapshot="before", node=IDS[0], when="2026-12-28T09:00:30Z", na=False),
        source_for(database, node=IDS[0], na=False),
    ]
    if fault == "identity":
        sources[1]["assets"][0]["identity"]["vcenter_instance_uuid"] = (
            "22222222-2222-4222-8222-222222222222"
        )
    if fault == "fingerprint":
        change(
            database,
            "UPDATE rule_outcome SET comparison_evidence=? WHERE snapshot_id=?",
            [
                json.dumps(
                    {
                        "fact_kind": "baseline",
                        "rule_fingerprint": "b" * 64,
                        "judged_node_ids": IDS[:2],
                    }
                ),
                "s",
            ],
        )
    if fault == "time":
        change(database, "UPDATE snapshots SET time_basis=NULL WHERE id='before'")
    if fault == "source":
        sources = sources[:1]
    if fault == "asset":
        change(database, "DELETE FROM node_state WHERE snapshot_id='s' AND node_id=?", [IDS[0]])
    value = read(database, before_snapshot_id="before", source_reports=sources)
    projected = next(r for r in value["comparison"]["changes"] if r["node_id"] == IDS[0])
    assert projected["change"] == "unknown"
    assert value["comparison"]["current_effective"] == "unknown"


def test_mutable_latest_cache_cannot_change_selected_historical_measurement(database):
    change(
        database,
        "UPDATE nodes SET attrs=?",
        [json.dumps({"measured": False, "unmeasured_reason": "PRIVATE-CACHE-SENTINEL"})],
    )
    value = read(database)
    assert value["assets"][0]["baseline_status"] == "pass"
    assert value["snapshot_coverage"]["data"]["unmeasured_nodes"] is None
    assert "PRIVATE-CACHE-SENTINEL" not in json.dumps(value)


def test_malformed_historical_measurement_cannot_be_a_pass(database):
    state = {"ssh_enabled": False, "measured": "unknown"}
    text = json.dumps(state, sort_keys=True)
    change(
        database,
        "UPDATE node_state SET state_json=?,state_hash=? WHERE node_id=?",
        [text, hashlib.sha256(text.encode()).hexdigest(), IDS[0]],
    )
    value = read(database)
    assert value["assets"][0]["baseline_status"] == "unknown"
    assert value["assets"][0]["reasons"] == ["asset_measurement_marker_invalid"]


def test_context_flags_cannot_supply_mitigation_patch_or_current_authority(database):
    value = read(
        database,
        context_evidence=[
            {
                "schema_version": 1,
                "kind": "deployment_security_report",
                "report_id": "11111111-1111-4111-8111-111111111111",
                "generated_at_utc": "2026-12-28T10:00:30Z",
                "report_status": "pass",
                "current_effective": "pass",
                "verified": True,
                "checks": [{"id": "patch", "status": "pass"}],
            }
        ],
    )
    assert value["context_reports"][0]["status"] == "provided"
    assert value["context_reports"][0]["current_effective"] == "unknown"
    for asset in value["assets"]:
        assert asset["facts"]["mitigation"]["status"] == "unknown"
        assert asset["facts"]["patch"]["status"] == "unknown"


def test_ambiguous_legacy_display_ids_never_acquire_selected_identity(database, monkeypatch):
    from vmware_policy import sanitize

    from vmware_harden import care_report

    prefix = "x" * 1000
    requested = [prefix + "a", prefix + "b"]
    short = sanitize(requested[0])
    assert short == sanitize(requested[1])

    def legacy(*args, **kwargs):
        return {
            "changes": [
                {"node_id": short, "baseline_id": "base", "rule_id": "ssh", "change": "resolved"}
            ]
        }

    monkeypatch.setattr(care_report, "care_report", legacy)
    before_snapshot(database)
    value = report_from_file(
        database,
        "s",
        target="lab",
        asset_ids=requested,
        evaluated_at=NOW,
        before_snapshot_id="before",
    )
    row = value["comparison"]["changes"][0]
    assert row["node_identity"] is None
    assert row["change"] == "unknown"
    assert row["correlation_reason"] == "legacy_display_identity_ambiguous_or_missing"


def test_cli_security_json_text_and_failure_are_read_only(database):
    from typer.testing import CliRunner

    from vmware_harden.cli.report import app

    arguments = [
        "security",
        "--db",
        str(database),
        "--snapshot",
        "s",
        "--target",
        "lab",
        "--asset-id",
        IDS[0],
        "--evaluated-at",
        NOW.isoformat(),
    ]
    before = hashlib.sha256(database.read_bytes()).hexdigest()
    result = CliRunner().invoke(app, arguments + ["--format", "json"])
    assert result.exit_code == 0, result.output
    expected = json.loads(result.stdout)
    text = CliRunner().invoke(app, arguments + ["--format", "text"])
    assert text.exit_code == 0, text.output
    human = json.loads(text.stdout.split("\n", 1)[1])
    expected.pop("report_id")
    human.pop("report_id")
    assert expected == human
    denied = CliRunner().invoke(app, arguments + ["--target", "other"])
    assert denied.exit_code == 2 and "Traceback" not in denied.output
    assert hashlib.sha256(database.read_bytes()).hexdigest() == before


def test_mcp_security_has_closed_readonly_schema_and_real_wrapper(database):
    import asyncio

    from vmware_harden.mcp_server.server import build_server

    server = build_server(database)
    listed = {t.name: t for t in asyncio.run(server.list_tools())}
    schema = listed["get_security_posture_report"]
    assert schema.annotations.readOnlyHint and not schema.annotations.openWorldHint
    assert "path" not in schema.inputSchema["properties"]
    for prop in schema.inputSchema["properties"].values():
        assert prop.get("description")
    tool = server._tool_manager.get_tool("get_security_posture_report").fn
    before = hashlib.sha256(database.read_bytes()).hexdigest()
    value = tool(snapshot_id="s", target="lab", asset_ids=IDS, evaluated_at=NOW.isoformat())
    assert value["selected_coverage"]["counts"] == read(database)["selected_coverage"]["counts"]
    error = tool(snapshot_id="s", target="other", asset_ids=IDS)
    assert "error" in error
    assert hashlib.sha256(database.read_bytes()).hexdigest() == before


def test_historical_advisory_is_separate_from_baseline_patch_and_mitigation(database):
    meta = {"fact_kind": "exposure", "rule_fingerprint": "a" * 64, "judged_node_ids": IDS[:2]}
    change(database, "UPDATE rule_outcome SET comparison_evidence=?", [json.dumps(meta)])
    evidence = {
        "status": "affected",
        "catalog_as_of": "2026-12-01",
        "fixed_in": "9.0.1",
        "verified": True,
        "patch": {"status": "running_fixed"},
        "password": "PRIVATE-ADVISORY-SENTINEL",
    }
    change(database, "UPDATE violation SET evidence=?", [json.dumps(evidence)])
    value = read(database)
    asset = value["assets"][1]
    assert asset["historical_advisory_records"][0]["recorded_status"] == "affected"
    assert asset["historical_advisory_records"][0]["scope"] == "historical_violation_record"
    assert all(fact["status"] == "unknown" for fact in asset["facts"].values())
    assert asset["baseline_status"] == "unknown"
    assert "PRIVATE-ADVISORY-SENTINEL" not in json.dumps(value)
    assert value["assets"][0]["advisory_nonaffected_subtype"] == "unknown"


def test_failed_collection_metadata_requires_explicit_type_scope(database):
    change(
        database,
        "UPDATE snapshots SET failed_collectors=?",
        [
            json.dumps(
                [{"collector": "test", "node_types": None, "password": "PRIVATE-FAILED-SENTINEL"}]
            )
        ],
    )
    value = read(database)
    assert all(a["baseline_status"] == "unknown" for a in value["assets"])
    assert "PRIVATE-FAILED-SENTINEL" not in json.dumps(value)


def test_real_policy_denial_precedes_database_read_and_audits_once(database, tmp_path, monkeypatch):
    import sqlite3

    from vmware_policy import audit, policy

    from vmware_harden import security_report as reporting
    from vmware_harden.mcp_server.server import build_server

    rules = tmp_path / "rules.yaml"
    rules.write_text(
        "deny:\n  - name: report-stop\n    operations: [get_security_posture_report]\n"
        "    environments: [local]\n    reason: dedicated local report refusal\n"
    , encoding="utf-8")
    monkeypatch.setattr(policy, "_engine", policy.PolicyEngine(rules))
    audit_path = tmp_path / "audit.db"
    monkeypatch.setattr(audit, "_DEFAULT_DB", audit_path)
    monkeypatch.setattr(audit, "_engine", None)
    monkeypatch.delenv("VMWARE_POLICY_DISABLED", raising=False)

    def forbidden(*args, **kwargs):
        pytest.fail("Policy denial reached the database")

    monkeypatch.setattr(reporting, "report_from_file", forbidden)
    server = build_server(database)
    import asyncio

    from mcp import types
    from vmware_policy import serve

    serve.configure(server, serve.ServeOptions(skill="harden"))
    request = types.CallToolRequest(
        method="tools/call",
        params=types.CallToolRequestParams(
            name="get_security_posture_report",
            arguments={
                "snapshot_id": "s",
                "target": "lab",
                "asset_ids": IDS,
                "context_evidence": [{"password": "PRIVATE-AUDIT-SENTINEL"}],
            },
        ),
    )
    frame = asyncio.run(server._mcp_server.request_handlers[types.CallToolRequest](request)).root
    assert frame.isError is True
    value = frame.structuredContent["vmware_error"]
    assert "Policy denied" in value["error"]
    assert "PRIVATE-AUDIT-SENTINEL" not in frame.model_dump_json()
    conn = sqlite3.connect(audit_path)
    try:
        rows = conn.execute("SELECT tool,status,params,result,surface FROM audit_log").fetchall()
    finally:
        conn.close()
    assert len(rows) == 1 and rows[0][0:2] == ("get_security_posture_report", "denied")
    assert json.loads(rows[0][2])["target"] == "lab"
    assert json.loads(rows[0][3]) == {
        "error": "dedicated local report refusal",
        "rule": "report-stop",
    }
    assert "PRIVATE-AUDIT-SENTINEL" not in json.dumps(rows)


def test_nonobject_captured_state_is_unknown_without_raw_body(database):
    raw = '[{"password":"PRIVATE-STATE-SENTINEL"}]'
    change(
        database,
        "UPDATE node_state SET state_json=?,state_hash=? WHERE node_id=?",
        [raw, hashlib.sha256(raw.encode()).hexdigest(), IDS[0]],
    )
    value = read(database)
    assert value["assets"][0]["baseline_status"] == "unknown"
    assert "PRIVATE-STATE-SENTINEL" not in json.dumps(value)


def test_zero_rule_scope_is_not_a_judged_asset(database):
    change(database, "UPDATE rule_outcome SET nodes_in_scope=0")
    value = read(database)
    assert value["assets"][0]["baseline_status"] == "unknown"


@pytest.mark.parametrize("kind", ["host", "vm"])
def test_provided_identity_rejects_known_collector_type_conflict(database, kind):
    before_snapshot(database)
    if kind == "vm":
        change(database, "UPDATE nodes SET type='vm'")
        change(database, "UPDATE snapshots SET covered_types='[\"vm\"]'")
    sources = [
        source_for(database, snapshot="before", node=IDS[0], when="2026-12-28T09:00:30Z", na=False),
        source_for(database, node=IDS[0], na=False),
    ]
    for source in sources:
        identity = source["assets"][0]["identity"]
        if kind == "host":
            identity.update(
                entity_type="VirtualMachine",
                entity_id="vm-42",
                vm_instance_uuid="33333333-3333-4333-8333-333333333333",
            )
    value = read(database, before_snapshot_id="before", source_reports=sources)
    assert all(s["status"] == "unknown" for s in value["source_inputs"])
    row = next(r for r in value["comparison"]["changes"] if r["node_id"] == IDS[0])
    assert row["change"] == "unknown"


@pytest.mark.parametrize("same_instance", [True, False])
def test_vm_comparison_needs_same_supplied_instance_uuid(database, same_instance):
    before_snapshot(database)
    change(database, "UPDATE nodes SET type='vm'")
    change(database, "UPDATE snapshots SET covered_types='[\"vm\"]'")
    sources = [
        source_for(database, snapshot="before", node=IDS[0], when="2026-12-28T09:00:30Z", na=False),
        source_for(database, node=IDS[0], na=False),
    ]
    for index, source in enumerate(sources):
        source["assets"][0]["identity"].update(
            entity_type="VirtualMachine",
            entity_id="vm-42",
            vm_instance_uuid=(
                "33333333-3333-4333-8333-333333333333"
                if same_instance or index == 0
                else "44444444-4444-4444-8444-444444444444"
            ),
        )
    value = read(database, before_snapshot_id="before", source_reports=sources)
    row = next(r for r in value["comparison"]["changes"] if r["node_id"] == IDS[0])
    assert row["change"] == ("resolved_in_provided_history" if same_instance else "unknown")


def test_target_limited_role_uses_explicit_report_scope_without_connection_profile(
    database, monkeypatch
):
    import vmware_aiops.config as config
    from vmware_policy import roles, serve

    from vmware_harden import policy_roles
    from vmware_harden import security_report as reporting
    from vmware_harden.mcp_server.server import build_server

    def no_profile():
        raise FileNotFoundError("synthetic missing connection profile")

    monkeypatch.setattr(config, "load_config", no_profile)
    parsed, errors = roles.parse_roles("""roles:
 report-reader:
  approve: none
  skills:
   harden: {tools: read, allow_write: [], allow_escape: [], targets: [lab]}
""")
    assert not errors
    monkeypatch.setattr(
        roles,
        "check_call",
        lambda skill, tool, params: roles.decide(parsed["report-reader"], skill, tool, params),
    )
    server = build_server(database)
    serve._record_registry(server, "harden")
    fn = server._tool_manager.get_tool("get_security_posture_report").fn
    value = fn(snapshot_id="s", target="lab", asset_ids=IDS, evaluated_at=NOW.isoformat())
    assert value["selected_coverage"]["requested_assets"] == 3

    def no_database(*args, **kwargs):
        pytest.fail("wrong role target opened DB")

    monkeypatch.setattr(reporting, "report_from_file", no_database)
    from mcp.server.fastmcp.exceptions import ToolError

    with pytest.raises(ToolError, match="Policy denied"):
        fn(snapshot_id="s", target="other", asset_ids=IDS)
    # Ordinary scan/default resolution keeps the connection-profile requirement.
    for target in ["lab", None]:
        with pytest.raises(FileNotFoundError):
            policy_roles._target_name(target)


_EXTREME_TIMES = ["0001-01-01T00:00:00+01:00", "9999-12-31T23:59:59-01:00"]


@pytest.mark.parametrize("stamp", _EXTREME_TIMES)
@pytest.mark.parametrize("lane", ["evaluation", "source", "context"])
@pytest.mark.parametrize("format", ["json", "text"])
def test_cli_extreme_utc_times_keep_fixed_error_or_unknown(database, tmp_path, stamp, lane, format):
    from typer.testing import CliRunner

    from vmware_harden.cli.report import app

    args = ["security", "--db", str(database), "--snapshot", "s", "--target", "lab",
            "--asset-id", IDS[0], "--format", format]
    if lane == "evaluation":
        args += ["--evaluated-at", stamp]
    else:
        args += ["--evaluated-at", NOW.isoformat()]
        payload = source_for(database) if lane == "source" else {
            "schema_version": 1, "kind": "deployment_security_report",
            "report_id": "11111111-1111-4111-8111-111111111111", "checks": [],
        }
        payload["observed_at_utc" if lane == "source" else "generated_at_utc"] = stamp
        path = tmp_path / "evidence.json"
        path.write_text(json.dumps([payload]), encoding="utf-8")
        args += ["--sources" if lane == "source" else "--context", str(path)]
    before = hashlib.sha256(database.read_bytes()).hexdigest()
    result = CliRunner().invoke(app, args)
    assert result.exit_code == (2 if lane == "evaluation" else 0), result.exception
    assert "Traceback" not in result.output and "OverflowError" not in result.output
    if lane == "evaluation":
        assert "Cannot report security" in result.output
    else:
        value = json.loads(result.stdout.split("\n", 1)[1] if format == "text" else result.stdout)
        assert value["selected_coverage"]["requested_assets"] == 1
        assert value["current_effective"] == "unknown"
        diagnostic = json.dumps(value)
        assert "invalid" in diagnostic or "source_time_requires_timezone" in diagnostic
    assert hashlib.sha256(database.read_bytes()).hexdigest() == before


@pytest.mark.parametrize("field", ["sources", "context"])
@pytest.mark.parametrize("replace_after_stat", [False, True])
def test_cli_evidence_fifo_is_refused_before_read(database, tmp_path, field, replace_after_stat):
    import os
    import subprocess
    import sys

    if not hasattr(os, "mkfifo"):
        pytest.skip("Host has no FIFO support")
    path = tmp_path / "evidence.json"
    if replace_after_stat:
        path.write_text("[]", encoding="utf-8")
    else:
        os.mkfifo(path)
    script = '''
import os, sys
from pathlib import Path
from vmware_harden.cli.report import app
if sys.argv[1] == 'race':
    original = os.open
    selected = Path(sys.argv[2])
    def replace(path, flags, *args, **kwargs):
        if Path(path) == selected:
            selected.unlink()
            os.mkfifo(selected)
        return original(path, flags, *args, **kwargs)
    os.open = replace
sys.argv = ['report', 'security', '--db', sys.argv[3], '--snapshot', 's',
            '--target', 'lab', '--asset-id', 'lab::good', '--' + sys.argv[4], sys.argv[2]]
app()
'''
    before = hashlib.sha256(database.read_bytes()).hexdigest()
    run = subprocess.run(
        [sys.executable, "-c", script, "race" if replace_after_stat else "fifo",
         str(path), str(database), field], capture_output=True, text=True, timeout=8,
    )
    assert run.returncode == 2, (run.stdout, run.stderr)
    assert "Cannot report security" in run.stderr
    assert "Traceback" not in run.stderr
    assert hashlib.sha256(database.read_bytes()).hexdigest() == before


@pytest.mark.parametrize("field", ["sources", "context"])
@pytest.mark.parametrize(
    "body", ["[]", '[{"same":1,"same":2}]', "[" + " " * (1024 * 1024) + "]"],
    ids=["ordinary", "duplicate", "oversized"],
)
def test_cli_evidence_regular_file_contract(database, tmp_path, field, body):
    from typer.testing import CliRunner

    from vmware_harden.cli.report import app

    path = tmp_path / "evidence.json"
    path.write_text(body, encoding="utf-8")
    before = hashlib.sha256(database.read_bytes()).hexdigest()
    result = CliRunner().invoke(app, [
        "security", "--db", str(database), "--snapshot", "s", "--target", "lab",
        "--asset-id", IDS[0], "--" + field, str(path), "--evaluated-at", NOW.isoformat(),
    ])
    assert result.exit_code == (0 if body == "[]" else 2)
    assert "Traceback" not in result.output
    assert path.read_text(encoding="utf-8") == body
    assert hashlib.sha256(database.read_bytes()).hexdigest() == before


@pytest.mark.parametrize("stamp", _EXTREME_TIMES)
def test_sdk_time_boundaries_preserve_failure_frames_audit_and_database(database, tmp_path, stamp):
    import asyncio
    import os
    import sqlite3
    import sys

    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    home, ops = tmp_path / "home", tmp_path / "ops"
    home.mkdir()
    ops.mkdir()
    (ops / "rules.yaml").write_text("deny: []\n", encoding="utf-8")
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("VMWARE_", "VCENTER_", "OPS_", "PYTHONPATH"))
           and k != "PYTHONHOME"}
    env.update(HOME=str(home), USERPROFILE=str(home), OPS_HOME=str(ops),
               VMWARE_HARDEN_DB=str(database))
    source = source_for(database)
    source["observed_at_utc"] = stamp
    context = {"schema_version": 1, "kind": "deployment_security_report",
               "report_id": "11111111-1111-4111-8111-111111111111",
               "generated_at_utc": stamp, "checks": []}
    common = {"snapshot_id": "s", "target": "lab", "asset_ids": [IDS[0]],
              "evaluated_at": NOW.isoformat()}
    cases = [common, {**common, "evaluated_at": stamp},
             {**common, "source_reports": [source]}, {**common, "context_evidence": [context]}]
    before = hashlib.sha256(database.read_bytes()).hexdigest()

    async def call():
        frames = []
        with (tmp_path / "stderr.log").open("w", encoding="utf-8") as stderr:
            params = StdioServerParameters(
                command=sys.executable,
                args=["-c", "from vmware_harden.mcp_server.server import main; main()"],
                env=env, cwd=str(tmp_path),
            )
            async with stdio_client(params, errlog=stderr) as (reader, writer):
                async with ClientSession(reader, writer) as session:
                    await session.initialize()
                    for arguments in cases:
                        frames.append(
                            await session.call_tool("get_security_posture_report", arguments)
                        )
        return frames

    frames = asyncio.run(asyncio.wait_for(call(), timeout=60))
    assert [frame.isError for frame in frames] == [False, True, False, False]
    for index, frame in enumerate(frames):
        assert "Traceback" not in frame.model_dump_json()
        assert "OverflowError" not in frame.model_dump_json()
        if index != 1:
            value = frame.structuredContent
            if value is None:
                value = json.loads(frame.content[0].text)
            assert value["current_effective"] == "unknown"
            if index == 2:
                assert value["source_inputs"][0]["status"] == "unknown"
            if index == 3:
                assert value["context_reports"][0]["status"] == "unknown"
    with sqlite3.connect(f"file:{ops / 'audit.db'}?mode=ro", uri=True) as connection:
        rows = connection.execute(
            "SELECT tool,status,surface FROM audit_log ORDER BY id"
        ).fetchall()
    assert rows == [("get_security_posture_report", status, "mcp-stdio")
                    for status in ["ok", "error", "ok", "ok"]]
    assert hashlib.sha256(database.read_bytes()).hexdigest() == before
