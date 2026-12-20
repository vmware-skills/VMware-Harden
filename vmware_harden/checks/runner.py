"""Compliance check runner.

Iterates baseline rules, executes each rule's check against the Twin,
and persists violations.
"""
import hashlib
import json
import uuid

from vmware_harden.advisories import catalog as advisory_catalog
from vmware_harden.advisories.baseline import covered_node_types, judge_nodes
from vmware_harden.advisories.baseline import evidence as advisory_evidence
from vmware_harden.baselines.model import AdvisoryCheck, Baseline, QueryCheck
from vmware_harden.checks._snapshot_queries import snapshot_queries
from vmware_harden.checks.evaluability import classify
from vmware_harden.checks.nodescope import (
    load_snapshot_nodes,
    missing_attributes,
    scope_for_rule,
    unmeasured_node_ids,
)
from vmware_harden.store.twin import Twin


class CheckRunner:
    """Run a Baseline against a Twin snapshot, producing violations."""

    def __init__(self, twin: Twin):
        self.twin = twin

    def run_baseline(
        self,
        snapshot_id: str,
        baseline: Baseline,
        uncollected: dict[str, str] | None = None,
    ) -> list[dict]:
        """Run all rules; return list of violation dicts; persist to violation table.

        ``uncollected`` maps a node type to why its collector could not run.
        Those rules are recorded undetermined before they execute: their SQL
        would match zero rows, and zero rows here reads as "no violations" —
        compliance asserted for a firewall nobody could reach.
        """
        with snapshot_queries(self.twin, snapshot_id) as query:
            return self._run_baseline(snapshot_id, baseline, uncollected, query=query)

    def _run_baseline(self, snapshot_id, baseline, uncollected, *, query):
        violations: list[dict] = []
        # SQL sees snapshot-scoped nodes before evaluation, including aggregates.
        # Retain identifier filtering as a guard for explicit historical queries.
        snapshot_node_ids: set[str] = {
            r[0]
            for r in self.twin.conn.execute(
                "SELECT node_id FROM node_state WHERE snapshot_id = ?",
                [snapshot_id],
            ).fetchall()
        }
        # Absence-check rules (e.g. "default-deny firewall missing") emit a
        # SYNTHETIC CONSTANT id via `SELECT '<rule-id>' AS id ... WHERE NOT
        # EXISTS(...)`. That literal is never a scanned node, so a plain
        # set-membership filter would drop the most severe estate-wide gaps.
        # Only drop a row when its node_id is a REAL node (exists in the
        # cumulative `nodes` table) belonging to a DIFFERENT snapshot.
        # Synthetic literals are absent from `nodes` and therefore survive.
        #
        # NOTE (growth): this materializes every node id ever scanned into a
        # Python set, so it grows with estate history, not with the current
        # scan. It is intentionally left as-is: correctness of the
        # synthetic-vs-real distinction (and thus the decommission/estate-gap
        # detection) depends on membership against the FULL cumulative `nodes`
        # table. Do not narrow this to the current snapshot without preserving
        # that distinction. If it ever becomes a memory concern, replace the
        # set with a per-candidate `SELECT 1 FROM nodes WHERE id = ?` existence
        # check (indexed PK) rather than dropping the full-table scope.
        real_node_ids: set[str] = {
            r[0] for r in self.twin.conn.execute("SELECT id FROM nodes").fetchall()
        }
        # Node attributes for this snapshot, keyed by node type. Loaded once and
        # shared by every rule's per-node gap analysis below.
        nodes_by_type = load_snapshot_nodes(self.twin, snapshot_id)
        # Nodes whose collector said the record is not a measurement (an ESXi
        # host vCenter cannot reach, whose configuration it answers from cache).
        # A rule must not raise a finding against one of them, in either
        # direction: the stale values are not observations, and their absence is
        # not a configuration. Both mistakes were live at once against a VCF 9.1
        # estate on 2026-08-30 — 8 HIGH violations off cached settings, plus a
        # "no remote syslog" violation for a host whose syslog setting simply
        # was not there to read.
        unmeasured = unmeasured_node_ids(nodes_by_type)
        attrs_by_node = {
            node_id: attrs
            for nodes in nodes_by_type.values()
            for node_id, attrs in nodes
        }
        insert_rows: list[list] = []
        outcome_rows: list[list] = []
        gap_rows: list[list] = []
        comparison = {}
        for rule in baseline.rules:
            if isinstance(rule.check, QueryCheck):
                # Refuse before executing. A rule reading an uncollected key
                # matches zero rows, and zero rows here would be reported as
                # "no violations" — asserting compliance the scan never
                # established. Recorded as undetermined instead.
                verdict = classify(rule)
                missing_collector = (uncollected or {}).get(verdict.node_type)
                if missing_collector:
                    outcome_rows.append(
                        [
                            str(uuid.uuid4()), snapshot_id, baseline.id, rule.id,
                            "undetermined",
                            f"{verdict.node_type} was not collected in this scan "
                            f"({missing_collector}), so this rule was not evaluated",
                            None, None,
                        ]
                    )
                    continue
                if not verdict.evaluable:
                    outcome_rows.append(
                        [
                            str(uuid.uuid4()), snapshot_id, baseline.id, rule.id,
                            "undetermined", verdict.reason or None, None, None,
                        ]
                    )
                    continue
                rows = query(rule.check)
                rule_violating_nodes: set[str] = set()
                for row in rows:
                    node_id = row.get("id") or row.get("node_id")
                    if node_id is None:
                        continue
                    if node_id not in snapshot_node_ids and node_id in real_node_ids:
                        continue
                    # An unmeasured node can still be judged — but only by a
                    # rule every one of whose attributes it actually carries.
                    # "This host is not responding" is a real finding about a
                    # host nobody measured; "this host has no remote syslog" is
                    # not. The distinction is which values the rule read, so it
                    # is drawn from those rather than from the node type.
                    if node_id in unmeasured and missing_attributes(
                        attrs_by_node.get(node_id, {}), set(verdict.attributes)
                    ):
                        continue
                    # Carry rule metadata in evidence so consumers (web
                    # dashboard category chart) don't need a rule lookup.
                    evidence = {**row, "category": rule.category, "title": rule.title}
                    v = {
                        "id": str(uuid.uuid4()),
                        "snapshot_id": snapshot_id,
                        "baseline_id": baseline.id,
                        "rule_id": rule.id,
                        "node_id": node_id,
                        "severity": rule.severity,
                        "evidence": evidence,
                    }
                    violations.append(v)
                    rule_violating_nodes.add(node_id)
                    insert_rows.append(
                        [
                            v["id"], snapshot_id, baseline.id, rule.id,
                            node_id, rule.severity, json.dumps(evidence, default=str),
                        ]
                    )

                # The rule could judge in principle. Now record which nodes it
                # judged in fact — an ACTIVE attribute can still arrive empty on
                # a given host, and there the rule's silence means "unknown",
                # not "compliant".
                scope = scope_for_rule(
                    nodes_by_type.get(verdict.node_type, []),
                    set(verdict.attributes),
                    rule_violating_nodes,
                )
                outcome_rows.append(
                    [
                        str(uuid.uuid4()), snapshot_id, baseline.id, rule.id,
                        "evaluated", None, scope.in_scope, scope.undetermined,
                    ]
                )
                gap_ids = {node_id for node_id, _ in scope.gaps}
                comparison[rule.id] = {
                    "fact_kind": "baseline",
                    "rule_fingerprint": hashlib.sha256(json.dumps(
                        {"rule": rule.model_dump(mode="json"),
                         "baseline_version": baseline.version},
                        sort_keys=True,
                    ).encode("utf-8")).hexdigest(),
                    "judged_node_ids": sorted(
                        node_id for node_id, _ in nodes_by_type.get(verdict.node_type, [])
                        if node_id not in gap_ids
                    ),
                }
                for node_id, missing in scope.gaps:
                    gap_rows.append(
                        [
                            str(uuid.uuid4()), snapshot_id, baseline.id, rule.id,
                            node_id, ", ".join(missing),
                        ]
                    )
            elif isinstance(rule.check, AdvisoryCheck):
                comparison[rule.id] = self._run_advisory(
                    snapshot_id, baseline, rule, nodes_by_type, uncollected or {},
                    violations, insert_rows, outcome_rows, gap_rows,
                )
            # ScriptCheck and any unknown check types are silently skipped
            # (loader gates against ScriptCheck; this is defensive).

        # Persist violations and per-rule outcomes in one transaction +
        # executemany rather than row-by-row (a full baseline can fire hundreds
        # of rules). Both go in the same transaction: a scan that recorded
        # violations but lost its outcome rows would look fully evaluated, which
        # is the failure this whole mechanism exists to prevent.
        if insert_rows or outcome_rows or gap_rows:
            self.twin.conn.execute("BEGIN TRANSACTION")
            try:
                # Outcomes are replaced, not appended. Violations may duplicate
                # on a re-run (pinned MVP behaviour — the list just grows), but
                # coverage is a denominator: a second run of the same baseline
                # against the same snapshot would report "32 of 40 rules could
                # not be evaluated" off a doubled tally, which is a fabricated
                # ratio rather than a longer list. Gaps are a tally on the same
                # footing, so they are replaced too.
                self.twin.conn.execute(
                    "DELETE FROM rule_outcome WHERE snapshot_id = ? AND baseline_id = ?",
                    [snapshot_id, baseline.id],
                )
                self.twin.conn.execute(
                    "DELETE FROM rule_node_gap WHERE snapshot_id = ? AND baseline_id = ?",
                    [snapshot_id, baseline.id],
                )
                if insert_rows:
                    self.twin.conn.executemany(
                        """INSERT INTO violation
                           (id, snapshot_id, baseline_id, rule_id, node_id,
                            severity, evidence)
                           VALUES (?, ?, ?, ?, ?, ?, ?)""",
                        insert_rows,
                    )
                if outcome_rows:
                    self.twin.conn.executemany(
                        """INSERT INTO rule_outcome
                           (id, snapshot_id, baseline_id, rule_id, outcome,
                            reason, nodes_in_scope, nodes_undetermined, comparison_evidence)
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                        [row + [json.dumps(comparison.get(row[3]))] for row in outcome_rows],
                    )
                if gap_rows:
                    self.twin.conn.executemany(
                        """INSERT INTO rule_node_gap
                           (id, snapshot_id, baseline_id, rule_id, node_id,
                            missing_attributes)
                           VALUES (?, ?, ?, ?, ?, ?)""",
                        gap_rows,
                    )
                self.twin.conn.execute("COMMIT")
            except Exception:
                self.twin.conn.execute("ROLLBACK")
                raise
        return violations

    @staticmethod
    def _run_advisory(
        snapshot_id, baseline, rule, nodes_by_type, uncollected,
        violations, insert_rows, outcome_rows, gap_rows,
    ) -> dict | None:
        """Judge collected builds against one catalogued advisory.

        Same tables, same meanings as a query rule: affected → violation,
        unknown → gap (never a pass), and a rule whose node types were not
        collected at all is undetermined.
        """
        adv_id = rule.check.advisory_id
        # One catalog for the whole rule: a refresh written mid-scan must not
        # leave a row judged by one cache version and evidenced by another.
        catalog = advisory_catalog.load_catalog()
        verdicts = judge_nodes(adv_id, nodes_by_type, catalog)
        if not verdicts:
            # Nothing this advisory covers was seen. "Zero affected" off zero
            # components would read as a clean result, so it is undetermined,
            # with the reason a reader can act on.
            failed = sorted(t for t in ("host", "vcenter") if t in uncollected)
            reason = (
                f"{', '.join(failed)} was not collected in this scan "
                f"({uncollected[failed[0]]}), so this advisory was not evaluated"
                if failed
                else "no component this advisory covers was collected in this scan, "
                "so it was not evaluated"
            )
            outcome_rows.append(
                [str(uuid.uuid4()), snapshot_id, baseline.id, rule.id,
                 "undetermined", reason, None, None]
            )
            return
        comparison = {
            "fact_kind": "exposure",
            "rule_fingerprint": hashlib.sha256(json.dumps(
                {"rule": rule.model_dump(mode="json"), "baseline_version": baseline.version,
                 "catalog": catalog.model_dump(mode="json")}, sort_keys=True,
            ).encode("utf-8")).hexdigest(),
            "judged_node_ids": sorted(
                nv.node_id for nv in verdicts if nv.verdict.status != "unknown"
            ),
        }
        unknown = 0
        for nv in verdicts:
            status = nv.verdict.status
            if status == "affected":
                ev = {
                    **advisory_evidence(adv_id, nv, catalog),
                    "category": rule.category,
                    "title": rule.title,
                }
                v = {
                    "id": str(uuid.uuid4()),
                    "snapshot_id": snapshot_id,
                    "baseline_id": baseline.id,
                    "rule_id": rule.id,
                    "node_id": nv.node_id,
                    "severity": rule.severity,
                    "evidence": ev,
                }
                violations.append(v)
                insert_rows.append(
                    [v["id"], snapshot_id, baseline.id, rule.id, nv.node_id,
                     rule.severity, json.dumps(ev, default=str)]
                )
            elif status == "unknown":
                unknown += 1
                gap_rows.append(
                    [str(uuid.uuid4()), snapshot_id, baseline.id, rule.id,
                     nv.node_id, nv.verdict.reason]
                )
        # A covered node type nobody could read: the nodes that were judged
        # stand, but the advisory as a whole is not established — "0 affected"
        # on the vCenter says nothing about hosts that were never read.
        missing = [t for t in covered_node_types(adv_id) if t in uncollected]
        if missing:
            outcome_rows.append(
                [str(uuid.uuid4()), snapshot_id, baseline.id, rule.id,
                 "undetermined",
                 f"{', '.join(missing)} was not collected in this scan "
                 f"({uncollected[missing[0]]}); judged only what was collected",
                 len(verdicts), unknown]
            )
            return comparison
        outcome_rows.append(
            [str(uuid.uuid4()), snapshot_id, baseline.id, rule.id,
             "evaluated", None, len(verdicts), unknown]
        )
        return comparison
