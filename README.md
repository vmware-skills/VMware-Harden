<!-- mcp-name: io.github.vmware-skills/vmware-harden -->

MCP onboarding: [positioning, connections, safety and audit](https://github.com/vmware-skills/marketplace/blob/main/docs/mcp-guide.md).

# VMware-Harden

<!-- weekly-highlights:2026-12-07:start -->
## This week — 7–13 December 2026

Based on main and published releases at the time of this update.

- Released 1.20.2 and 1.21.0: separate exposure, mitigation, patch and baseline facts; preserve unknown/stale/cache-failure states and offer unverified KEV drafts without adding guessed fixes.
- Added two matrix-sourced advisory entries covering four unique CVEs; unmapped branches stay unknown. Retired the unused drift engine and bounded scan notes while retaining structured evidence.
- Added the local-only report hyperarmor-context command. Its input is unverified fleet context; it proves no mitigation or running fix. The MCP surface remains eight tools.

See [release notes](RELEASE_NOTES.md) for details.
<!-- weekly-highlights:2026-12-07:end -->

<a id="readme-overview"></a>

Turn VMware compliance checks into findings with visible coverage gaps.

English · [简体中文](https://github.com/vmware-skills/VMware-Harden/blob/main/README-CN.md)

Community-maintained · MIT · Not an official VMware/Broadcom product.

[![24-second illustrative investigation demo](https://raw.githubusercontent.com/vmware-skills/marketplace/main/assets/demos/vmware-skills-en.gif)](https://github.com/vmware-skills/marketplace/releases/download/demos-2026-11-13-operations/vmware-skills-en.mp4)

Synthetic-data GIF; video includes redacted historical screenshots. [Download the AI-narrated family introduction (~3 min)](https://github.com/vmware-skills/marketplace/releases/download/demos-2026-11-13-operations/vmware-skills-en.mp4)

<a id="readme-capabilities-and-workflows"></a>

## Why use it?

- Scan supported baselines and vulnerability/build evidence.
- Track configuration drift in a local Twin.
- Separate remediation suggestions from remote execution.

<a id="readme-quick-start"></a>

## Get started

Install the published CLI and inspect its commands:

```sh
uv tool install "vmware-harden[collectors]==1.23.0"
vmware-harden --help
```

Requires uv and Python >=3.10. Configure targets and credentials locally before remote queries. [Setup guide](https://github.com/vmware-skills/VMware-Harden/blob/main/skills/vmware-harden/references/setup-guide.md).

One-click installs, after local setup: [Claude Desktop extension (.mcpb)](https://github.com/vmware-skills/VMware-Harden/releases/download/v1.23.0/vmware-harden-1.23.0.mcpb) · [Install in VS Code](https://insiders.vscode.dev/redirect/mcp/install?name=vmware-harden&config=%7B%22type%22%3A%22stdio%22%2C%22command%22%3A%22uvx%22%2C%22args%22%3A%5B%22--from%22%2C%22vmware-harden%5Bcollectors%5D%3D%3D1.23.0%22%2C%22vmware-harden-mcp%22%5D%7D). Both run the same pinned 1.23.0 server.

For agent-host installation, use the [setup guide](https://github.com/vmware-skills/VMware-Harden/blob/main/skills/vmware-harden/references/setup-guide.md) and [Cursor, Codex, Gemini CLI, Cline and local-model examples](https://github.com/vmware-skills/marketplace/blob/main/docs/agent-hosts.md).

Choose a model with the [shared model-fit workflow](https://github.com/vmware-skills/marketplace/blob/main/model-fit/RUNNER.md): compare the same tasks, review quality and safety, then select the smallest tested passing configuration per task group; this is not a production guarantee.

<a id="readme-safety-and-audit"></a>

## Know the boundaries

Incomplete or unknown checks are not passes. Optional AI remediation advice can send findings to an external provider; review that data flow. Remote remediation is separate.

<a id="readme-mcp-configuration"></a> <a id="readme-troubleshooting"></a> <a id="readme-reference"></a>

## Go deeper

- [Capabilities](https://github.com/vmware-skills/VMware-Harden/blob/main/skills/vmware-harden/references/capabilities.md)
- [CLI reference](https://github.com/vmware-skills/VMware-Harden/blob/main/skills/vmware-harden/references/cli-reference.md)
- [Agent guardrails](https://github.com/vmware-skills/VMware-Harden/blob/main/skills/vmware-harden/references/agent-guardrails.md)
- [Detailed usage and architecture](https://github.com/vmware-skills/VMware-Harden/blob/main/skills/vmware-harden/references/detailed-guide.md)
- [MCP launch configuration](https://github.com/vmware-skills/VMware-Harden/blob/main/.mcp.json)
- [Canonical skill instructions](https://github.com/vmware-skills/VMware-Harden/blob/main/skills/vmware-harden/SKILL.md)

<a id="readme-companion-skills"></a>

Part of [VMware Skills](https://github.com/vmware-skills/marketplace): 15 skills, 14 MCP servers and one shared Policy library. If it helps your work, star the family portal.

<a id="readme-license"></a>

[Issues and feedback](https://github.com/vmware-skills/VMware-Harden/issues) · [MIT](https://github.com/vmware-skills/VMware-Harden/blob/main/LICENSE)

## MCP result contract

Offset-capable listings expose `next_offset`; stop when it is null rather than looping on `truncated`. Failed calls provide `structuredContent.vmware_error` through Policy 1.26.0. Existing text, legacy flags, success values and confirmation checks remain unchanged. See the [contract](https://github.com/vmware-skills/VMware-Harden/blob/main/skills/vmware-harden/references/mcp-result-contract.md).

## Security posture evidence (SP-1/2/3)

This report is not proof of runtime protection or complete vulnerability coverage. The shipped VMSA catalog was checked on 2026-12-12: two response matrices (VMSA-2020-0023 and VMSA-2024-0013) were read directly and their ESXi fixes added from the build each matrix names, confirmed by the matching release-notes build line. The Broadcom build-number KB was unreadable, so those builds are not sourced from it. KEV flags were rechecked against CISA snapshot 2026.12.11. KEV/CVSS enrichment never advances the catalog date. This is not a complete advisory-feed review. Reports keep historical matcher evidence and separately mark current exposure unknown across an unverified interval or failed source. Coverage lists describe catalog entries/branches, not all advisories or estate coverage; unknown denominators are null.

Harden's additive `security_posture` separates exposure, mitigation, patch and baseline. `list_violations` accepts summary/standard/full depth; every projection retains states, dates, source health and gaps. CLI JSON/text/CSV carry catalog limitations; existing historical evidence is preserved. Production report readers do not supply verified control/process evidence, so mitigation/patch remain unknown. Only explicitly verified internal evidence may classify an independent fact; task success, configured mode, a build string or baseline pass never establishes a running fix.

`component_evidence` is the other additive projection: reported VM violation rows carry raw snapshot-local Tools fields (`guest.toolsVersion`, `guest.toolsRunningStatus`, `guest.guestId`) in CLI JSON/CSV/text and in MCP at every depth. It reuses the existing batched VM property pass (the projection itself performs no remote access), never maps a raw Tools version to a release/OS/architecture, and keeps disconnected, stopped and missing-field gaps explicit. It describes only the reported nodes, not a complete Tools inventory, and old snapshots report it as uncollected.

Unreadable enrichment cache or a recorded failed enrichment update keeps prior catalog/cache data and exposes failure health. A failed update records only local non-secret status; it does not replace the old cache or perform another request. No automatic VMSA publishing pipeline is provided. Real host/permissions/data flow/LivePatch validation remains NOT_TESTED; offline tests are separate evidence.

### HyperArmor fleet context (SP-4, CLI only)

`vmware-harden report hyperarmor-context <summary.json>` reads a **local** deployment summary produced by vmware-monitor 2.7.0 or newer. It prints a **new** posture record — all four facts `unknown`, with empty `target` and `observed_at` — and attaches the counts as `hyperarmor_context`. It does not merge into, or replace, an existing scan record. The command makes no network calls and does not contact vCenter, the Twin database or the Monitor process. Output is always JSON; there is no `--format` option, and passing one exits 2.

Producer command: `vmware-monitor hyperarmor-summary --target <console-alias>`. Monitor needs a `hyperarmor_consoles` entry for that alias with `url`, `ca_file`, `token_env` and `environment`.

`catalog_coverage` in the output is read from the Harden package installed on this host; it is not validation of the supplied fleet summary.

The input is always `verification: "unverified_input"`. Agent rollout and enrollment counts are fleet context only: they never become asset facts, compliance verdicts or mitigation evidence, and all posture facts remain `unknown`. Invalid or internally inconsistent summaries are rejected instead of being rounded or defaulted. This context command adds no MCP tool; the server exposes nine including the unreleased selected-snapshot security report. Release order for the same batch: publish vmware-monitor 2.7.0 first, then this Harden change.

Testing: [local tests and validation boundaries](TESTING.md).

## Snapshot care report

[Usage and coverage semantics](skills/vmware-harden/references/care-report.md).

## Typed security-event observations

[Typed security-event observations](skills/vmware-harden/references/security-events.md).

## Component response matrices

[Component response matrices](skills/vmware-harden/references/component-matrices.md).

## Selected historical security report (unreleased)

[CLI/MCP, source contracts and unknowns](skills/vmware-harden/references/security-report.md).
