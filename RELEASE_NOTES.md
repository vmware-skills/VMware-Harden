## Unreleased — Historical report input errors

`report security` refuses special evidence files before reading and checks the
opened file's type and identity. A FIFO replacement cannot block the POSIX open;
the existing 1 MiB limit and duplicate-key rejection remain in force. UTC
normalization outside the datetime range now follows the existing fixed
evaluation error or unknown optional-source/context result.

中文：`report security` 在读取前拒绝特殊证据文件，并核已打开文件的类型和身份；
POSIX 下替换成 FIFO 不会阻塞打开。保留 1 MiB 上限及重复键拒绝。超出 datetime
范围的 UTC 归一化沿用固定求值错误，或将可选来源/上下文标为 unknown。

## v1.24.0 (2026-12-29) — Historical security report and refusal frames

Existing MCP callbacks now return SDK failure frames for Policy or budget refusals,
with fixed recovery guidance. Guard decisions and their single audit row retain
existing behavior. Successful data containing `Error` remains successful; ordinary
exceptions keep the existing sanitized error and teaching hint.

中文：既有 MCP callback 对 Policy/预算拒绝返回 SDK 失败帧和固定补救指引，
保留原 guard 判定及唯一审计。成功数据含 `Error` 仍为成功；普通异常沿用现有
消毒错误和补救 hint。

### Selected historical security report

Add `report security` / `get_security_posture_report` for explicit local snapshot,
target and asset inventory. Preserve historical findings and coverage, unknown
source/identity gaps, optional unverified source/context records and four separate
security facts. The new path opens Twin read-only and does not rescan or migrate.

中文：新增明确本地快照、target、资产清单的 `report security` /
`get_security_posture_report`；保留历史发现/覆盖、未知来源与身份缺口，可选来源及
上下文标记未验证历史，四事实分列。新路径只读 Twin，不重扫或迁移。

Validation: historical-report Windows acceptance and exact-source SDK controls are reused. Final-version package checks are recorded separately. Historical producer coverage (Issue74), Windows reruns of legacy refusal callbacks and actual backend validation remain untested; source gaps continue as unknown.

中文：复用历史报告 Windows 验收及准确源码 SDK 对照，最终版本包另核。真实历史 producer（Issue74）、旧拒绝 callback 的新版 Windows 重验与真实后端验收仍未测；来源缺项继续 unknown。

## v1.23.0 (2026-12-21) — Evidence-aware reports and component coverage

Text reports reference identical complete posture objects once and retain every violation association; JSON/CSV structures and compliance calculations are unchanged. Scan text labels the loaded baseline, while report text separates current definition maturity from unrecorded historical scan maturity, including collector gaps and unknown definitions.

Validation:1165 local tests passed,5 skipped (isolated checkout lacks sibling source repositories),19 deselected; exact-head CI and independent fixed-wheel/Skill review passed. Affected model interpretation passed the target semantics with complete-readable input; unsupported extra causal inferences remain recorded model-quality failures. No new live scan was run for this formatting change. Salt25-control/54-field collection, other Tools platforms and full VKS/LCM acceptance remain pending.

中文：文本报告对相同完整posture对象编号并复用，保留每条violation对应关系；JSON/CSV结构和合规计算保留。scan展示实际加载的基线状态，report区分当前定义与未记录的历史成熟度，并保留采集缺口及未知定义。本地1165通过、5跳过（隔离工作树缺同级源码）、19排除，准确head CI与独立固定包检查通过；完整可读输入下模型目标语义通过，额外原因推断的失败保留。该格式修正未做新真机扫描；Salt25控制/54字段、其它Tools平台及完整VKS/LCM验收待补。


- Assess explicit NSX/Avi/Tools/Operations/Horizon/VKS component evidence against selected official response rows, retaining platform and coverage gaps.
- 对显式NSX/Avi/Tools/Operations/Horizon/VKS组件证据匹配选定官方响应行，保留平台及覆盖缺口。

- Add local typed security-event observations and Debug-compatible event/evidence carriers; preserve identity, window and history gaps.
- 新增本地结构化安全事件观察及Debug事件/证据载体，保留身份、窗口及历史覆盖缺口。

- Store new snapshot times as explicit naive UTC; retain unknown time basis for legacy and mixed rows.
- 新快照时间显式写入UTC naive，旧行及混合行保留时间基准未知。

- Add a read-only explicit-snapshot care report with shared asset denominators, rule identity and conservative finding transitions.
- 新增只读双快照关怀报告，同一资产分母、规则身份及保守的问题变化判断。



- Record one observed Ubuntu 24.04.4 amd64 sample in the [Tools mapping](docs/tools-mapping.md): distribution package `2:12.5.0-1~ubuntu0.24.04.2`, guest `12.5.0.51152` build `24276846`, raw `12448`, UTC observation windows, and normalized DMI/vCenter UUID pairing with public Ubuntu sources and private acceptance entry. Other platforms and versions remain untested. Local package-record checks found 83 matching files, six missing man files and 21 matching conffiles; all eight missing paths match the current man-page exclusion rule, with historical cause and package-file completeness unresolved.
- 在[Tools 映射](docs/tools-mapping-CN.md)实测范围补入一个 Ubuntu 24.04.4 amd64 样本：发行商包 `2:12.5.0-1~ubuntu0.24.04.2`、guest `12.5.0.51152` build `24276846`、raw `12448`、UTC 观测时段和 DMI/vCenter UUID 归一化配对，附公开发行商来源及私有验收入口。其它平台、版本仍未测。本地包记录检查取得 83 个文件一致、6 个 man 文件缺失和 21 个配置文件一致；八条缺失路径均匹配当前 man 排除规则，历史原因及包文件完整存在性仍未确定。

- Complete the reviewed official raw-code table snapshot (114 unique codes); absent build/package evidence stays unknown.
- 补齐本次官方raw表114个唯一码；缺失build/包证据继续未知。

- Add source-bound Ubuntu/Debian/RHEL package-status snapshots for CVE-2026-123918; guest applicability stays unknown.
- 补入CVE-2026-123918的Ubuntu/Debian/RHEL包状态来源快照；guest适用性继续unknown。

- Structure Windows32-bit Tools subrelease and Linux distribution exceptions with advisory sources; unmapped raw/build remain null.
- Tools公告新增结构化Windows32位子版本及Linux发行商例外，未核raw/build保持null。

- Add official Tools raw code 13350 and five observed estate codes with source-bound release/build and verified Windows directory labels; 13.0.10 package availability remains unverified.
- 补入官方 Tools raw code 13350 和五个现有环境代码的发行/build及已核 Windows 目录标签；13.0.10 包可用性未核实。

Add a source-bound local Tools mapping to reported VM component evidence: 114
exact raw codes, Windows package-directory labels and two branch-specific CVE
matrices. Observed platform/architecture and the current verdict stay unknown;
32-bit subreleases and Linux distribution fixes keep their source notes.
[Sources and remaining evidence](docs/tools-mapping.md).

中文：VM 组件证据新增有来源的本地 Tools 映射，含114个精确 raw code、Windows 包目录
架构标签及两项 CVE 分支矩阵。观测平台/架构及当前结论仍为 unknown；保留 32 位子版本
和 Linux 发行商修复备注。[来源与缺口](docs/tools-mapping-CN.md)。

### SPM / CCM routing correction (2026-12-15)

Routing text no longer sends users to "SPM/ACC" or says SPM has no API at all. VMware Salt was previously part of Advanced Cyber
Compliance (ACC) and is now offered through standalone CCM; continuous enforcement now routes to VCF
Operations Security Posture Management (SPM) for VCF infrastructure and to VMware Compliance and
Configuration Management (CCM, Salt) for guest workloads. `describe_stig_content_sync` adds a
`salt_rpc_api` field naming the VCF 9.1.1+ Salt RPC API behind SPM (`/raas/rpc`) with
`called_by_harden: false`; `compliance_api_available` stays `false` because the VCF Operations
REST API still has no compliance endpoint. No new network call; a regression test pins that the
endpoint appears only as that constant. The API itself was not exercised against a real appliance.

中文：路由文案不再指向“SPM/ACC”，也不再说 SPM 完全没有 API。Advanced Cyber Compliance（ACC）
原包含 VMware Salt，现通过独立 CCM 服务提供；持续执行改为：VCF 基础设施用 VCF Operations 安全态势管理（SPM），Guest
工作负载用 VMware Compliance and Configuration Management（CCM，Salt）。`describe_stig_content_sync`
新增 `salt_rpc_api`，注明 VCF 9.1.1 起 SPM 背后的 Salt RPC API（`/raas/rpc`），`called_by_harden`
恒为 `false`；VCF Operations REST API 仍无合规端点，故 `compliance_api_available` 保持 `false`。
没有新增网络调用；回归测试保证该端点只作为常量出现。未在真实设备上调用该 API。


## v1.22.0 (2026-12-13)

Reported VM violation rows now carry `component_evidence`: the raw snapshot-local
`guest.toolsVersion`, `guest.toolsRunningStatus` and `guest.guestId` values, in CLI JSON,
CSV (as a `component_evidence` column) and text output, and in MCP `list_violations` at
every depth. The evidence reuses the existing batched VM property pass, so no extra
per-VM request is made; the projection itself performs no remote access. Raw Tools values are never
mapped to a release, OS or architecture, and `current_verdict` stays `unknown`; the record
keeps its `unknown_reasons` for disconnected VMs, stopped Tools, sentinel values
(`0`/`N/A`/`unknown`) and the missing observation time. Absent second-pass gaps do not
drop the violation rows already collected, and the projection reads snapshot state rather
than the mutable inventory, so old snapshots report the evidence as uncollected. This
describes only the reported nodes — not a complete Tools inventory. Real collection and
platform mapping remain NOT_TESTED.

中文：被报告的 VM 违规行新增 `component_evidence`，携带快照局部的原始 `guest.toolsVersion`、
`guest.toolsRunningStatus`、`guest.guestId`，出现在 CLI JSON、CSV（`component_evidence` 列）
与 text 输出，以及 MCP `list_violations` 各 depth。证据复用现有 VM 批量属性读取，不增加每
VM 请求；投影本身不访问远端。原始 Tools 值不映射为发行版本、OS 或架构，`current_verdict`
恒为 `unknown`；断连、Tools 未运行、哨兵值（`0`/`N/A`/`unknown`）与缺观测时间都保留在
`unknown_reasons`。第二次采集缺失不会丢掉已收集的违规行；投影读快照状态而非可变清单，
旧快照将该项报告为未采集。只描述被报告节点，不是完整 Tools 清单。真实采集与平台映射仍
NOT_TESTED。


## v1.21.0 (2026-12-13)

Refresh two verified advisory matrices, retire the unused drift engine, bound scan notes, and add local HyperArmor fleet context without asserting mitigation.

Validation details and remaining device/SDK limits are retained in the following entries. Local synthetic checks do not establish new live backend compatibility.

### Included change — HyperArmor fleet context (CLI only)

Add `vmware-harden report hyperarmor-context <summary.json>`. It reads a local deployment summary produced by vmware-monitor 2.7.0 or newer (producer: `vmware-monitor hyperarmor-summary --target <console-alias>`; Monitor needs a `hyperarmor_consoles` entry with `url`, `ca_file`, `token_env` and `environment`). It performs no network access and prints a new posture record — all facts `unknown`, empty `target`/`observed_at` — with the counts attached as `hyperarmor_context`; it does not merge into an existing scan record. Output is always JSON (no `--format`; passing one exits 2). `catalog_coverage` comes from the installed Harden package, not from validation of the fleet input. The source is always `unverified_input`: rollout and enrollment counts are context only and never become asset facts, compliance verdicts or mitigation evidence. Invalid, oversized or internally inconsistent summaries are rejected. This adds no MCP tool and does not change the eight-tool server surface. Publish vmware-monitor 2.7.0 before this Harden change in the same batch.

中文：新增 `vmware-harden report hyperarmor-context <summary.json>`，读取由 vmware-monitor 2.7.0 或更新版本生成的本地部署摘要（生产者命令 `vmware-monitor hyperarmor-summary --target <console-alias>`；Monitor 需配置含 `url`、`ca_file`、`token_env`、`environment` 的 `hyperarmor_consoles` 条目）。不联网，输出一条新建的态势记录（facts 全为 `unknown`，`target`/`observed_at` 为空），计数作为 `hyperarmor_context` 附加，不合并进既有扫描记录。输出固定 JSON（无 `--format`，传入以 2 退出）。`catalog_coverage` 来自本机安装的 Harden 包，不是对本次机群输入的验证。来源始终为 `unverified_input`：安装/注册计数仅为上下文，永不升级为资产事实、合规结论或缓解证据。非法、超大或合计不一致的摘要会被拒绝。不新增 MCP 工具，8 个工具的 server 面不变。同一批次先发 vmware-monitor 2.7.0，再发本 Harden 改动。

### Included change — advisory catalog refresh (2026-12-12, after v1.20.2)

Add VMSA-2020-0023 (CVE-2020-3992) and VMSA-2024-0013 (CVE-2024-37085 and CVE-2024-37086)
from the build explicitly named in each VMSA response matrix: ESXi 7.0 Update 1a build
17119627, ESXi 8.0 Update 3 build 24022510, and ESXi 7.0 Update 3sq build 23794019. ESXi 7.0
has no patch for CVE-2024-37085 and remains affected; vCenter remains unknown because its
rows are version labels without a build. The Broadcom build-number KB could not be read, so
these builds are sourced from the matrix and the matching release-notes build line, not the
KB. KEV flags were rechecked against CISA snapshot 2026.12.11. No version, package or release
is made by this change.

## v1.20.2 (2026-12-12) — Security posture and unverified advisory drafts

Separate exposure, mitigation, patch and baseline evidence; preserve failed cache health and provide unverified KEV draft discovery. No new verified vendor response matrix.

分开呈现暴露、缓解、补丁与基线证据；缓存失败保持可见，KEV 草稿不冒已核公告。

MCP now forwards the documented summary/standard/full `depth` to the posture projection.

MCP 入口同时转发已声明的 depth，保留状态、来源及未知项。


## v1.20.1 (2026-11-19) — Compatible MCP result contracts

Add next_offset to offset-capable listings while retaining existing field names, flags and hints. Requires vmware-policy>=1.26.0. No confirmation bypass or page-default change.

中文：支持 offset 的列表新增 next_offset，保留旧字段名、标记和提示。依赖 vmware-policy>=1.26.0；不增加确认绕过、不改变分页默认值。

## v1.19.2 — Guard optional SDK evidence test dependency

Released 2026-11-09.

* Skip the real-SDK clipboard array test when the optional collectors dependency (pyVmomi) is absent; SDK-independent evidence tests still run.

## v1.20.0 (2026-11-10) — Collect DFW parent policy evidence

Scope aggregate/absence queries to the requested snapshot using an isolated temporary relation; missing parent evidence cannot produce a policy-absence finding. Populate rule section_name from its actual parent policy display_name; missing names remain unknown. One additional built-in rule becomes structurally evaluable (85 evaluable, 14 pending rules). Preserve library posture and pairwise snapshot helpers; do not imply new CLI/MCP features or 9.x validation.

Validation: existing suites, complete CLI/MCP surface comparison, structural guard checks and security scanning; exact results are retained in the private release record. Live 9.1/Supervisor, PAIS, NSX and Horizon validation is not established by synthetic tests.

中文：本轮修复和重构范围见上述说明；保留既有 Policy、审计及确认门。合成测试不代表 9.1/Supervisor、PAIS、NSX 或 Horizon 正向真机验证。

## v1.19.1 — Security documentation and Gemini extension packaging

Released 2026-11-09.

Clarify actual capability, credential, local-write and transport boundaries where applicable.
Pin documented setup/fallback tools and make credential examples owner-only before writing,
without overwriting existing files. Runtime permissions, TLS defaults and approval behavior are unchanged.
These edits do not establish a new ClawHub scan verdict.

Add the root Gemini CLI extension manifest and discovery metadata, using the existing canonical skill and exact MCP package version. No duplicate skill entrypoint is introduced.

Runtime infrastructure operations, permissions, TLS defaults and confirmation behavior are unchanged. No new vSphere/VCF 9.x or live product compatibility is claimed. ClawHub skill and bundle verdicts are checked separately after publication; documentation corrections are not a clean-scan claim.

## v1.19.0 — product-scoped CVEs and VMRC configuration evidence

* Update public author/project contact metadata to `zhouwei008@gmail.com`.

* SCG `scg-vm-5` now checks explicit per-VM copy/paste disable settings collected in the batched security pass. Both true establishes the configuration requirement, either explicit false is a finding, and missing/invalid/duplicate settings remain unknown. Raw extraConfig and unrelated secrets are not stored. This is not a runtime clipboard test; the pending-rule inventory decreases from 16 to 15 unique rules.
* Mixed-product advisories can scope CVEs and fixed-build mappings independently. Node evidence attributes only applicable, affected CVEs and their KEV status; individual verdicts/CVSS and the maximum affected CVSS remain visible. Unmapped CVEs stay unknown, and legacy catalog entries retain their behavior.
* VMSA-2026-0006 now covers its three ESXi CVEs as well as the two vCenter CVEs, using Broadcom's response matrix and build KBs. The first vCenter 9.1 authentication-bypass fix is distinguished from the later directory-traversal fix. Catalog validation rejects ambiguous or invalid scope mappings.
* The advisory coverage boundary remains 2026-10-19. Shipped KEV flags were checked against CISA snapshot 2026.11.06; their provenance is separate from a user's online refresh. A fixed release can precede the consolidated advisory publication date.


## v1.18.0 — Twelve rules that could never be judged now are: five facts re-specified as things vSphere answers (2026-10-20)

Twelve builtin rules read five facts that no collector could write, because vSphere does not hold them in that form.
They were reported "not evaluated" on every estate. Each is now defined by what the host or VM does answer:

| Was | Now | Rules |
|---|---|---|
| audit log retention ≥ N days | local audit record storage **enabled**, **≥ 100 MiB** (ESXi 8 STIG value), on **persistent** storage | cis-esxi-3.1.3, db-l3-host-6, nis2-ir-1, pci-r10-2 |
| encrypted vMotion (host) | per **VM**: `config.migrateEncryption` must be **`required`**; `opportunistic` falls back to clear text and no longer complies (db-l3-net-3 accepted it before) | cis-esxi-7.1.2, db-l3-net-3, nis2-net-3, scg-enc-2 |
| management VMK isolated | every management vmknic on a **VLAN-tagged** standard port group, and **no VM on that host** attached to a port group carrying the same VLAN or the 4095 trunk (host-local: VMs on other hosts are not seen) | cis-esxi-4.1.1, nis2-net-2 |
| default admin account disabled | ESXi root cannot be disabled, so its use is checked as restricted: **lockdown mode on** and **SSH neither running nor set to start** | pci-r2-1 |
| datastore encryption (host) | per **VM**: the VM home **and every virtual disk** encrypted (a vTPM VM can have an encrypted home and clear-text disks) | nis2-ir-3 |

* **ESXi has no retention-days setting.** How long audit records are kept is decided on the log server, which a host
  scan cannot read. The audit rules check the host's half and say so; set and verify the retention period on the log
  server.
* **Expect new violations after upgrading.** These rules used to report nothing at all. A factory-default host has
  4 MiB of audit record storage, an untagged management network and lockdown off, and a new VM's encrypted vMotion
  mode is `opportunistic`, so a default estate now fails several of them. That is the first measurement, not a
  change in the hosts.
* **Undetermined stays undetermined.** The management isolation fact is left unjudged when a management vmknic is on a
  distributed switch, its port group is the 4095 trunk, a VM on the host uses a distributed port group or an NSX
  segment (its VLAN is not read), or the VMs read do not match the host's own VM list. Running VMs are found in the
  port groups' port lists, which a restricted account also sees; powered-off VMs come from the VM inventory, so if
  vCenter hides VMs from a restricted account in the host's VM list too, a hidden powered-off VM can be missed
  (not yet checked on a restricted account). VM facts are only taken from a VM vCenter reports as connected; "not
  encrypted" only when the VM's configuration and device list were read and it is known to be on no vSAN datastore,
  whose data-at-rest encryption is not read yet. Templates do not count as sharing the management VLAN. Several of the old rules read `attr IS NULL OR …`, which would have made an unread value a
  violation; that clause is gone.
* New host attributes `audit_record_storage_enabled`, `audit_record_storage_capacity_mib`,
  `audit_record_storage_persistent`, `mgmt_vmk_isolated`; new VM attributes `migrate_encryption`, `encryption_enabled`.
  The old names stay declared as not collected, so an external baseline that reads them is still reported
  undetermined rather than passing.
* The host collector adds two batched reads (networks, and each VM's host, networks and template flag) and the VM
  collector one (datastore types), whatever the estate size. If one fails, only the facts that depend on it are
  undetermined.
* Runnable builtin rules 71 → 83; rules still waiting on a fact 28 → 16 (no vSphere API, or they need vSAN, NSX or
  vSphere tags).
* The `remediation` extra now accepts vmware-pilot 2.x (`<3.0`); before, it pinned pilot below 2.0. Harden's pilot
  integration tests pass against vmware-pilot 2.4.0.

## v1.17.0 — Optional online refresh of the advisory catalog: CISA KEV and NVD (2026-10-20)

**`vmware-harden advisories update`** downloads the CISA Known Exploited Vulnerabilities feed and, with `--nvd`,
one NVD record per catalogued CVE (spaced for NVD's public rate limit), and writes
`~/.vmware-harden/advisories-cache.json`. The catalog loader overlays it on the shipped catalog:

* KEV flags are only **added** — a stale or partial cache never erases a flag the catalog carries. The cache keeps
  the whole KEV set, so a catalog upgraded later is flagged from it too.
* CVSS is only **filled where the catalog has none**; a different NVD score is printed, not applied. NVD is off by
  default (the shipped catalog has every score), and an NVD record that cannot be read — including a valid JSON body
  of an unexpected shape — is reported without blocking the KEV refresh. Each run replaces the whole cache.
* Affected versions and fixed builds are **never** taken from the refresh: NVD's vulnerable-version lists can be
  incomplete, and Broadcom's advisory pages (behind a bot challenge) are not fetched.
* It lists the ESXi / vCenter-scope CVEs that KEV carries but no catalogued advisory covers — the catalog cannot
  judge those — and counts the other VMware/Broadcom KEV entries (Spring, Aria, …) without listing them. Against the
  live feed on 2026-10-20 that was 15 in scope and 13 others.
* A KEV failure — an HTTP error, an HTML challenge page, a body that is not the expected JSON, an empty feed, a cache
  write error — exits 1 with the reason on stderr, and the previous cache is left unchanged (unique temp file,
  fsync, rename). Redirects are followed only to https. A cache that cannot be read, or does not meet the catalog's
  own constraints (CVSS 0–10, a timezone-aware past `fetched_at`), is ignored with a warning naming the command
  that rewrites it.
* A running MCP server picks up a new cache on its next call (the loader keys on the cache file's path, inode, size
  and mtime, so a rewrite on a coarse-mtime filesystem is still seen). A cache without a KEV catalog version is refused.
* Off by default: nothing is fetched and nothing is overlaid until the command is run. It is a CLI command only
  (audited as `update_advisory_catalog`), not an MCP tool, so a network caller cannot trigger the download.

**`vmware-harden advisories show`** prints the catalog date, its advisories, and when KEV was last refreshed.
Advisory evidence carries `kev_refreshed_at`; the CSV report has a `kev_refreshed_at` column and the text report
says "KEV checked <date>" or "KEV per shipped catalog".

Run against the live CISA and NVD services on 2026-10-20.

## v1.16.0 — Known vulnerabilities: ESXi and vCenter builds against VMware security advisories (2026-10-19)

**New baseline `vmsa-advisories`.** `vmware-harden scan --baseline vmsa-advisories --target <vc>` judges each
ESXi host's and the vCenter's own version and build against an offline catalog of VMware security advisories shipped
in the package. One rule per advisory; each rule quotes the 等保 2.0 三级 control it evidences (安全计算环境·入侵防范).

* Three states. **affected** is a violation whose evidence names the fixing release, the CVEs and whether they are in
  CISA KEV. **fixed** is judged with no violation. **unknown** is a per-node gap with its reason — an unreadable build,
  a line the advisory does not list or that was past end of support, a branch the sources disagree on, a product the
  catalog does not carry yet. Unknown is never a pass. An advisory with nothing to judge in the scan, or one whose
  covered node type could not be collected (e.g. the vCenter was judged but the host collector failed), is reported
  undetermined rather than "0 affected".
* Within a line, patches are cumulative: a build at or past the fix on the same update branch, or a later update
  branch whose build is past the newest fix, is judged fixed even when that exact build is not in the catalog's build
  snapshot. A build below the fix is affected; a later branch below the newest fix is unknown.
* Builds are compared only within one `major.minor` line.
* A clean result means "no open advisory known as of the catalog date" (printed in every rule), not "not vulnerable".
* The first catalog (as of 2026-10-19) carries three KEV-listed advisories: VMSA-2025-0004 (ESXi), VMSA-2024-0019 and
  VMSA-2026-0006 (vCenter; its ESX half is not catalogued and reports unknown). Built from the NVD CVE API, the CISA
  KEV feed and Broadcom's build-number KBs, each fix confirmed against an independent source; Broadcom's advisory pages
  sit behind a bot challenge and are recorded as the source to re-check. Every fixed build is checked by tests against
  a snapshot of the build KB.
* Run on a live vCenter 8.0.3 with two ESXi 8.0.3 hosts and on a standalone ESXi 8.0.3: the affected path (all
  three advisories), the uncatalogued-product path and the nothing-to-judge path. Not yet run live: the fixed path,
  and vCenter / ESXi 9.x (whose `about.version` format is not yet observed).

**New collector: the vCenter itself** (`vcenter` node: version, build, full name), read from `content.about`. A
standalone ESXi target yields no vCenter node.

**`report --format csv`** — one row per violation, with advisory columns (status, version, build, fixed_in, kev, cves,
catalog_as_of, reason), **followed by one row per node that could not be judged (`unknown`) and per rule that was not
evaluated (`undetermined`)** — the file handed to another team must not read as "everything else is fine". Cells
starting with `=`, `+`, `-` or `@` are prefixed with `'` (node names come from the vCenter inventory). An unknown
`--format` value now exits 2 instead of silently printing text. The text report
prints each affected component's fix and KEV flag.

**Reserved.** `vmsa-advisories` cannot be used as a user baseline id (file name via `baseline import --name`, or `id:`
inside a file), and check type `advisory` is refused in user YAML — both used to load and then be silently ignored or
fail mid-scan.

**Wording.** The report's per-node list was headed "data missing" and the summary said the rules' values "were
missing" or that "no collector provides the data"; both are now neutral ("could not reach a verdict … the reason is
listed per node/rule"), because a node can be unjudged for reasons other than missing data.

## v1.15.0 — 17 more attributes collected: more rules run, and some results change (2026-10-19)

**Read this before comparing with an earlier scan.** 71 built-in rules now evaluate (38 before). Some hosts and VMs
that a previous version reported as compliant will now show **violations**, and some will show **undetermined**:
before, many rules could not run at all (their attribute was never collected) or compared against a value the API
never returns, so they passed every host. That earlier "compliant" was not a measurement. A new violation after
upgrading is most likely a finding that was always there, not a change on the host.

**New collected facts** (each read off a live vCenter 8.0.3 and ESXi 8.0.3 before the collector was written; read in
the same batched pass as the existing host facts, plus two read-only queries per host):

* Lockdown and logging: `lockdown_mode` (the API enum as returned, e.g. `lockdownDisabled`),
  `lockdown_mode_enabled`, `lockdown_exceptions_count`, `persistent_logs`.
* Boot and platform: `secure_boot_enabled`, `host_tpm_attested` (vCenter only), `image_profile_acceptance` (API
  spellings such as `partner`), `nx_enabled`, `tls_min_version` (a value below TLS 1.2 is only believed on hosts
  known to be older than 8.x; otherwise it is left out).
* Standard vSwitch security: promiscuous mode, forged transmits, MAC address changes (including each port group's
  effective policy), `standard_vswitch_count`, `mgmt_vlan_tagged` (VLAN 4095, a guest trunk, is undecided, not
  "tagged").
* Directory: `ad_joined`.
* VM: `secure_boot`, `hw_version_int`.

A fact that cannot be read stays absent and is reported as a per-node gap; it is never filled with a default.
Disconnected hosts and VMs are not read.

**Rule fixes:** lockdown rules compared against `'disabled'` (now `'lockdownDisabled'`); acceptance-level rules used
`VMwareCertified` / `CommunitySupported` (now the API spellings); `host_secure_boot` / `vib_acceptance` now use the
canonical names; 9 rules no longer treat a missing value as a violation (`IS NULL OR` removed) — a missing value is
a gap.

**A rule that can never match is now undetermined, not passed.** A rule — including one in your own `--baseline` —
that compares a collected value against something it never holds (an invented spelling, a JSON-typed extraction, a
function wrapper, an ordering against a non-member, a `LIKE` no value satisfies) used to run, match nothing and pass
every host, or abort the scan. It is now reported undetermined, with the impossible literal and the real values in
the reason. Check custom baselines written against older spellings.

Still not collected (the rule needs redefining, there is no vSphere API for it, or the lab could not confirm its
shape): audit retention in days, encrypted vMotion at host level, management vmk isolation, default admin account,
datastore encryption, vSAN encryption, VM isolation copy, VM encryption and tags, NSX DFW section name, and the
account/patch/backup rules. Rules on these stay undetermined.

## v1.14.0 — roles for network callers (HLD §18)

* Declares the role metadata vmware-policy ≥ 1.24.0 needs to apply **roles** to this server over HTTPS
  (HLD §18): how a missing target resolves (through vmware-aiops' config, which scans borrow). With an older vmware-policy nothing changes. Once an operator runs
  `vmware-audit roles enable`, a token's role decides which tools and targets it may use here; a refused call is
  audited as `denied`. See vmware-policy's README, "Roles for network callers".
* README and setup guide: one endpoint for several people or roles.

## v1.13.0 — serve MCP over HTTPS

`vmware-harden mcp` can now serve the network as well as stdio (HLD §16, via vmware-policy 1.21.0):

```bash
vmware-audit token create alice          # once per caller; shown once
vmware-harden mcp --transport https --host 0.0.0.0 --port 8443 \
    --cert server.pem --key server-key.pem --public-name mcp.example.com
```

Connect a client and manage callers (Claude Code shown; any MCP client with streamable HTTP and custom headers works):

```bash
claude mcp add --transport http vmware-harden https://mcp.example.com:8443/mcp \
    --header "Authorization: Bearer $VMWARE_MCP_TOKEN"
vmware-audit token list                  # names only
vmware-audit token revoke alice          # refused from its next request, no restart
```

* Every request needs `Authorization: Bearer <token>`; the server will not start without a token, refuses Host or
  Origin values outside `--public-name`, and checks itself (unauthenticated requests must get 401) before it
  binds. `--transport http` binds loopback only, for a TLS-terminating reverse proxy.
* Audit rows record the caller as `token:<name>` and the surface as `mcp-https`. Calls naming different targets
  run in parallel; calls naming no target run one at a time.
* stdio remains the default; the `vmware-harden-mcp` console script and `python -m` are unchanged.
* Everyone who can reach the endpoint acts with this server's account; run one endpoint per privilege level.
* Requires `vmware-policy>=1.21.0` and `mcp>=1.28`.

## v1.12.0 — `mcp --expose` options; the account is the boundary

`vmware-harden mcp` accepts the family's new `--expose` / `--allow-write` options (vmware-policy 1.20.0). This server has
no write tools, so `--expose read` offers the same tools as the default; the options exist so every server in the
family can be started the same way. `references/setup-guide.md` now says why the service account must itself be
read-only: an agent with a shell can reach the platform without this skill. Requires `vmware-policy>=1.20.0`.

## v1.11.2 — installs alongside the 2.0 skills

* The `collectors` extra admitted only `vmware-aiops` / `vmware-storage` `< 2.0`, so `vmware-harden[collectors]`
  could not share an environment with the 2.0 releases, and an unpinned install silently pulled the 1.x skills (with
  their pre-2.0 tool names) instead. The bounds are now `< 3.0`. Harden imports only their connection, config and
  inventory layers, which 2.0 did not change; the full suite passes against vmware-aiops 2.0.0, vmware-storage 2.0.0
  and vmware-monitor 2.0.0. `vmware-nsx-security` and `vmware-pilot` keep their bounds (no 2.0 exists). Found by the
  2.0 integration review.

## v1.11.1 — the docs say one thing about what `apply` does

Docs only; no code change.

* **The docs contradicted themselves about remediation.** SKILL.md said harden is read-only and remediation is "not
  exposed", while `references/cross-skill-workflows.md` said `vmware-harden apply` makes pilot dispatch to aiops /
  nsx-security and change the system. The code does neither: the CLI's `apply` saves the Suggestion as a **pending**
  vmware-pilot workflow (with an approval-gate step) and stops. Nothing runs until someone drives it through pilot
  (`run_workflow`, then `approve`), and each step then runs under the owning skill's own confirmation gate. Every
  description of `apply` now says exactly that. Raised by ClawHub's review of 1.11.0.
* **The workflow examples named two tools that do not exist** (`vmware_aiops.host_ntp_configure`,
  `vmware-nsx-security.dfw_rule_delete`; the real one is `delete_dfw_rule`). They are now marked illustrative, and
  the doc says pilot refuses a step whose tool its skill does not have.

## v1.11.0 — the MCP instructions name the configured targets

`initialize` hands the client this server's `instructions`, and for a skill whose every tool takes a target that
text is the only place the client learns which targets exist. Until now this one shipped no instructions at all. The model then
called tools with no target, got whatever the default was, and answered confidently about the wrong system —
measured in vmware-monitor on 2026-09-15, where a standalone ESXi host was the default, so "how many VMs does the
vCenter have" was answered from that host.

The instructions now carry, built from the loaded config on every server start:

* **`Configured targets:`** — each configured target with its host, and which one answers when none is named.
* **`Choosing a target:`** — how to pick one from what the user asked, and to ask rather than guess when the
  request does not say and the targets would answer differently.

**A config that cannot be read is said out loud, not dropped.** On a machine that has not run `init` yet — every
new install — this server now reports `Configured targets: not readable here (ModuleNotFoundError) — scans borrow vmware-aiops' connection manager and read its ~/.vmware-aiops/config.yaml (this skill has no target config of its own). Run `vmware-harden doctor` to list them.` instead of falling silent. A client shown no listing cannot
tell "this skill has no targets worth naming" from "this skill could not read them", and only the first reading
produces a confident answer about a system nobody chose. Only the error's type is included; its text quotes the
config path.

No tool, parameter or result shape changed. A new family gate (`mcp_instructions_name_targets.py`, in
`family_smoke`) probes every server under an empty HOME, so the check runs in the state a new user is in rather
than the one the developer happens to be in.

## v1.10.10 — one collector failing no longer throws away the rest of the scan

Both problems below were found in scenario tests against the lab on 2026-09-15/16.

**A collector that cannot run costs its own node types, not the whole scan.** `scan_target` with
`dengbao-2.0-level3-vmware` died with "Config file not found: ~/.vmware-nsx-security/config.yaml". That baseline's
`applies_to` lists `dfw_rule`, so the DFW collector ran, could not reach NSX, and took the scan with it: no
snapshot landed and the 17 host/vm/datastore rules never ran, on an estate where nothing about NSX was asked.

* Each collector is now attempted on its own. A failure is recorded against the node types it would have read,
  and the scan completes with the rest.
* **The rules over those types are recorded `undetermined`, never compliant.** Their SQL would have matched zero
  rows, and zero rows here reads as "no violations" — compliance asserted for a firewall nobody could reach.
* `scan_target` returns `collected_types` and `uncollected` (node types, collector, reason), and its `note` says
  the affected rules are undetermined. `vmware-harden scan` prints the same thing per collector.
* A scan where *every* collector fails still fails, and still marks the snapshot 'failed'. Nothing was read; that
  is not a scan with gaps.

**Drift no longer reads "this baseline collects no VMs" as "the VMs are gone".** Scanning with a baseline that
collects no VMs, after one that did, reported all 12 lab VMs deleted. The prior snapshot is chosen by target
alone, never by baseline, and `node_state` holds only what that scan collected.

* A snapshot now records which node types it collected (`covered_types`), and the diff compares only the types
  **both** snapshots collected. The scan result and `list_drift_events` report what was compared, what was
  not, and why (`drift_scope`).
* `list_drift_events` and `vmware-harden drift` say when the scan did not collect a type, so an empty drift
  list cannot be read as "nothing changed anywhere". Both CLI formats carry it: JSON puts the notes on stderr
  as `#` comments, keeping stdout parseable.
* A node of a compared type that really did go away is still reported `_removed`, and config drift on a compared
  type is unaffected — both pinned by tests.
* NULL `covered_types` (a snapshot from before this release) falls back to the types its own rows hold: unknown,
  not empty.

An independent review of that first draft found three more ways it fell short of its own claim. All three are
fixed here, and each is now a test:

* **The "not compared" note was derived from the collectors that FAILED** — but in the case this exists for, a
  narrower baseline than last time, nothing fails. Both surfaces went silent about the VMs while the computed
  scope was thrown away. Each scan now records the scope it actually achieved (`snapshots.diff_scope`), and
  `list_drift_events`, `vmware-harden drift` and the scan's own output all read the note from it.
* **A deletion straddling a narrower scan was reported by nobody, ever.** Drift compared only the immediately
  prior snapshot, so scan 1 (with VMs) → scan 2 (host-only) → scan 3 (VMs, one genuinely gone) lost that
  deletion permanently. Each node type is now compared against the most recent prior scan that actually
  collected **that type**.
* **`covered_types` came from the baseline's `applies_to`, not from what the collector wrote**, so a collector
  answering with an empty list — a permission-filtered read is indistinguishable from an empty estate — still
  turned last scan's VMs into deletions: the original symptom through a door the first fix left open. Row counts
  are now recorded per type (`snapshots.collected_counts`); a type that came back with zero rows is
  **not compared at all — `unconcluded`, in both directions, and said out loud**. (A first draft still listed
  such a type as `compared` while silently dropping its events: one type in two buckets, caught by a seventh
  review.)
* A missing collector dependency keeps its remedy (`uv tool install "vmware-harden[collectors]"`) in the recorded
  reason. Previously the teaching error survived only when *every* collector failed; a partial scan kept a bare
  `ModuleNotFoundError: No module named 'pyVim'`.
* `collection_record` answers "unknown" instead of raising on a database written before these columns existed and
  opened read-only, the same guard `checks/coverage.py` already has.

A third review found that the fix above had itself become the hole it closed. Also fixed here:

* **A scan that read zero rows is never the scan a change is measured against.** It qualified as a base, and its
  own removals were deliberately left unconcluded, so a VM deleted between the last real read and now escaped
  both scans — the reported defect again, silent this time. The walk now skips such a scan and keeps going back.
  This holds for **both** directions: an attempt to allow zero-row bases for additions only reported a surviving
  VM as newly added, because the only evidence for "new" came from a read that measured nothing.
* **After a zero-row read, the first scan that really reads the type claims no change.** It is the first
  reliable read, not an estate that just gained nodes; the scope says so.
* **Running out of the search window claims nothing about the estate.** The walk back is bounded (100 snapshots
  of that target). Exhausting it without a base is reported as `no_base_in_window`, naming how many scans were
  searched and saying that whether the type was never collected or last collected further back **cannot be told
  from here**. Both of the confident labels were tried first and both were false in some case: "first scan to
  collect" asserts a first collection an unread scan may contradict, and the first wording of this one implied
  the opposite. "First scan to collect" is now used only when every prior scan was actually read.
* **One reason per type, from one table.** Every type is in exactly one bucket — compared, unconcluded, or one
  of the no-base labels (first collection / first read with rows / no base within the window), the last three
  chosen by a single classifier with an asserted precedence, after four rounds in which patching the choice
  inline produced a label that was false in some combination — including a type whose own row count was zero
  being announced as "the first read with rows". A zero-row read outranks everything, window exhaustion
  included: it concludes nothing an exhausted window could change.
* An explicitly empty `covered_types` (`[]`) stays a recorded fact — "this scan collected nothing" — rather than
  collapsing into the unknown case and being re-derived from whatever rows the snapshot holds.
* The diff no longer carries an unconditional bypass for nodes it cannot type. That bypass existed only so unit
  tests could seed `node_state` without a `nodes` row; those fixtures now write both, the way a collector does.
* The per-type base search caches each snapshot's collected types and row counts for the duration of one diff;
  it previously re-queried them per candidate per type (~200 queries a scan, each a JOIN on an upgraded
  database).

## v1.10.9 — CLI reads are audited

No CLI read wrote `~/.vmware/audit.db` — only MCP calls and CLI writes (`@guarded`) did. A live
`vmware-aria resource list` left the audit row count unchanged while the same read over MCP added a row.

Every CLI command that reaches vCenter now passes the same `guard()` as its MCP twin and writes one
audit row under that tool's name (4 commands, `@audited`). Commands that reach nothing remote say so, with a reason (9, `@cli_local`).
A family gate now fails any CLI command that declares none of `@guarded` / `@audited` / `@cli_local`.

**Behaviour change:** a deny rule in `~/.vmware/rules.yaml` whose `operations` name a read tool now stops
that CLI command too, as it already stopped the MCP call.

Requires `vmware-policy>=1.15.0`.

## v1.10.8 — reports say which scan they read

**Reports say which scan they read, and warn when later scans failed.** A failed scan is marked
`failed` and kept out of reports — correctly — so `vmware-harden report` then shows the last scan
that completed. It did not say which one: on the lab, two scans failed on 2026-09-14 and the report
printed 2026-08-30's violations with no id, no date and no mention of the failures. The text report
and the drift view now open with `Snapshot <id> · <target> · finished <time UTC>` and a `WARNING:`
line when later scans of that target did not complete; the JSON report and the `list_violations` /
`list_drift_events` MCP tools carry a `snapshot` block (`id`, `target`, `finished_at`,
`later_unfinished`, `headline`, `note`). The JSON report gains a key; nothing is removed.

## v1.10.7 — OpenClaw can load the skill, and every shipped launch can scan

**The plugin, the uvx example and the container image could not scan.** `scan` reads the
estate through sibling skills that only the `collectors` extra installs. The README's install
command carries it; three launch paths did not — the Claude Code plugin's `.mcp.json`
(`uvx --from vmware-harden==X`), `examples/mcp-configs/uvx-fallback.json`, and the `Dockerfile`
(`uv pip install .` — the image the setup guide offers for container hosts such as Smithery). Each started a server whose first
`scan_target` failed with `CollectorDependencyError`. All three now install
`vmware-harden[collectors]`; a regression test pins each. The MCP Registry entry cannot name an
extra, so a registry client still gets a server without collectors — the setup guide says what
to do instead.

**`VMWARE_HARDEN_DB` now does what the docs said.** SKILL.md, the setup guide, `smithery.yaml`,
the Docker example and every MCP example config named it as the Twin database override, and no
code read it: the MCP server, the CLI and `doctor` always used `~/.vmware-harden/twin.duckdb`, so a
Smithery `db_path` or a container's `-e VMWARE_HARDEN_DB=…` was ignored without a word. Every
reader now takes `--db`, then `VMWARE_HARDEN_DB`, then the default, with `~` expanded. If you set
the variable and your scans landed in the default file, they will now go where you pointed.

**The `anthropic` dependency ceiling is now `<2.0`** (was `<1.0`), so installs resolve alongside
current SDK releases. The advisor's calls are unchanged.

**OpenClaw could not show this skill to the model.** `metadata.openclaw.requires` listed
config *file paths* under `requires.config`, which OpenClaw reads as `openclaw.json` keys that
must be truthy — so the skill was "needs setup / not visible to the model" whatever was on disk
(verified on OpenClaw 2026.6.35). `requires.env` named an optional override and `requires.bins`
demanded a CLI that a plugin install (uvx) never has. `requires` is now `anyBins: [<cli>, "uvx"]`;
the variables are still declared, under `optional.env`.

**Install commands in the skill pin this release.** ClawHub reviews SKILL.md and references/,
not the package they install, so an unpinned `uv tool install` vouched for code nobody reviewed.
Every install command for this package in the skill now names this version.

## v1.10.6 — the test suite runs on a non-UTF-8 machine, and the guardrail tests with it


**The suite now runs on a cp936 machine.** Round 3 of the VCF 9 field testing ran
on Windows Server 2025 with locale cp936. Across the family four repos' suites --
1687 tests -- never executed at all, dying at collection reading our own UTF-8
sources, and 101 more failed the same way. Most of those were the tests that
verify the destructive-operation guardrails: the guardrails were fine, the tests
that check them could not open a file. On the UTF-8 CI every one of them was
green. A security test that cannot run is not a security test.

Every text read and write here names its encoding now, `tests/` included -- the
previous round fixed only the package, which is why this came back. A gate in
`family_smoke` scans both trees by AST, and the whole family's suites were re-run
under an ASCII locale to confirm: 15 of 15 green, from 1 of 15.

**`--help` no longer dies on a console that cannot encode it.** On any console
whose encoding cannot carry the characters in our own help text, `--help` exited
with a `UnicodeEncodeError` traceback -- unavailable exactly on the machines
where it is most needed. Four repos were affected; the handler is now relaxed in
all fifteen so a glyph degrades instead of killing the command.

**Its environment resolver no longer answers for other skills.**
`set_environment_resolver` wrote one process-global slot and twelve servers
registered into it at import time, so the last one won for all of them --
measured taking a `freeze-production-writes` rule from DENY to ALLOW on another
skill's production target. Registration is keyed by skill now (requires
vmware-policy 1.12.0).

**Unknown tool arguments are refused instead of dropped.** The schema declared
`additionalProperties: false` and the runtime accepted them anyway, so a filter
argument whose name a model guessed wrong returned the *unfiltered* result with
nothing to indicate anything had been discarded. Fixed in vmware-policy 1.12.0
and in force here.

Requires vmware-policy 1.12.0.

## v1.10.5 — the doctor counted baselines it had never opened

Baselines are read as UTF-8, and the doctor counts the ones that parse. On a
cp936 host all nine shipped baselines failed to load — including the 等保 2.0
baseline, the one that exists for that locale — while `doctor` reported "9
loaded", because it was counting filenames it had never opened.

**The `vmware-policy` floor moves to >=1.11.0.** Policy 1.11.0 stops the engine
failing open: on a host whose locale is not UTF-8, reading `rules.yaml` raised a
decode error that was swallowed, and a `freeze-production-writes` rule came back
ALLOW. No new API is used here, so the floor could have stayed — it is raised
because leaving it low means a user resolving 1.10.0 keeps the permissive engine
and the fix never reaches them. One behaviour travels with it: on a host whose
rules file cannot be read, operations move from all-allowed to all-denied.
`VMWARE_POLICY_DISABLED=1` is checked above the rules, so the escape hatch does
not itself depend on them loading.

Also in this release: the suite no longer appends to the operator's real
`~/.vmware/audit.db`. It held over 30,000 rows dominated by tool names nobody
had invoked, including 1,400 entries for a destructive operation that never
happened — an audit trail carrying test fiction cannot answer the question it is
kept for.

## v1.10.4 — the schema an agent reads now carries the descriptions

Parameter descriptions reach the JSON schema for the first time. An MCP client
sees the schema, not the docstring, and this repo's coverage of `description`
and `additionalProperties` was 0% — while nearly every parameter was already
described in an `Args:` block no client ever receives.

Measured on a real VCF 9.1 estate, the gap produced a silent failure with no
error at any stage: a parameter name guessed wrong is discarded and the tool
returns the full unfiltered result; a value guessed wrong (`power_state=
"running"`) returns 0 rows where there were 11.

vmware-policy 1.10.0's `describe_tool_parameters` copies what is already
written, so the docstring is now load-bearing and the two cannot drift apart. It
removes the `Args:` block from the description once copied — both travel in
every `tools/list` response, so leaving it bills the same sentences twice
against the manifest's token budget. `additionalProperties` is closed: an open
schema is room for a model to invent arguments that are then silently
discarded, which is the other half of the same failure.

**The `vmware-policy` floor moves to >=1.10.0.** Older releases have no
`describe_tool_parameters`, and resolving one gives an ImportError at server
start rather than a missing feature.

Also in this release: every tool parameter is documented for the first time, and
the docstrings that now feed the schema were written by reading the code rather
than the parameter names.

## v1.10.3 — a compliance report that certified four machines it could not talk to

Found against a real VCF 9.1 estate where four of eight ESXi hosts were
`notResponding`.

**The STIG/BSI scan reported 8 HIGH violations that were never observed.**
vCenter answers `config.option`, `config.service` and `config.product` for a
host it has lost contact with, out of its own cache, with no error and no
marker — so the collector wrote last-known values into `nodes.attrs`, the
baseline SQL read them as measurements, and the same host appeared in both the
violations list and the missing-data list at once. A compliance report's whole
claim is that it looked.

The engine already knew the right answer — a node whose attributes are absent is
a gap, not a pass — and it never fired, because the attributes were not absent,
they were stale. Unreachable hosts now keep only their identity and their
connection state. That alone moves the phantom rather than removing it
(`syslog_remote_host IS NULL` fires on a host with no data at all), so such a
node is marked unmeasured and the runner refuses findings against it — unless
every attribute the rule reads is one the record still carries. "This host is
not responding" is a real finding about an unmeasured host; "this host has no
remote syslog" is not. Twelve violations became six, all on the reachable host,
which has the identical configuration and is still flagged.

**`scan_target` wrote six lines of progress to stdout**, which under MCP stdio
is the exclusive JSON-RPC channel — protocol frames were being corrupted in a
real session. Progress now goes to a caller-supplied sink: the CLI passes its
echo, the MCP path passes nothing, and the *default is silence*, because
forgetting on a terminal loses text while forgetting on the MCP surface breaks
the protocol. The guard captures file descriptor 1 around a real dispatch of
every tool, so a C-level write counts too.

**`doctor` checked none of the things it was offered as the remedy for.** Seven
messages point at it, several reached by a scan that failed on connectivity,
credentials or a wrong target name — and it checked no target, no connectivity
and no authentication, then printed "All checks passed". It now lists the
configured targets and logs into every one of them, with `--target` to check
just one.

**The collector install instruction did not work when followed.** The error said
`uv tool install vmware-aiops`, which creates a separate environment harden
cannot import from — so following it failed identically. Every remedy now says
`uv tool install "vmware-harden[collectors]"` and explains why, verified in a
sandboxed tool directory. The commands live in one module so the regression ties
each *printed* remedy to the extras in the built metadata.

Also: two lab-marked integration tests carried stale assertions (a singular
collector label, and a JSON report that has been an object since v1.9.0), both
reproduced at unmodified HEAD against a live vCenter before being rewritten.

## v1.10.2 — NTP, SSH and firewall are collected now, so their rules are judged

A real compliance scan reported "16 of 20 rules could not be evaluated", each
naming the fact it wanted: `no collector writes host.ntp_enabled`,
`host.ssh_running`, `host.firewall_enabled`. The baselines already declared where
each comes from — `baselines/vocabulary.py` names
`HostServiceSystem.serviceInfo.service[ntpd].running` and its siblings — so what
was missing was the collector, not the design.

Six attributes now come from the same batched PropertyCollector pass that
already fetched the STIG advanced settings, so this costs no extra round trip:
`ntp_enabled`, `ntp_service_policy_on`, `ntp_servers`, `ssh_running`,
`ssh_enabled`, `firewall_enabled`.

Nine rules across five frameworks moved from "cannot be evaluated" to judged —
CIS ESXi 8.0, BSI IT-Grundschutz, 等保 2.0 level 3, and PCI-DSS 4.0. On the CIS
subset that is 16 unevaluated down to 12; across all builtin baselines, 29
evaluable rules up to 38.

**A fact that could not be read is still omitted, never defaulted.** ESXi reports
the services it has, and a build without ntpd simply omits it; writing
`ntp_enabled: false` there would report a violation for something nobody
measured, which is the defect v1.9.0 was released to remove. `ntp_servers` is
the one place empty means something — time sync configured with nothing to sync
to is a finding — so `[]` is recorded and only an unreadable `dateTimeInfo` is
omitted.

Verified against a live vCenter 8.0.3: all six facts populated from the real
host (NTP running against 192.168.60.74, SSH stopped, firewall on), and the four
newly-live CIS rules judged against that data rather than against nothing.

### Also in v1.10.2 — three findings from the MCP-side hardware round

- **`scan_target` no longer writes to stdout.** Under the MCP stdio transport
  stdout is the JSON-RPC channel, and the scan's six progress lines were landing
  inside protocol frames — reproduced as frame corruption in a real session.
  Progress now goes to a caller-supplied sink: `vmware-harden scan` passes one
  and prints exactly what it always printed, the MCP tool passes none and is
  silent. All eight tools are swept by a test that captures file descriptor 1.
- **Install instructions name `vmware-harden[collectors]`.** Every message that
  told a user to run `uv tool install vmware-aiops` was an instruction that
  fails when followed: `uv tool install` isolates each tool's environment, so
  the collector landed where harden cannot import it from. The doctor, the
  scan's `CollectorDependencyError`, the pilot client, both READMEs, SKILL.md
  and the setup guide now name the extra that installs into harden's own
  environment.
- **`vmware-harden doctor` stops calling it a pass while a collector is
  missing.** "All checks passed (5 warning(s))" is now "No errors. 5 warning(s)
  above — each names something harden cannot do until it is resolved." Exit code
  is unchanged (0 unless there is an error).

The two `lab`-marked regressions, which only run against a real vCenter, were
themselves stale and failed on the estate: the scan progress line says
"Collected 1 host entities" (singular) where the test looked for `hosts`, and
the JSON report has been `{"violations": …, "coverage": …}` since v1.9.0 where
the test still required a bare list. Both now assert what the code does, and
pass against a live vCenter 8.0.3 and a standalone ESXi.

## v1.10.1 — teaching messages arrived under a stack trace

`vmware-harden scan` against a host missing a collector dependency printed a
Rich traceback, with the useful part underneath it: which package is missing,
the command to install it, and the fact that the snapshot was marked failed and
excluded from reports so it cannot be mistaken for a clean scan.

Nine of the family's fifteen repos wrap their CLI so a domain error prints as
one line. This one exposed the Typer app directly as its console script, so
there was nowhere for that to happen. Adds a `main()` wrapper.

Only `CollectorError` and `CollectorDependencyError` are translated — a
`NameError` is a bug in this codebase and dressing it up as user-facing advice
would hide it. `KeyboardInterrupt` exits 130 with one line: a scan runs for
minutes, and interrupting one is a decision, not a crash.

Found by running a real compliance scan against a live vCenter.

## v1.10.0 (2026-08-13) — 按节点判定：规则跑了，不等于每台主机都被判定了

> **v1.9.0 修的是「没人采集这个属性」。这一版修的是「采集了，但这台主机上是空的」。**
> 合规率会再降一次。同样是修正，不是回归。

### 发生了什么

v1.9.0 之后，一条规则只要它读的每个属性都有采集器声明产出，就会被执行，结果算数。
**这个判定是规则级的。** 属性声明了、采集器也真跑了，但在**某一台**主机上取回空值时
（主机失联、扫描账号权限不足、该 ESXi 版本没有这个设置），规则对那台主机匹配 0 行——
而 0 行，还是被当作通过。

和 v1.9.0 修掉的是同一个形态，低一层：

```
规则级（v1.9.0 修）  没有采集器产出 password_quality_control  → 规则不执行，记 undetermined
节点级（本版修）      采集器产出了，但 esx-02 上取回 "N/A"     → 规则执行了，esx-02 静默通过
```

`list_hosts` 属性取不到时返回字符串 `"N/A"`。v1.9.0 把基线里 50 处 `CAST` 改成
`TRY_CAST`，避免一台主机的 `"N/A"` 抛异常终止整次扫描——但改完之后那台主机的值变成
NULL、规则不匹配，**它就静默通过了**。这一版补上的正是这半边。

### 你会看到的变化

```
# 此前

<!-- weekly-highlights:2026-12-07:start -->
## This week — 7–13 December 2026

Based on main and published releases at the time of this update.

- Released 1.20.2 and 1.21.0: separate exposure, mitigation, patch and baseline facts; preserve unknown/stale/cache-failure states and offer unverified KEV drafts without adding guessed fixes.
- Added two matrix-sourced advisory entries covering four unique CVEs; unmapped branches stay unknown. Retired the unused drift engine and bounded scan notes while retaining structured evidence.
- Added the local-only report hyperarmor-context command. Its input is unverified fleet context; it proves no mitigation or running fix. The MCP surface remains eight tools.

### 中文

- 发布 1.20.2 与 1.21.0：分开呈现暴露、缓解、补丁和基线事实，保留未知、过期与缓存失败状态；提供未核验 KEV 草稿，不编造修复版本。
- 按两份响应矩阵补充公告条目，共涉及四个唯一 CVE；未映射分支保持未知。移除闲置漂移引擎，限制扫描提示长度并保留结构化证据。
- 新增仅处理本地文件的 report hyperarmor-context 命令。输入仅是未核验机群上下文，不证明缓解或运行时修复；MCP 仍为八个工具。
<!-- weekly-highlights:2026-12-07:end -->

No violations among the rules that could be evaluated.
16 of 20 rules could not be evaluated — ...

# 现在
No violations among the checks that could be made.

16 of 20 rules could not be evaluated — ... 6 of 8 per-node checks could not be
made across 2 node(s): the rules ran, but the values they read were missing on
those nodes, so those nodes are unknown rather than compliant.
Not evaluated:
  cis-esxi-2.1.1   no collector writes host.ntp_enabled
  ...
Not judged on these nodes (data missing):
  cis-esxi-2.2.1   esx-02    esxi_build
  cis-esxi-3.1.1   esx-02    syslog_remote_host
  ...
```

两份清单对应的处理动作不同，所以分开列：上面那份等采集器补齐，下面那份查那台节点的
连通性与扫描账号权限。

`coverage` 块新增字段（CLI JSON / MCP `list_violations` / `scan_target` / web 一致）：

| 字段 | 含义 |
|---|---|
| `node_checks_evaluated` / `node_checks_undetermined` / `node_checks_total` | 按 `(规则, 节点)` 计的判定对数。一台主机缺一个属性、四条规则读它 = 4 对未判定 |
| `nodes_affected` | 出现缺口的**不同节点**数（上面那三个是判定对数，不是主机数） |
| `undetermined_node_checks` | `[{rule, node, missing}]`，分页，配 `undetermined_node_checks_truncated` |
| `rules_without_targets` | 规则跑了、无违规、但它那个类型一个节点都没有——「0 违规」覆盖的是空集 |
| `node_tracked` | `false` = 该快照由 1.10.0 之前的版本扫的，没量过按节点 |

**`coverage.complete` 的含义变严**：现在还要求「每条跑了的规则在其作用域内的每个节点上
都得出了结论」，且要求 `node_tracked`。1.9.0 扫出来的旧快照会显示为 not complete —— 那不是
它变差了，是它从来没量过这一维度。重扫即可。

### 判定规则（三条容易搞反的）

- **空字符串不是缺失。** `syslog_remote_host = ''` 是采到的真值，含义是「没配远程 syslog」——
  正是若干规则要抓的违规。按 falsy 判会把发现压掉，等于用一个假合规去修另一个假合规。
- **已被判为违规的节点不算缺口。** 它的结论已经确定，缺别的属性改变不了这一点。
- **不读任何属性的规则没有按节点缺口。** estate 级 absence check（`WHERE NOT EXISTS`）
  断言的是「哪些行存在」，不是某一行的内容；它在空 estate 上 fire 也是判定了，不进
  `rules_without_targets`。

### 升级

自动。首次以读写方式打开旧库时，`rule_outcome` 会补上两列
（`nodes_in_scope` / `nodes_undetermined`），并建 `rule_node_gap` 表。旧行保持 NULL —— 这个
NULL 是承重的，它把「没量过」和「量过、零缺口」区分开，**不要回填成 0**。
web dashboard 以只读方式打开，无法迁移；它对未迁移的库如实报 `node_tracked: false`，
而不是报「全覆盖」。

### 这一版**不**保证的

按节点判定回答的是「这台主机上，这条规则读的值存在吗」，**不**回答值是否正确。
STIG 那 12 个 advanced setting 的真机验证仍然必须（BACKLOG `[BV-harden]`）——本版保证的是
采集路径回空时会显示为「未判定的主机」而不是一份干净报告。

### 变更清单

- 新增 `vmware_harden/checks/nodescope.py`；新增 `rule_node_gap` 表 + 索引；
  `rule_outcome` 加 `nodes_in_scope` / `nodes_undetermined`（带 `information_schema` 探测迁移）
- `Evaluability` 携带已解析的 node type 与属性集，运行器不再二次解析同一段 SQL
- `Coverage` 增加节点维度；`complete` 加两个条件；`summary_line()` 由一句变为按需分句
- 呈现面：CLI `scan` / `report`（text + json）、MCP `list_violations` / `scan_target`、
  web summary + violations 页
- 测试：新增 `tests/eval/regression/test_node_level_outcomes.py`（16 例），全仓 480 passed；
  9 个缺陷注入变异测试全部变红；ruff 零新增；bandit 0 Medium+

---

## v1.9.0 (2026-08-12) — 合规判定诚实化：76/99 条规则此前静默报「合规」

> **⚠️ 升级后你的合规率会下降。这是修正，不是回归——此前的高合规率是假的。**

### 发生了什么

harden 的 99 条内置规则中，**76 条引用了任何采集器都不产出的 `nodes.attrs` 键**。
这类规则的 SQL 匹配 0 行，而引擎把「0 行」当作「全部合规」——于是它们为**从未真正检查过**的
配置签发合规结论。其中 74 条静默通过（假阴性，危险），2 条恒报违规（噪音）。

唯一健康的是 STIG 基线（12/12），因为只有它有 parity 测试——而那个测试**只加载它自己**，
其余 7 个基线从未被检查过。

复现方式（不依赖真机）：把每条规则 SQL 里的 `$.<attr>` 按其 `WHERE type='<node>'` 作用域，
与该节点采集器实际产出的键集合比对。

### 你会看到的变化

**扫描与报告**

```
# 此前
Found 0 violations against cis-vmware-esxi-8.0-subset
No violations.

# 现在
Found 0 violations against cis-vmware-esxi-8.0-subset
  16 of 20 rules could not be evaluated — no collector provides the data they
  check, so their result is unknown, not compliant.

No violations among the rules that could be evaluated.
Not evaluated:
  cis-esxi-2.1.1   no collector writes host.ntp_enabled
  ...
```

**⚠️ JSON 报告结构变更（破坏性）** — `vmware-harden report --format json` 从裸数组
改为对象：

```json
{"violations": [...], "coverage": {"evaluated": 4, "undetermined": 16,
 "total": 20, "tracked": true, "complete": false, "undetermined_rules": [...]}}
```

遍历顶层数组的脚本需改读 `["violations"]`。这个破坏是**刻意的**：数组让调用方无法区分
「没有问题」和「几乎没检查」——两者都是 `[]`。

**MCP** — `list_violations` / `scan_target` 新增 `coverage` 与 `note` 字段。
agent 读到 `violations: 0` 时不再能单独据此判定合规。

**Web** — 面板显示「已判定 N / 共 M 条规则」；违规页把
"the estate is fully compliant" 换成部分覆盖横幅 + 可展开的未判定清单。

### 修好的规则（9 条，现在真的会判定）

| 问题 | 规则 |
|---|---|
| `$.source`/`$.destination` → 采集器实为 `sources`/`destinations`（复数） | `pci-r1-1`, `nis2-rm-2`, `db-l3-net-2` |
| `action` 比较用小写，NSX 返回大写 | `pci-r1-2`, `nis2-net-1`, `db-l3-net-1`, `pci-r1-1`, `db-l3-net-2` |
| `$.build` → `$.esxi_build`（字符串，需 CAST） | `cis-esxi-2.2.1` |
| `tools_running` 布尔 → `tools_status` 枚举 | `scg-vm-3`, `db-l3-vm-1` |

同时删除了 `DENY` —— NSX 没有这个 action（合法值仅 `ALLOW`/`DROP`/`REJECT`/`JUMP_TO_APPLICATION`）。

### 仍无法判定的 70 条（等待采集器）

这些规则的意图有效，但没有采集器提供它们检查的数据。**它们此前一直报「合规」。**

- **bsi-itgs-basisabsicherung-vmware** — 9 条: bsi-itgs-malware-1, bsi-itgs-malware-2, bsi-itgs-malware-3, bsi-itgs-server-1, bsi-itgs-server-2, bsi-itgs-server-3, bsi-itgs-server-4, bsi-itgs-server-6, bsi-itgs-server-7
- **cis-vmware-esxi-8.0-subset** — 16 条: cis-esxi-2.1.1, cis-esxi-2.1.2, cis-esxi-2.2.2, cis-esxi-3.1.2, cis-esxi-3.1.3, cis-esxi-4.1.1, cis-esxi-4.1.2, cis-esxi-4.1.3, cis-esxi-5.1.1, cis-esxi-5.1.2, cis-esxi-6.1.1, cis-esxi-6.1.2, cis-esxi-6.1.3, cis-esxi-7.1.1, cis-esxi-7.1.2, cis-esxi-8.1.3
- **dengbao-2.0-level3-vmware** — 15 条: db-l3-data-1, db-l3-host-1, db-l3-host-2, db-l3-host-3, db-l3-host-4, db-l3-host-6, db-l3-host-7, db-l3-host-8, db-l3-host-9, db-l3-net-3, db-l3-net-4, db-l3-net-5, db-l3-policy-1, db-l3-vm-2, db-l3-vm-3
- **eu-nis2-vmware** — 10 条: nis2-ac-1, nis2-ac-2, nis2-ir-1, nis2-ir-2, nis2-ir-3, nis2-net-2, nis2-net-3, nis2-rm-1, nis2-rm-3, nis2-sc-1
- **pci-dss-4.0-vmware** — 6 条: pci-r10-2, pci-r2-1, pci-r2-2, pci-r7-1, pci-r8-1, pci-r8-2
- **vsphere-scg-v8-subset** — 14 条: scg-enc-1, scg-enc-2, scg-host-1, scg-host-2, scg-host-3, scg-host-4, scg-host-5, scg-net-1, scg-net-2, scg-net-3, scg-vm-1, scg-vm-2, scg-vm-4, scg-vm-5

需要补的采集项按批次排在 `design/LLD-harden-baseline-collector-contract.md`
（lockdown / SSH 状态 / NTP / ESXi 防火墙 / secure boot / TPM / vSwitch 安全策略 / 加密 / AD 加域 等）。

### 防止复发

- **`vmware_harden/baselines/vocabulary.py`** — 规范属性词汇表，65 条按
  `(节点类型, 属性名)` 复合键（`encryption_enabled` 同时属于 VM 和 datastore，
  按名字全局索引会判错）。17 条 ACTIVE / 48 条 PENDING，每条 PENDING 记录采集来源。
- **三层契约测试**（CI）：① 引用的属性必须已声明 ② 比较的字面量必须在值域内
  ③ 待采集规则必须与冻结清单双向精确匹配（修好一条就必须划掉，清单不会腐化成永久豁免）。
- **运行时拒绝执行**（保护 CI 看不到的外部基线）：不可判定的规则**不执行**，
  记入新的 `rule_outcome` 表。该表独立于 `violation`——写进去会静默改变
  web / MCP / advisor 全部既有查询的返回。

### 兼容性

- 旧快照（无 `rule_outcome` 记录）报告为 `tracked: false`，**不**当作全覆盖——
  「不知道」不等于「都判定了」。重新扫描即可获得覆盖率。
- `violation` 表结构未变，既有查询不受影响。

---

## v1.8.9 (2026-08-06) — vSphere 9 / VCF 9 STIG-aligned baseline + catalog tools (experimental, collector-pending)

Adds a vSphere 9 / VCF 9 STIG-aligned host baseline and two read-only MCP tools
for inspecting and routing it. This is **content sync, not an API wrapper**: VCF
Operations 9.1 Automated Configuration Compliance (ACC) / Security Posture
Management (SPM) is UI- and schedule-driven with a paid Salt engine and exposes
**no public compliance REST API** — the VCF Operations 9.1 OpenAPI (343 paths)
has zero Compliance / Benchmark / Baseline / Posture / Scan / Remediation
classes. There is nothing to wrap, so harden keeps its own DuckDB-persisted
scan engine and aligns its rule catalog with the open-source DISA/DoD STIG
content instead. For continuous, fleet-wide enforcement and automated
remediation, use VCF Operations SPM/ACC (UI); harden is the API-scriptable,
cross-target **point-in-time** scanner for CI and agent workflows.

### Added — `vsphere-stig-v9-subset` baseline (12 host controls) ⚠ EXPERIMENTAL

A rule-bearing STIG-aligned baseline of **12 ESXi host advanced-setting
controls**: account lockout / unlock time, password quality + history, DCUI
access, ESXi shell / DCUI idle timeouts, MOB disabled, shell-warning
suppression, guest BPDU blocking, and remote syslog. Each rule maps to the
**public, documented ESXi advanced-setting key** it governs (e.g.
`Security.AccountLockFailures`), evaluated with a declarative SQL check against
the twin — the same mechanism as the CIS / SCG subsets. Rule ids use harden's
own `stig-esxi9-<control>` namespace; they are **not** invented DISA V-IDs /
STIG-IDs (`ESXI-90-000xxx`), which would require cross-referencing the published
XCCDF. `baseline list` now returns **9 ids / 99 rules** (7 rule-bearing sets +
2 v9 aliases).

**Marked `status: experimental-collector-pending`.** The checks read host
advanced settings that a new collector pass fetches, and **that fetch is
verified at the code level only, not against a live 9.1 appliance** (see the
caveats below). The `status` field is surfaced through `list_baselines` and
`describe_stig_content_sync` so a scan self-declares that its STIG results are
not yet authoritative.

### Added — STIG advanced-settings host collector (real-hardware-gated)

The host collector gained an advanced-settings enrichment step: one batched
PropertyCollector pass over `config.option` per host (a single server-side call
for the whole fleet, not an `OptionManager.QueryOptions` round-trip per host —
踩坑 #31), reduced to the twelve snake_case `nodes.attrs` keys the STIG rules
read and merged into each host record. The pure reducer
(`_advanced_settings_to_attrs`) is unit-tested offline; the live
connect-and-fetch wrapper (`_fetch_advanced_settings`) is **REAL-HARDWARE-GATED
and exercised only against a live vCenter/ESXi.**

### Added — two read-only MCP tools + `vmware-harden stig` CLI (MCP 6 → 8)

- `list_stig_controls` — the STIG baseline's controls as a flat, paginated
  catalog `{id, title, severity, category, advanced_setting}`.
- `describe_stig_content_sync` — states that no compliance API exists, names the
  open-source STIG content sources harden syncs against, explains the
  InSpec→rule mapping mechanism, and routes continuous enforcement to SPM/ACC.

Both are `[READ]`, parse local baseline YAML only (no database, network, or
compliance API), and are audited via `@vmware_tool`. All **8 MCP tools remain
read-only** with respect to vSphere/NSX (verified: `mcp.list_tools()` returns 8;
SKILL.md and README updated to match — 踩坑 #34). CLI adds `vmware-harden stig
controls` / `vmware-harden stig sync-info`. The InSpec/Cinc profile importer is
**deferred** (`import_inspec_profile` raises `NotImplementedError` with a
teaching next step); hand-author or override baseline YAML for now.

### Fixed — review findings from today's Fable5 pass

- **`list_stig_controls` reported "more remaining" forever past page one.**
  `paginated()` computes `truncated = returned < total`, which is
  offset-unaware: every slice past the first page is partial, so the final page
  would still say `truncated: true` and an agent paging to the end would never
  learn it was done. The tool now recomputes `truncated` against the absolute
  position (`offset + len(page) < total`) and clears the `hint` on the last page.
- **A partial host config could abort the whole collection.** The advanced-
  settings reducer now skips a `None` option list or an entry missing `.key`
  rather than raising, so one malformed host cannot fail the fleet scan.
- **A "compliant" STIG result could be a data gap, not a pass.** If an advanced
  setting is not collected (older ESXi without the key, a permissions/version
  gap, or the fetch not yet run on real hardware), the rule's SQL matches zero
  rows and the host reports compliant. This is now (a) self-declared via the
  `status` field on the baseline and in `describe_stig_content_sync`
  (`authoritative: false` + an explicit caveat), and (b) guarded by a doc-vs-code
  parity test that fails CI if any STIG rule reads a `nodes.attrs` key the
  collector cannot populate (形态 #6 / #1).

### Verification honesty — what is and isn't proven

- **Verified at the PATH / OpenAPI level, not against a live 9.1 appliance.**
  The "no public compliance API" fact is pinned against the VCF Operations 9.1
  OpenAPI in `tests/eval/spec/vcf91_compliance.py` (a one-line reverification is
  documented there). The STIG advanced-setting keys are public, stable, and
  cross-checked against a verified-settings allowlist — but the end-to-end
  **collect → evaluate** path has not been run against a real vCenter/ESXi 9.1.
- **The collector fetch is real-hardware-gated.** Treat STIG scan results as
  indicative, not authoritative, until validated on your estate on first use;
  a green result may reflect an uncollected setting rather than a real pass.
- Regression coverage: baseline discoverability + pinned 12-rule count, every
  control maps to a verified advanced setting (anti-phantom), source is a
  verified content source, no hallucinated compliance-API path fragment anywhere
  in the package, offset-aware pagination, and the experimental-status marker.
  No feature is claimed beyond what these tests exercise.

## v1.8.8 — moved to vmware-skills org + MCP Registry namespace io.github.vmware-skills/vmware-harden

Repo transferred from github.com/zw008 to github.com/vmware-skills (redirects preserve old links).
MCP Registry server renamed to `io.github.vmware-skills/*`; the old `io.github.zw008/*` entry is deprecated.
All in-repo links updated. No functional code change on this line beyond the org move.

## v1.8.7 (2026-07-21) — the live-scan collectors actually work now; read-only switch removed

Harden rejoins the family at v1.8.7 (there was no 1.8.6). The headline is a real
bug fix: every scan collector has been importing a module that does not exist.

### Fixed — collectors repaired: each imported a module path that never existed

`vmware-harden scan` collects host / VM / datastore / DFW posture into the Twin
through four collectors. Each imported a **fabricated** module path — e.g.
`vmware_aiops.ops.host_inventory` (the real module is `vmware_aiops.ops.inventory`)
and `vmware_nsx_security.ops.dfw_inventory.list_dfw` (no such symbol at all). The
collectors have been dead since they were first committed: every unit test patched
the fetch seam, so the broken import never ran under test and three layers of
checking all reported green over it.

This release repoints all four to the real inventory functions and makes them
actually collect:

- **hosts / VMs / datastores** connect through the sibling skill's own
  `ConnectionManager` (reusing its `~/.vmware-<skill>/config.yaml`), call the real
  inventory function, and stamp each record with the stable `id` the Twin needs
  (VM `config.uuid`; host / datastore name, unique per vCenter). VM collection
  defeats aiops' auto-compaction so `uuid` is never dropped.
- **DFW** assembles sections + rules from `list_dfw_policies` / `list_dfw_rules`,
  paging past the default 50-item cap so a compliance scan is not silently truncated.

The sibling skills are declared as an optional `collectors` extra — install
`vmware-harden[collectors]` on a host that will scan a live estate (scan reports a
teaching error naming the missing package otherwise). A guard test
(`test_collector_imports_resolve`) now executes the real import path so a
fabricated module can never ship silently again; reshape unit tests pin the
`id`/`name` contract offline.

> **Verification note.** The pure reshape/pagination logic is unit-tested offline.
> The live connect-and-scan path runs only against a real vCenter/NSX
> (`test_lab_scan.py`, skipped without `VMWARE_HARDEN_LAB_TARGET`) — validate it
> against your estate on first use.

### Removed — the skill-level read-only switch and approval tiers

Harden joins the family v1.8.7 change: the `read_only` switch (and
`VMWARE_HARDEN_READ_ONLY`) plus the approval-tier / declared-environment gates are
removed. Harden's scan/report/suggest path is read-only by design regardless; to
run any skill read-only, give it a read-only vCenter/NSX service account (RBAC).
The `environment` field survives only as an optional label a `deny` rule may match.

### Added — offline / air-gapped install docs

The README now covers installing from source and building wheels for an air-gapped host.

## v1.8.5 (2026-07-20) — the two fixes v1.8.4 announced now actually work

Four adversarial reviews of v1.8.4 found that both of its headline fixes were
incomplete in ways the release notes did not reflect. This release makes them
real. If you are on 1.8.4, this is the one to take.

### Fixed — a failure that was *returned* was still audited as a success

vmware-policy 1.8.4 added `report_tool_failure()` for tools that catch an
exception and return an error payload instead of raising. **No skill called it.**

Every string-returning tool therefore kept doing exactly what 1.8.4 said it had
stopped doing: writing `status=ok` to `~/.vmware/audit.db` for an operation that
failed, recording an undo token for a change that never happened, and telling the
circuit breaker the call succeeded so repeated failures never tripped it.

The surface this covered is not marginal:

| Skill | What was mis-audited |
|---|---|
| vmware-aiops | 25 of 49 tools, including **every undo-bearing write** — a failed `vm_power_on` left an undo token saying "power it back off" |
| vmware-avi | all 28 tools, including `vs_toggle` and `ako_restart` |
| vmware-storage | all 4 write tools |
| vmware-nsx | the 5 delete tools |

vmware-avi is worth calling out: before 1.8.4 its exceptions propagated and the
audit was correct. 1.8.4 caught them and returned a string, so **that release made
its audit trail worse than it had been.**

Skills whose tools already return dict payloads (vmware-monitor, vmware-vks,
vmware-aria, vmware-log-insight, vmware-harden, vmware-debug, vmware-pilot) were
already detected correctly. They gained a test proving it rather than a redundant
call.

### Fixed — narrowing `OSError` did not close the leak it was meant to close

1.8.4 narrowed the `_safe_error` passthrough because bare `OSError` let TLS and
DNS failures reach the agent with hostnames and certificate subjects in them.
That narrowing had no effect on the error it was written for:

```
ssl.SSLCertVerificationError → ssl.SSLError → OSError, ValueError
```

`ValueError` has been on every allowlist since long before 1.8.4, so a
certificate failure kept passing through — the commonest self-signed-certificate
failure in this family, carrying the hostname it was checked against. An
allowlist structurally cannot express "not this one".

Where `ssl.SSLError` can actually surface — the pyVmomi skills — it is now
reduced *ahead* of the allowlist. In the httpx skills TLS arrives wrapped as
`httpx.ConnectError`, and in vmware-avi as `requests.exceptions.SSLError`, so the
guard cannot fire there; in those skills the leak was the raw exception
interpolated into an already-allowlisted `*ApiError`, and that is now authored
text naming the config target and `verify_ssl` instead of the exception.

The missing-password error — this family's most common first-run failure, whose
entire remedy is the environment variable name it carries — keeps its message
through a narrow `ConfigError(OSError)` rather than the base class. Connection
failures are translated at the connection layer into an authored remedy that
names the target and the setting to change, with the raw detail left on
`__cause__` for the server log.

### Also fixed

- **vmware-vks**: the quickstart documented a password variable the code never
  reads — following `README.md` verbatim produced "Password not found". Five
  places, plus six references to a `doctor` command this CLI has never had, two
  descriptions promising fields the tools do not return, and eight teaching
  messages that `RuntimeError` was masking.
- **vmware-nsx**: an error cited `--route-advertisement`; the flag is `--advertise`.
- **vmware-pilot**: `get_workflow_status` told the model to call `approve` — a
  tool the read-only gate withholds — as the required next step; and a hint
  pointed at a filename that could never appear in that message.
- **vmware-aiops**: `vm_task_status` polling a *failed task* returned
  `{"state": "error", "error": ...}` from a successful read, which the new
  detection read as the call itself failing. The field is now `task_error`.
  **This is a breaking change for anything parsing that payload.**
- Several remedies that were still being cut by the 300-character cap the 1.8.4
  notes claimed to have addressed.

### Known and not fixed

`ConnectionError` remains one type from two sources in several skills — a
skill's own authored message and urllib3's `HTTPSConnectionPool(host=..., port=...)`
share it, and an allowlist cannot separate them. vmware-vks is converted; the
rest need their own domain type and are deferred rather than half-done.

## v1.8.4 (2026-07-20) — errors that teach, and tool descriptions a small model can route from

A capability eval was rolled out across the family and asked two open questions:
when a call fails, is the model told enough to fix it, and can it pick the right
tool from the description alone? Both answers were worse than anyone thought, and
in several places the reason was that the measurement was looking somewhere other
than where the model reads.

### Fixed — teaching messages were being discarded on the way to the agent

`_safe_error` reduces unrecognised exceptions to `"<Class>: operation failed."`
so raw API text, credentials in URLs and internal paths cannot reach an agent.
Its allowlist held only the builtin validation errors — so this skill's **own**
domain exceptions, the ones that exist precisely to carry a corrected next step,
had their messages replaced by their class names.

The effect was invisible from the CLI, which prints those messages in full.

The worst case was shared by nine skills: `config.py` raises exactly one
`OSError`, the missing-password error, whose entire remedy is the environment
variable name it names. An agent hitting an unconfigured target received
`OSError: operation failed.` and had nothing to act on. That is the family's most
common first-run failure, and it landed one release after the documented variable
names were corrected — so the message that would have unstuck the operator was
the one being thrown away.

The rule is now the property it always meant: **every exception this skill raises
on purpose passes through**, and only genuinely unplanned ones are reduced.
`RuntimeError` stays reduced — it is the generic catch-all and in several skills
carries raw upstream text.

### Fixed — error messages now carry the correction

Every message that reported a failure without saying how to recover was
rewritten: it names the offending value, gives an imperative remedy, and names
something concrete to act on — a tool that exists, a real CLI command, a config
file, an environment variable. Recovery becomes an instruction-following problem
rather than an inference one, which is what a weak model can still do.

Three classes of defect surfaced while doing it:

- **Remedies that were never delivered.** `_safe_error` truncates with no
  ellipsis, so a message longer than the cap loses its closing sentence
  silently. One message had been shipping at 396 characters against a 300-char
  cap — its remedy had never once reached an agent. Messages now lead with the
  remedy so a long interpolated value truncates the expendable detail instead.
- **Commands that do not exist.** One skill's error hints named a `doctor`
  subcommand it does not have.
- **Tools that do not exist.** A tool description pointed at two sibling-skill
  tools that had been renamed, and another named a tool that had moved to a
  different skill entirely.

### Improved — tool descriptions state when to use them and what to call next

The description is the API for a small model: an unstated routing rule is a
routing rule that does not exist, and a tool with no stated next hop is one the
model stops at. Descriptions now say when to prefer this tool over a sibling,
what shape comes back, the caveat that bites, and which tool to call after.

**Manifest size did not grow.** Descriptions load into every session, so the
routing clauses were paid for by cutting duplicated reference material —
repeated boilerplate, examples that restated the parameter list, and prose
copies of the pagination contract.

### Note

Every tool and CLI command named anywhere in this release was verified against
the live MCP registry and the live command tree, not against documentation.

## v1.8.3 (2026-07-20) — credentials resolve as a pair; documented env vars now exist

### Changed — version alignment

No functional change in this skill. The family release adds an env-var override for the per-target username in the credential-bearing skills; this package has no per-target credentials.

## v1.8.2 (2026-07-20) — the MCP server moves into the package namespace

### Fixed — co-installing two skills broke all but the last one

Every skill shipped its MCP server as a **top-level `mcp_server` package**. Python
has one top-level namespace, so installing any two of them into one environment let
the second overwrite the first — silently, with no error and no warning.

    uv tool install vmware-aiops   ->  49 tools   (correct)
    uv pip  install vmware-aiops   ->  27 tools   (Monitor's read-only server)

vmware-aiops depends on vmware-monitor, so this was not an edge case: **every pip
install hit it**, and the operator got 27 read-only tools where 49 were expected,
with all 35 write tools missing. Docker images, shared MCP hosts and CI runners that
install more than one skill were affected the same way.

The server now lives at `vmware_<skill>/mcp_server/`, a name only this package can
claim. Introduced 2026-02-26; it survived 70 releases because every test ran against
a single package in its own repo, where the local directory shadows site-packages —
the conflict was invisible by construction.

**Migration.** Console scripts are unchanged: `vmware-<skill>` and
`vmware-<skill>-mcp` work exactly as before, as does `"command": "vmware-<skill>",
"args": ["mcp"]` in an MCP client config. Only a direct `python -m mcp_server`
breaks; use `python -m vmware_<skill>.mcp_server`.

### Added — `references/agent-guardrails.md` in every skill

The operating rules for local and small models (Llama 3.3 70B, Qwen, Mistral via
Goose / Ollama / OpenShift AI) existed in two skills. They now ship in all 13, each
with its own tool counts and failure modes, and are linked from every SKILL.md.

### Fixed — the baseline count understated what ships

`baseline list` returns 8 IDs, not 6: `cis-vmware-esxi-9.0-subset` and
`vsphere-scg-v9-subset` have been in the package as `extends:` aliases of their v8
parents, while the README still said they were "planned for a future release". Also
added `README-CN.md` (the last skill without one) and removed a local absolute path
from the References section.

## v1.8.1 (2026-07-19) — read-only mode reaches the surfaces that teach it

v1.8.0 put read-only mode in the code and documented it in the README only.
Every other layer was empty, and each serves a different reader: SKILL.md is what
the agent loads, setup-guide is what an operator reads while configuring, `doctor`
is where they verify it took. The gap had two concrete costs.

An agent read SKILL.md, called a write tool the gate had withheld, and got nothing
back — with no way to learn that the absence was a deliberate lockdown rather than
a fault. It reads as a broken tool, so the model retries or hunts for a workaround.

An operator who set the switch had no way to confirm it. The only signal was a line
in the MCP server's start-up log.

### Added — the feature is now documented where each reader looks

- **SKILL.md** — a short section telling the agent that a missing write tool is a
  lockdown, not a fault: name the blocked operation, do not retry, do not route
  around it.
- **references/setup-guide.md** — the operator's view: how to enable it, the
  precedence chain, and how to verify.
- **references/capabilities.md** — which tools the gate withholds.

### Added — `doctor` reports the read-only state

`vmware-harden doctor` now shows whether read-only mode is on, **which** of the three
switches decided it, and the value as written. A typo'd value (`ture`) is called
out as a typo rather than reported as a confident ON — it resolves to on, which is
fail-closed but almost never what was meant.

The resolution runs through `vmware_policy.read_only_status()` rather than a local
copy of the precedence chain: a doctor that disagrees with the gate it reports on is
worse than no doctor. Requires `vmware-policy>=1.8.1`.

## v1.8.0 (2026-07-18) — read-only mode, working policy defaults, declared environments

Family release driven by [VMware-AIops#31](https://github.com/vmware-skills/VMware-AIops/issues/31),
where an operator running Llama 3.3 70B (Goose / OpenShift AI, on-prem H100) had to
hand-write 17 prompt guardrails to make tool calling reliable. A prompt is advisory — a
model can ignore it. Every guardrail that could move into the harness has.

### Added
- **Read-only mode.** Set `VMWARE_READ_ONLY=true` (or the per-skill
  `VMWARE_HARDEN_READ_ONLY`) and every write tool is removed from the MCP registry at
  start-up. `list_tools()` never offers them, so the model cannot call what it cannot
  see. **Off by default** — nothing changes unless you turn it on. Fail-closed: if the
  mode is requested but cannot be guaranteed, the server refuses to start rather than
  running open. **vmware-harden has no `config.yaml`, so the environment variables are
  the only switch** — precedence is per-skill env → family env → off. All 6 tools are
  `[READ]`, so the gate withholds nothing here; its empty result *is* the assertion.
- **`environment:` scoping for policy rules.** Policy rules now scope by the environment
  a target declares (production / staging / lab). Skills that connect to a VMware estate
  declare it per target in their own `config.yaml`; vmware-harden has no such config and
  no estate connection of its own, so it reports a constant `local`.

### Added — list results now state whether they are complete

Every `[READ]` list tool returns the family envelope instead of a bare array:

    {"items": [...], "returned": 50, "limit": 50, "total": 213,
     "truncated": true, "hint": "Showing 50 of 213. Raise limit or narrow the query..."}

This closes the reported failure where long responses were summarised as "no data
returned": a bare list gives a model no way to tell a complete answer from page one, so
it guessed. `truncated: false` now positively states completeness — including when
`items` is empty, which means "checked, found none", not "the call failed".

- **3 tool(s) converted** across ops, MCP and CLI. `list_drift_events` counts with an indexed `SELECT COUNT(*)` on the same predicate;
  the other two already load their collection whole. `list_violations` keeps its own
  pre-existing `{violations, total, limit, offset, has_more}` shape.

### Changed — migration, read this
- **Approval tiers now actually run.** They shipped in v1.6.0 but the engine only ever
  read `~/.vmware/rules.yaml`, and a fresh install has no such file — so every deny rule,
  maintenance window and approval tier had been inert on every install that never
  hand-authored one. A packaged baseline now loads when you have written no rules of your
  own. Writes at medium risk and above are stamped with their tier in the audit log;
  irreversible work and guest execution against a target declared `production` require a
  named approver via `VMWARE_AUDIT_APPROVED_BY`.
- **`environment:` will become required for writes — but not here.** Across the family, a
  state-changing operation against a target that declares no `environment:` still runs and
  logs a warning, and **the next major release refuses it**. vmware-harden exposes no tool
  that changes a remote VMware estate, and has no config in which to declare anything, so
  there is nothing to migrate — it reports a constant `local` and the upgrade is a no-op
  for this package. Read-only operations are never affected, in this release or the next.
  Check what applies to your write-capable siblings before upgrading:
  `vmware-audit policy --operation vm_delete --env <env>`.

### Fixed
- **Policy glob patterns with a leading wildcard silently matched nothing.** A rule written
  `operations: ["*_delete"]` parsed fine, read correctly, and never fired — only a trailing
  `*` was honoured. Now full glob matching, for operations and environments alike.

### Notes
- Requires `vmware-policy>=1.8.0`; publish that package first.
- `vmware-audit policy` reports which rules are in force and where they came from —
  including the case where your rules file exists but failed to parse, which previously
  looked identical to "policy is working".

## v1.7.5 (2026-07-13) — family version alignment (no code change)

Version-alignment release only; no functional change since v1.7.4.

## v1.7.4 (2026-07-13) — family version alignment

## v1.7.3 (2026-07-03) — family version alignment

## v1.7.2 (2026-07-02) — bounded output (no more unbounded dumps to the agent)

### Changed
- **`list_violations` MCP tool now returns a paginated envelope**
  `{violations, total, limit, offset, has_more}` instead of a bare list, with
  `limit` defaulting to 50. On a large estate it no longer serializes tens of
  thousands of violations straight into agent context. The web dashboard's
  violations/drift pages now paginate, `advise --all-critical` gained a `--limit`
  cap (with a disclosed "advising on X of Y" message), and the `report` / `drift`
  CLI commands gained `--limit`. DuckDB schema/indexes unchanged.

## v1.7.1 (2026-07-02) — family version alignment

No code changes. Version bump to stay aligned with the v1.7.1 family release
(VMware-AIops + VMware-Monitor large-inventory scale fix — PropertyCollector
batching to stop per-object lazy SOAP round-trips, GitHub issue #31).

## v1.7.0 (2026-06-27) — vSphere 9 baselines

### Added
- **Built-in vSphere 9 baselines:** `cis-vmware-esxi-9.0-subset` and
  `vsphere-scg-v9-subset`. Each `extends` its v8 counterpart and inherits the
  stable host/VM hardening controls (NTP, lockdown, syslog, firewall, SSH,
  promiscuous/forged-transmit reject, vSAN/vMotion encryption, timeouts) that
  carry forward unchanged to the 9.x line. No fabricated v9-specific rule IDs or
  build thresholds — when CIS/Broadcom publish the official v9 numbering, the
  subsets will be replaced with it.

## v1.6.1 (2026-06-24) — version alignment

No functional changes — version bumped to stay aligned with the VMware skill family release.

## v1.6.0 (2026-06-22) — family alignment + harness trust architecture

No skill code changes. Aligns to the v1.6.0 family release and automatically picks up the
vmware-policy 1.6.0 governance upgrades (token/runaway budget guard, audit accountability fields,
graduated-autonomy risk tiers) on next install. Read-only compliance engine — no undo tokens applicable.

## v1.5.39 (2026-06-22) — family version alignment

No code changes. Version bump to stay aligned with the v1.5.39 family release
(AIops snapshot-delete async + honest-timeout token-burn fix; Storage datastore-browse timeout fix).

## v1.5.38 (2026-06-12) — backlog finish: collector de-duplication

### Changed
- Lifted the duplicated collect + batch-persist logic into the `Collector` base class; the host/vm/
  datastore/dfw collectors shed ~113 lines (~39%) with identical behavior. (#2)

## v1.5.37 (2026-06-12) — backlog: batched writes, dead-schema cleanup, offline evals

### Fixed
- **Collectors batch their writes** into one transaction + `executemany` (was one transaction per node —
  thousands of commits on large inventories); the drift dashboard's 5 COUNT queries collapsed to one
  GROUP BY. (#1)

### Changed
- Removed dead schema (`edges` table, `nodes.parent_id`); `violation.status` / `posture_drift` are
  documented as reserved-but-unwired. (#4)

### Added
- Offline regression evals (no live-lab env var needed) pinning the v1.5.36 compliance-correctness fixes
  and the approval-gate truth table. (#5)

## v1.5.36 (2026-06-12) — compliance-correctness fixes: scoping, severity, approval gate

### Fixed
- **Absence-check violations are no longer dropped** — the snapshot-scoping filter wrongly removed
  "control entirely absent" findings (e.g. PCI default-deny, no-encryption, no-segmentation) because
  they emit a synthetic node id; the most severe estate-wide gaps could report as CLEAN.
- **Cross-target / decommissioned-node bleed fixed** — rule SQL ran against the cumulative node store,
  so one target's scan reported another target's violations.
- **Failed scans no longer masquerade as the latest clean snapshot** — a collector failure now marks
  the snapshot `failed`, and every "latest snapshot" consumer filters to completed scans.
- **Severity ordering** was alphabetical (critical sorted *last*); now critical-first everywhere.
- **Approval gate no longer trusts the LLM alone** — a rule's `review_policy` (human-review-required /
  min-confidence) is enforced; unresolvable rules default to requiring review for high/critical.
- `list_violations(severity=…)` validates the value; teaching errors for missing dependency / DB.

### Added
- Indexes on `change_event(node_id)` and `remediation(violation_id)`; read-only DuckDB access for the
  web dashboard (no lock conflict with a running scan).

## v1.5.35 (2026-06-10) — security fix: baseline loader path traversal

### Fixed
- **Baseline name path traversal**: `_resolve_baseline_path()` now rejects names containing
  path separators, leading dots, or null bytes and confirms the resolved path stays inside the
  baseline directory. Closes a read-arbitrary-file vector reachable via the CLI, MCP, or a
  malicious `extends:` field.

This release aligns the whole family back to a single version (1.5.35); vmware-policy and vmware-pilot return to the shared number after sitting at 1.5.22.

## v1.5.32 (2026-06-08) — Family version alignment + test hygiene

No functional changes. Version-alignment release with the v1.5.32 family
(spec-audit fixes in sibling skills).

### Tests
- Smoke test no longer pins a stale version literal — asserts semver shape +
  agreement with pyproject.toml.

## v1.5.30 (2026-06-07) — Tool description quality (Glama TDQS)

### Improved
- Rewrote MCP tool descriptions flagged by Glama's Tool Description Quality Score review:
  per-parameter semantics (format, defaults, valid values), return-field documentation,
  sibling-tool routing guidance, and behavioral transparency (side effects, audit logging,
  async semantics). Corrected descriptions that overstated or misstated actual behavior.
- No functional changes; descriptions only.

## v1.5.29 (2026-05-29) — Doctor / Smithery / Python 3.10 Troubleshooting Docs

### Documentation
- README.md: refreshed v1.5.18 framing to make it clear the project is at v1.5.28-aligned (now v1.5.29), not v1.5.18 (commit `27035a1`).
- `references/cli-reference.md`: added full `doctor` command section — synopsis, no-options note, table of 10 environment checks from `vmware_harden/doctor.py::run_diagnostics`, example output, exit codes.
- `references/setup-guide.md`: new "Alternative Deployment: Container / Smithery" section mirroring AVI style (Docker build/run with Twin DB volume mount note, Smithery config schema, deployment-choice table); new "Troubleshooting" section above Security with the Python 3.10 / `subclass() arg 1 must be a class` fix (upgrade to v1.5.28+ or `mcp[cli]>=1.14`).
- `references/capabilities.md`: "Performance & Correctness Notes" section covering v1.5.19 snapshot_id indexes (`IF NOT EXISTS`, idempotent, no migration) and LEFT JOIN + COALESCE orphan-preservation in `list_violations` / `report` (踩坑 #28 / #29 cross-refs).

### No code changes
Documentation-only release.

## v1.5.28 (2026-05-20)

**Fix `subclass() arg 1 must be a class` in goose/old mcp environments** —
v1.5.25–1.5.27 replaced `X | None` with `Optional[X]` but kept
`from __future__ import annotations` at the top of `mcp_server/server.py`.
Under mcp 1.10–1.13 (which Goose and some sandboxes pin), `Tool.from_function`
calls `issubclass(param.annotation, Context)` without resolving forward refs,
so string annotations crash the entire server load. Removed
`from __future__ import annotations` from `mcp_server/server.py` so annotations
are real classes; verified all tools load under mcp 1.10 and 1.14.

Traceback location: `mcp/server/fastmcp/tools/base.py:67`. CLAUDE.md 踩坑 #33
updated. family_smoke.sh Check 4b now installs `mcp==1.10.0` to catch this
regression class.

## v1.5.27 (2026-05-20)

**Loosen Python requirement: now supports Python >= 3.10** — v1.5.25/26 fixed
the PEP 604 root cause in MCP tool signatures (Optional[X] instead of X | None),
but kept `requires-python = ">=3.11"` and a 3.11 hard guard in `mcp_cmd`. Both
relaxed to 3.10 so users on Python 3.10 (e.g. Goose default sandbox, Ubuntu
22.04 system python) can install and run directly without a Python upgrade.

- `pyproject.toml`: `requires-python = ">=3.10"` (was `>=3.11`; VMware-VKS
  was `>=3.12`, now also `>=3.10` for family alignment).
- `<pkg>/cli.py` `mcp_cmd()`: version guard now triggers on `< (3, 10)`.
- Behavior on Python 3.10 matches 3.11/3.12 — the Optional[X] fix from v1.5.25
  is what actually enables this; this release just stops blocking installs.

---

## v1.5.26

**Family-wide MCP server fix — Python 3.10 compatibility (踩坑 #33)** — `vmware-harden mcp`
crashed at decorator time on Python 3.10 with `subclass() arg 1 must be a class`.
Root cause: `mcp_server/server.py` used PEP 604 `X | None` in tool signatures
plus `from __future__ import annotations`; on Python 3.10 + older mcp/pydantic
combos, `typing.get_type_hints()` evaluates `"str | None"` to a
`types.UnionType` instance, which FastMCP/Pydantic then feeds to `issubclass()`.
Reported by a goose user (qwen3.6:27, Python 3.10).

- `mcp_server/server.py`: all `X | None` → `Optional[X]`; ops layer untouched.
- `<pkg>/cli.py` `mcp_cmd()`: hard guard — exits with installation fix command
  if Python < 3.11 (defense in depth, our actual lower bound).
- `pyproject.toml`: `mcp[cli]>=1.10,<2.0` (was `>=1.0`) so uv doesn't pick
  an ancient version that has the same issubclass bug.

**Tooling — family smoke gains MCP schema-build check** — `scripts/family_smoke.sh`
new Check 4b runs `asyncio.run(mcp.list_tools())` per skill, forcing FastMCP to
build Pydantic models for every declared tool. Supports both module-level `mcp`
and `build_server()` factory patterns.

**Docs — CLAUDE.md gains 踩坑 #33 (PEP 604 / Python 3.10) and #34 (CLI/MCP exposure parity).**

---

## v1.5.24 (2026-05-19)

**Family version alignment** — no code changes in this skill. Bumped together
with VMware-AIops and VMware-VKS, which received a pyVmomi 8.x `ManagedObject`
setattr fix (踩坑 #32). `family_smoke.sh` now enforces the no-setattr rule
across all 9 skills.

## v1.5.23 (2026-05-19)

**VCF 9.0 / 9.1 compatibility — scan path works; new 9.0 baselines planned.**

- **docs:** README clarifies that the existing `cis-vmware-esxi-8.0-subset` and `vsphere-scg-v8` baselines successfully scan VCF 9.0 / 9.1 clusters — most rules carry over since they target host advanced settings and config that are stable across 8.x → 9.x. A small subset of rules may produce false negatives if a control's setting key changed in 9.0; users should treat those as informational until 9.0 baselines ship.
- **planned:** `cis-vmware-esxi-9.0` and `vsphere-scg-v9` baselines are tracked for a future release once CIS Benchmark v1.0 for ESXi 9.0 and the VMware Security Configuration Guide v9 are published.
- **docs:** Added `Official Broadcom References` pointer to [vSphere Security Configuration Guide](https://core.vmware.com/security/) and the [VCF Python SDK](https://developer.broadcom.com/sdks).
- **align:** Family v1.5.23 — all 9 skills tracking VCF 9.0 / 9.1 compatibility declaration.

## v1.5.22 (2026-05-08)

**Smithery onboarding** — `vmware-harden` is now installable via Smithery.

- **feat:** Added `Dockerfile` (Python 3.12-slim + uv) for containerized stdio MCP server.
- **feat:** Added `smithery.yaml` declaring stdio transport + config schema for the Smithery registry.
- **feat:** Added `mcp_server/__main__.py` so `python -m mcp_server` works inside the container.
- **align:** Tracks v1.5.22 family bump.

## v1.5.21 (2026-05-08)

**Family alignment** — no source changes in this skill.

- **deps:** Bumped `python-multipart` 0.0.26 → 0.0.27 (transitive, fixes GHSA HIGH DoS via unbounded multipart headers).
- **align:** Tracks v1.5.21 family bump driven by vmware-monitor folder_path feature (community PR #11).

## v1.5.20 (2026-05-08)

**Family alignment** — no source changes in this skill.

- **align:** Tracks v1.5.20 family bump driven by vmware-nsx-security and vmware-aria PyPI README `mcp-name:` ownership marker fix required by MCP Registry validation. Other 7 skills already had the marker; this release re-publishes them to keep the family version aligned per CLAUDE.md policy.
- **registry:** All 9 skills now registered on registry.modelcontextprotocol.io as `isLatest=true`.

# Release Notes

## v1.5.19 (2026-05-06)

**Performance + correctness fixes** — Twin DB query speed and report completeness.

- **perf(store):** Added `CREATE INDEX IF NOT EXISTS` for `violation.snapshot_id`, `node_state.snapshot_id`, `change_event.snapshot_id` in `store/schema.py`. Without these, every `list_violations` / `report` / drift diff query performed a full table scan, with cost scaling linearly in scan history (yjs review 2026-05-06; CLAUDE.md 踩坑 #28).
- **fix(cli):** `vmware-harden report` now uses `LEFT JOIN nodes` with `COALESCE(name, '[orphan]')`. Previously the INNER JOIN silently dropped violations whose node had been deleted between scans — drift scenarios appeared falsely clean (CLAUDE.md 踩坑 #29).
- **smoke:** Family `scripts/family_smoke.sh` now recursively walks every Typer subcommand to trigger lazy imports.
- **align:** Family version bump to v1.5.19.

## v1.5.18 — 2026-05-04

GA promotion + new EU baselines + doctor command.

- **Promoted to GA family** — vmware-harden is now part of `FAMILY` array in family_smoke.sh; version bumped to 1.5.18 for family-wide alignment (all family skills share this version).
- **EU NIS2 Directive baseline** (12 rules) — for "essential entities" under Articles 21/23/24.
- **BSI IT-Grundschutz Basis-Absicherung baseline** (10 rules) — German federal baseline for VMware ESXi hosts.
- **`vmware-harden doctor` command** — environment diagnostics (Python, deps, Twin, audit DB, ANTHROPIC_API_KEY).
- 6 baselines now ship: CIS ESXi, vSphere SCG, GB/T 22239 三级, PCI-DSS 4.0, EU NIS2, BSI IT-Grundschutz (87 rules total).

No breaking changes from 1.0.1.

## v1.0.1 — 2026-05-04

Patch release for MCP Registry submission.

- Add `mcp-name: io.github.zw008/vmware-harden` marker to README for MCP Registry ownership validation.
- No code or behavior changes; identical to 1.0.0 functionally.

## v1.0.0 — 2026-05-04

First public release. Production-ready compliance platform for VMware infrastructure with AI-native remediation guidance.

### M3 highlights (this release)

- **Remediation Advisor** — LLM-driven Suggestion generation per violation. Provider abstraction (Anthropic + Mock); falls back to mock with stderr warning when `ANTHROPIC_API_KEY` unset. Persisted to Twin alongside violations.
- **MCP server** — Real FastMCP-based server (replaced the v0.x stub). 6 read-only tools: `list_baselines`, `list_violations`, `get_remediation`, `list_drift_events`, `get_baseline_rules`, `scan_target`. All wrapped with `@vmware_tool` for audit logging to `~/.vmware/audit.db`.
- **CLI: `vmware-harden advise`** — generates Suggestions with `--violation-id` or `--all-critical`.
- **Web Remediation panel** — HTMX-driven inline expansion on the violations page.
- **Documentation** — comprehensive `SKILL.md`, `SECURITY.md`, and `references/` directory (cli-reference, capabilities, setup-guide).
- **Publish artifacts** — `server.json` for MCP Registry; example configs for Claude Code/Cursor/Cline/VS Code Copilot/Goose; uvx fallback for corporate TLS environments.

### M2 (recap — already in main)

- 4 baselines (CIS ESXi, vSphere SCG v8, **等保 2.0 三级**, PCI-DSS 4.0) — 65 rules
- 4 collectors: host, VM, datastore, NSX DFW
- Multi-target Twin (target:moref namespacing)
- Custom YAML import + extends inheritance
- Drift detection (config + inventory + posture)
- Web dashboard (FastAPI + HTMX + Tailwind + ECharts) — 3 pages

### M1 (recap)

- DuckDB Estate Twin
- Pydantic-validated baseline schema
- SQL-based query check executor
- Initial CIS ESXi 8.0 baseline (20 rules)

### Acceptance criteria for v1.0

- 189+ tests passing
- Bandit: 0 issues
- 6 MCP tools, all audited
- SKILL.md ≤ 3000 words, frontmatter compliant
- SECURITY.md with 6 elements + Broadcom disclaimer
- 4 built-in baselines

### Known limitations (deferred to v1.1)

- **MCP audit `skill` field** logs as `unknown` due to `vmware_policy._infer_skill` looking for `vmware_<skill>` package layout (we use `mcp_server`). Same as sibling skills; not a regression.
- **vmware-pilot integration** is in this release (v1.0) but real Pilot endpoint integration may need adjustment based on Pilot v1.x API. Mock client is fully functional.
- **ScriptCheck rules rejected at load time** — declarative SQL (`QueryCheck`)
  covers all v1.0 baselines (CIS, SCG, 等保, PCI). Implementing executable
  script checks is a v2 feature gated on a security threat model
  (sandboxing arbitrary Python from baseline YAML). Tracked at
  `vmware_harden/baselines/loader.py` (search for "DEFERRED to v2.0").

### Upgrade notes

This is the first public release; nothing to migrate from. New deployments:

```bash
uv tool install vmware-harden
vmware-harden baseline list
vmware-harden scan --target <vc> --baseline cis-vmware-esxi-8.0-subset
```

### Included change local SP-1/2/3 candidate — 2026-12-01

Added conservative catalog/four-fact report metadata. No official VMSA matrix additions, runtime claim, new remote endpoint or release.

本地未发布候选：目录/四事实限制；不新增未核VMSA矩阵、运行承诺、远端接口或发版。
