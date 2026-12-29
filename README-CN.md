<!-- mcp-name: io.github.vmware-skills/vmware-harden -->

MCP 接入：[定位、连接方式、安全与审计指南](https://github.com/vmware-skills/marketplace/blob/main/docs/mcp-guide-CN.md)。

# VMware-Harden

<!-- weekly-highlights:2026-12-07:start -->
## 本周更新 — 2026 年 12 月 7–13 日

以下区分截至本次更新时的主线改动与已发布内容。

- 发布 1.20.2 与 1.21.0：分开呈现暴露、缓解、补丁和基线事实，保留未知、过期与缓存失败状态；提供未核验 KEV 草稿，不编造修复版本。
- 按两份响应矩阵补充公告条目，共涉及四个唯一 CVE；未映射分支保持未知。移除闲置漂移引擎，限制扫描提示长度并保留结构化证据。
- 新增仅处理本地文件的 report hyperarmor-context 命令。输入仅是未核验机群上下文，不证明缓解或运行时修复；MCP 仍为八个工具。

详见[发布说明](RELEASE_NOTES.md)。
<!-- weekly-highlights:2026-12-07:end -->

<a id="readme-overview"></a>

让 VMware 合规检查输出发现，也明确展示覆盖缺口。

[English](https://github.com/vmware-skills/VMware-Harden/blob/main/README.md) · 简体中文

社区维护 · MIT 开源 · 非 VMware/Broadcom 官方产品。

[![24 秒调查示意演示](https://raw.githubusercontent.com/vmware-skills/marketplace/main/assets/demos/vmware-skills-zh.gif)](https://github.com/vmware-skills/marketplace/releases/download/demos-2026-11-13-operations/vmware-skills-zh.mp4)

GIF 使用合成数据；视频包含脱敏的历史截图。[下载家族 AI 配音介绍（约 3 分钟）](https://github.com/vmware-skills/marketplace/releases/download/demos-2026-11-13-operations/vmware-skills-zh.mp4)

<a id="readme-capabilities-and-workflows"></a>

## 能解决什么问题？

- 扫描受支持的基线与漏洞/build 证据。
- 通过本地 Twin 跟踪配置漂移。
- 把修复建议与远程执行分开。

<a id="readme-quick-start"></a>

## 快速开始

安装已发布 CLI，并查看可用命令：

```sh
uv tool install "vmware-harden[collectors]==1.23.0"
vmware-harden --help
```

需要 uv 与 Python >=3.10。远程查询前，在本地配置目标与凭据。[配置指南](https://github.com/vmware-skills/VMware-Harden/blob/main/skills/vmware-harden/references/setup-guide.md)。

完成本地配置后可一键安装：[Claude Desktop 扩展（.mcpb）](https://github.com/vmware-skills/VMware-Harden/releases/download/v1.23.0/vmware-harden-1.23.0.mcpb) · [在 VS Code 中安装](https://insiders.vscode.dev/redirect/mcp/install?name=vmware-harden&config=%7B%22type%22%3A%22stdio%22%2C%22command%22%3A%22uvx%22%2C%22args%22%3A%5B%22--from%22%2C%22vmware-harden%5Bcollectors%5D%3D%3D1.23.0%22%2C%22vmware-harden-mcp%22%5D%7D)。两者运行同一个固定的 1.23.0 版本。

Agent 宿主安装见本模块的[配置指南](https://github.com/vmware-skills/VMware-Harden/blob/main/skills/vmware-harden/references/setup-guide.md)，以及 [Cursor、Codex、Gemini CLI、Cline 与本地模型示例](https://github.com/vmware-skills/marketplace/blob/main/docs/agent-hosts-CN.md)。WorkBuddy 用户可在 [SkillHub](https://skillhub.cn) 搜索 `vmware-harden` 安装技能，并按 [WorkBuddy 说明](https://github.com/vmware-skills/marketplace/blob/main/docs/agent-hosts-CN.md#workbuddy) 注册 MCP。

选模型可用[共享模型自测流程](https://github.com/vmware-skills/marketplace/blob/main/model-fit/RUNNER-CN.md)：统一任务、复核质量与安全，再按任务组选择最小已测通过配置；不代表生产质量保证。

<a id="readme-safety-and-audit"></a>

## 使用边界

未完成或未知检查不算通过。可选 AI 修复建议可能向外部服务发送发现，请先查阅数据流说明；远程修复另行执行。

<a id="readme-mcp-configuration"></a> <a id="readme-troubleshooting"></a> <a id="readme-reference"></a>

## 详细文档

- [能力范围](https://github.com/vmware-skills/VMware-Harden/blob/main/skills/vmware-harden/references/capabilities.md)
- [CLI 用法](https://github.com/vmware-skills/VMware-Harden/blob/main/skills/vmware-harden/references/cli-reference.md)
- [Agent 使用约束](https://github.com/vmware-skills/VMware-Harden/blob/main/skills/vmware-harden/references/agent-guardrails.md)
- [详细用法与架构](https://github.com/vmware-skills/VMware-Harden/blob/main/skills/vmware-harden/references/detailed-guide-CN.md)
- [MCP 启动配置](https://github.com/vmware-skills/VMware-Harden/blob/main/.mcp.json)
- [唯一技能指令正本](https://github.com/vmware-skills/VMware-Harden/blob/main/skills/vmware-harden/SKILL.md)

<a id="readme-companion-skills"></a>

属于 [VMware Skills 家族](https://github.com/vmware-skills/marketplace/blob/main/README-CN.md)：15 个 skill、14 个 MCP server 与一个共享 Policy 库。如果对你有用，欢迎 Star 家族门户。

<a id="readme-license"></a>

[问题与反馈](https://github.com/vmware-skills/VMware-Harden/issues) · [MIT](https://github.com/vmware-skills/VMware-Harden/blob/main/LICENSE)

## MCP 结果契约

支持 offset 的列表提供 `next_offset`，值为 null 时停止翻页，不要用 `truncated` 循环。失败调用由 Policy 1.26.0 提供 `structuredContent.vmware_error`。保留原有文本、旧标记、成功值与确认机制。详见[契约说明](https://github.com/vmware-skills/VMware-Harden/blob/main/skills/vmware-harden/references/mcp-result-contract-CN.md)。

## 安全态势证据（SP-1/2/3）

该报告不是运行时保护或完整漏洞覆盖证明。随包VMSA目录已于2026-12-12核对：直接读取VMSA-2020-0023与VMSA-2024-0013两份响应矩阵，并按矩阵明确给出的build补入其ESXi修复，同时用对应的release notes build行复核。Broadcom build知识库当时不可读，因此这些build并非取自该库。KEV标记已对照CISA 2026.12.11快照复核。KEV/CVSS富化不推进目录日期。这不是完整公告源复查。保留matcher历史证据，另将未核时间区间/失败源的当前暴露标未知。覆盖列表仅目录条目/分支，不代表全公告或全资产，未知分母为null。

Harden additive `security_posture` 分开暴露、缓解、补丁、基线；`list_violations` summary/standard/full均保留状态、时间、源健康与缺口。CLI JSON/text/CSV带目录限制，不改旧历史证据。生产报告没有verified控制/进程证据输入，缓解/补丁保持unknown；仅明确核实的内部证据可判独立事实，任务成功/配置模式/build字符串/基线pass均不证明补丁正在运行。

`component_evidence` 是另一项附加投影：VM 违规行在 CLI JSON/CSV/text 与 MCP 各 depth 中携带快照局部的原始 Tools 字段（`guest.toolsVersion`、`guest.toolsRunningStatus`、`guest.guestId`）。它复用现有 VM 批量属性读取（投影本身不访问远端），不把原始 Tools 版本映射为发行版本/OS/架构，并显式保留断连、未运行与字段缺失的缺口。它只描述被报告节点，不是完整 Tools 清单；旧快照显示为未采集。

坏富化cache或已记录失败更新保旧目录/cache并暴露失败健康。更新失败只记录本地非秘密状态，不覆盖旧cache或多发请求。不提供自动VMSA发布流程。真实host/权限/数据流/LivePatch仍NOT_TESTED，离线测试分列。

### HyperArmor 机群上下文（SP-4，仅 CLI）

`vmware-harden report hyperarmor-context <summary.json>` 读取由 vmware-monitor 2.7.0 或更新版本生成的**本地**部署摘要，输出一条**新建**的态势记录（四项 facts 均为 `unknown`，`target` 与 `observed_at` 为空），并将计数作为 `hyperarmor_context` 附加；它不会合并进或替换既有扫描记录。该命令不联网，也不连接 vCenter、Twin 数据库或 Monitor 进程。输出固定为 JSON，没有 `--format` 选项，传入该选项会以 2 退出。

生产者命令：`vmware-monitor hyperarmor-summary --target <console-alias>`。Monitor 需为该别名配置 `hyperarmor_consoles` 条目，包含 `url`、`ca_file`、`token_env` 与 `environment`。

输出中的 `catalog_coverage` 来自本机安装的 Harden 包，不是对本次机群输入的验证。

输入始终标记 `verification: "unverified_input"`。agent 安装与注册计数仅为机群上下文，永不升级为资产事实、合规结论或缓解证据，所有态势事实保持 `unknown`。非法或内部合计不一致的摘要会被拒绝，不做取整或默认值。本上下文命令不新增 MCP 工具；含未发布的选定快照安全报告后，server 为9个。同一批次的发布顺序：先发 vmware-monitor 2.7.0，再发本 Harden 改动。

测试：[本地测试与验收边界](TESTING-CN.md)。

## 快照漏扫关怀报告

[用法与覆盖语义](skills/vmware-harden/references/care-report-CN.md)。

## 结构化安全事件观察

[结构化安全事件观察](skills/vmware-harden/references/security-events-CN.md).

## 产品/组件响应矩阵

[产品/组件响应矩阵](skills/vmware-harden/references/component-matrices-CN.md).

## 选定历史安全状态报告（未发布）

[CLI/MCP、来源与未知语义](skills/vmware-harden/references/security-report-CN.md)。
