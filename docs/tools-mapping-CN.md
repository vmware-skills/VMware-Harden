# Tools 发行版本来源矩阵（未发布）

被报告 VM 的组件证据新增 `mapping`，按精确 raw code 查询本地目录。既有观测字段
`release_version`、`platform`、`architecture` 仍为空，`current_verdict` 仍为 unknown。
可下载的包与 guest 实际安装的 OS、架构、包身份分开记录。

## 已核 raw code

[官方版本表](https://packages.vmware.com/tools/versions) 将客户端代码对应到 guest
Setup/About 版本和 Tools build。ESXi 列表示捆绑交付，不是主机兼容性或已安装 Tools build。
同一代码的多条 ESXi 记录具有相同的 Tools 版本/build。

| Raw code | 发行版本 | Tools build | Windows 包目录 |
| --- | --- | --- | --- |
| 12352 | 12.2.0 | 21223074 | [x64, x86](https://packages.vmware.com/tools/releases/12.2.0/windows/) |
| 12416 | 12.4.0 | 23259341 | [arm, x64, x86](https://packages.vmware.com/tools/releases/12.4.0/windows/) |
| 12448 | 12.5.0 | 24276846 | [arm, x64](https://packages.vmware.com/tools/releases/12.5.0/windows/) |
| 13312 | 13.0.0 | 24696409 | [arm, x64](https://packages.vmware.com/tools/releases/13.0.0/windows/) |
| 13322 | 13.0.10 | 25056151 | 包目录未核实 |
| 12389 | 12.3.5 | 22544099 | [arm、x64、x86](https://packages.vmware.com/tools/releases/12.3.5/windows/) |
| 12453 | 12.5.5 | 25704436 | [arm、x64](https://packages.vmware.com/tools/releases/12.5.5/windows/) |
| 12454 | 12.5.6 | 25941300 | [arm、x64](https://packages.vmware.com/tools/releases/12.5.6/windows/) |
| 13349 | 13.1.5 | 25544008 | [arm、x64](https://packages.vmware.com/tools/releases/13.1.5/windows/) |
| 13350 | 13.1.6 | 25833820 | [arm, x64](https://packages.vmware.com/tools/releases/13.1.6/windows/) |
| 13354 | 13.1.10 | 25901045 | [arm、x64](https://packages.vmware.com/tools/releases/13.1.10/windows/) |

架构标签沿用发布方目录名，不从 `guest_id` 推断。此子集外的代码、哨兵、数字类型及
`12.5.5` 等发行字符串会返回 `unmapped` 和缺口，不按算术或最近版本回退。

## 公告关联

`vmware_harden/tools_versions.json` 分别保存来源 URL、核查日期、矩阵修订日期和门户
更新日期。目录目前只覆盖两项 CVE。

| 来源 | 矩阵分支 / OS | 修复版本及架构说明 |
| --- | --- | --- |
| [VMSA-2026-0009.1 §3e](https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/39495)，CVE-2026-123894 | 13.x；12.3/12.4/12.5；Windows | 13.1.5.0；12.5.5。Windows 32 位使用随 12.5.5 提供的 12.4.10。矩阵修订 2026-11-20。 |
| [VMSA-2026-0011 §3u](https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/39626)，CVE-2026-123918 | 13.x；12.x/11.x；Windows/Linux | 13.1.10.0；12.5.6.0。Windows 32 位使用随 12.5.6 提供的 12.4.11。Linux 修复由发行商提供。矩阵修订 2026-11-24。 |

两页门户更新日期均为 2026-12-02。矩阵没有逐项列举所有架构；两个 32 位子版本的 raw
code 尚未在此子集核实。查询附带符合版本分支的公告行、OS 限制和备注，
`applicability` 保持 unknown，不计算版本型 CVE 结论、不推断 guest 身份。

## 尚缺证据

既有原始 GuestInfo 缺实际 guest 包身份、架构、OS 和观测时间。发行商包版本及回移补丁
需各自公告。其它 raw code、CVE 和包平台需补核来源。本次本地投影未做新的跨平台真机
扫描。旧任务中的 VKS 链式升级和 vSAN S3 契约仍待完成。

## 结构化平台例外

公告行新增platform_exceptions：Windows32位修复子版本12.4.10（随12.5.5）或12.4.11（随12.5.6），分别绑定公告URL。官方raw代码表没有对应行，raw_code/tools_build保持null。Linux open-vm-tools例外记录版本来源distribution_vendor，fixed_version为null。精确raw12426/12427和发行字符串继续unmapped；实际安装平台和适用性仍unknown。

## Linux发行商快照

CVE-2026-123918公告附选定distribution_rows，核查日2026-12-17。Ubuntu26.10/26.04/24.04/22.04仍Needs evaluation；Debian bookworm/trixie列vulnerable包，forky/sid列fixed2:13.1.10-1；Red Hat Enterprise Linux7..10列Fix deferred。各行保留厂商URL和可空fixed_version。快照与上游Tools修复及guest实测包身份分别记录，applicability/current_verdict继续unknown；其它发行版/后续更新需另核来源。

目录现包含本次官方版本表快照中114个唯一raw code，上表突出显示部分近期行。51个旧行缺厂商Tools build，保持null；未核包架构保持空列表。来源仍无12.4.10/11子版本，对应推算12426/12427继续unmapped。JSON记录源SHA256与唯一行数。
