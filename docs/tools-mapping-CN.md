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

既有原始 GuestInfo 缺实际 guest 包身份、架构、OS 和观测时间；下方单个 Ubuntu 样本是
单独的直接观测，不是新的跨平台扫描，也不能作为其它系统的证据。发行商包版本及回移补丁
需各自公告。其它 raw code、CVE 和包平台需补核来源。旧任务中的 VKS 链式升级和 vSAN S3
契约仍待完成。

## 结构化平台例外

公告行新增platform_exceptions：Windows32位修复子版本12.4.10（随12.5.5）或12.4.11（随12.5.6），分别绑定公告URL。官方raw代码表没有对应行，raw_code/tools_build保持null。Linux open-vm-tools例外记录版本来源distribution_vendor，fixed_version为null。精确raw12426/12427和发行字符串继续unmapped；实际安装平台和适用性仍unknown。

## Linux发行商快照

CVE-2026-123918公告附选定distribution_rows，核查日2026-12-17。Ubuntu26.10/26.04/24.04/22.04仍Needs evaluation；Debian bookworm/trixie列vulnerable包，forky/sid列fixed2:13.1.10-1；Red Hat Enterprise Linux7..10列Fix deferred。各行保留厂商URL和可空fixed_version。快照与上游Tools修复及guest实测包身份分别记录，applicability/current_verdict继续unknown；其它发行版/后续更新需另核来源。

目录现包含本次官方版本表快照中114个唯一raw code，上表突出显示部分近期行。51个旧行缺厂商Tools build，保持null；未核包架构保持空列表。来源仍无12.4.10/11子版本，对应推算12426/12427继续unmapped。JSON记录源SHA256与唯一行数。

## 实测范围（单个 Ubuntu 样本）

一个真实样本将已安装 Linux 发行商包、raw code `12448` 和经过归一化的 guest/vCenter UUID 配对。它仅为一台 Ubuntu 24.04.4 LTS（noble）、Linux 6.8.0-155-generic、x86_64 VM；这些观测不推广到其他 Linux 发行版、架构或包版本、Windows 实装或其他回补分支，这些均未测。后续本地包记录检查见下文。

2026-12-19 08:00:30.711110Z 至 08:00:30.788976Z，vCenter 报告 `toolsVersion` `12448`、`toolsVersionStatus2` `guestToolsUnmanaged`、`toolsRunningStatus` `guestToolsRunning`、`toolsInstallType` `guestToolsTypeOpenVMTools` 和 `guestId` `ubuntu64Guest`。2026-12-19 08:01:01.935873Z 至 08:01:02.041307Z，guest 命令报告 Ubuntu 24.04.4 LTS（noble）（`/etc/os-release`）、`Linux 6.8.0-155-generic x86_64`（`uname -srm`）、`dpkg-query` `open-vm-tools` `2:12.5.0-1~ubuntu0.24.04.2` amd64 `install ok installed`（`open-vm-tools-desktop` 未安装），以及 `vmware-toolbox-cmd -v` / `vmtoolsd -v` `12.5.0.51152`（build `24276846`）。以上为各端观测到的 UTC 时钟时段；未测量 guest/client 时钟偏差。

目录行与 guest 平台有各自来源。`12448` 目录行记录 upstream 发行版 `12.5.0`、Tools build `24276846`，以及来自[官方版本表](https://packages.vmware.com/tools/versions)和 [12.5.0 Windows 包目录](https://packages.vmware.com/tools/releases/12.5.0/windows/)的 `Windows` 包目录标签 `arm`、`x64`。这些架构标签是发布方下载目录标签，不是已安装 guest 平台，也不描述本例的 Linux amd64 发行商包。上面的 guest OS、架构和包身份来自 guest 命令；vCenter 提供 raw code 和 guest 元数据。raw code 无法表达 Ubuntu 的 epoch、revision 或回补补丁，因此保留完整 dpkg 版本。

[Ubuntu noble-changes 接受记录](https://lists.ubuntu.com/archives/noble-changes/2025-September/050733.html)确认精确发行商包 `2:12.5.0-1~ubuntu0.24.04.2` 位于带 Ubuntu 补丁的 12.5.0 回补分支；[Ubuntu USN-7785-1](https://ubuntu.com/security/notices/USN-7785-1)同列该 Ubuntu 24.04 包。这里只核包身份，不扩为整体 CVE 结论。`apt-cache policy` 显示上述已安装版本和缓存候选 `2:13.0.10-0ubuntu0.24.04.2`；本轮未运行 `apt update` 或升级，因此候选既不是已安装版本，也不是实时仓库最新状态证明。

直接 DMI UUID 配对方面，普通用户读取（`cat /sys/class/dmi/id/product_uuid`）退出 1。经用户明确授权后，`sudo -S -p '' -- cat /sys/class/dmi/id/product_uuid` 与 SSH 均退出 0（guest 2026-12-19 11:22:39.594139Z 至 11:22:39.644762Z；vCenter `config.uuid` 2026-12-19 11:23:00.884627Z 至 11:23:00.966910Z）。原始 UUID 字面字符串不相等。将 `time_low`（4 字节）、`time_mid`（2 字节）和 `time_hi_and_version`（2 字节）分别做字节序反转、末 8 字节不变（`uuid.UUID(bytes=guest_uuid.bytes_le)`）后，与 vCenter UUID 的 128 位完全一致；Ubuntu noble [dmidecode 手册](https://manpages.ubuntu.com/manpages/noble/man8/dmidecode.8.html)说明 SMBIOS 2.6+ 前三个字段采用小端。vCenter UUID 自包观测时起未变。该 VM 的 vCenter BIOS 与 instance UUID 分别匹配既有获准 Open-test 证据；SSH 使用 VM 实际报告地址，通过 `HostKeyAlias` 保留既有主机密钥校验并启用 `StrictHostKeyChecking=yes`。聚合记录保存假名化 UUID `[uuid:4fb78b2e3f26]`（guest DMI）与 `[uuid:6e59cbbd35d1]`（vCenter，亦为归一化后的 guest 值）；未脱敏原始 UUID 仍在私有证据库，本文不复制。私有验收入口：TA-3019 #9/#13。

2026-12-19 对同一已安装包执行后续只读检查。13:35:55Z，`dpkg -V open-vm-tools` 退出 0，但报告八条缺失路径：六个 man 文件及 `man3`、`man9` 两个目录。独立对照本地 dpkg `md5sums` 的 89 条记录，83 个文件一致、6 个文件缺失，现存文件内容哈希不一致为 0。13:37:22Z，21 个记录中的 conffiles 全部一致。13:51:45Z 的只读配置检查发现，八条路径均匹配当前 `path-exclude=/usr/share/man/*` 规则，后续没有 man 路径重新包含规则。当前策略与文档路径缺失相容；安装时配置及解包/删除历史未取得，历史直接原因仍未知。包文件完整存在性尚未建立。检查基准为本地 dpkg 记录，未验证发行商签名链、原始 deb 真实性、全部文件元数据或整机完整性。私有验收入口：TA-3122 #11、TA-3131 #6。
