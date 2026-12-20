# 结构化安全事件观察

保存Monitor get_events的JSON结果，查询明确窗口并选severity=info、include_routine=true：

```sh
vmware-harden report security-events monitor-events.json --source monitor \
  --target lab --start 2026-12-20T11:00:00Z --end 2026-12-20T13:00:00Z \
  --administrator-role-id=-1
```

管理员角色ID由声明的角色上下文提供，命令没有默认管理员角色。目标与角色集合在结果中
标为caller_reported；示例-1是示例输入，没有自动查询当前角色目录。

四类观察按明确类型及字段匹配：SSH开启对应esx.audit.ssh.enabled；锁定模式关闭对应
esx.audit.lockdownmode.disabled；管理员授权对应PermissionAddedEvent中角色ID命中
给定集合，或PermissionUpdatedEvent改变角色/扩大传播范围；失败登录对应
BadUsernameSessionEvent或esx.audit.ssh.session.failed。原生类名可带vim.event.前缀。

只给角色名不足以分类。反向设置、收缩权限、普通成功登录及文本仅提及关键词不会命中。
单次失败登录保留失败事实，安全意图与当前安全状态未知。事件时间需带UTC偏移，窗口
含两端点。缺少时钟/角色上下文、事件ID及对象引用时列明缺口。

同源同目标下相同原生ID的完全重复记录去重，冲突记录保留无法判定。缺原生ID时保留
响应行引用，distinct_matching_events为null。输入SHA256及行号定位原payload。
历史覆盖保持unknown，保留源complete及截断状态。

Log Insight search_logs使用--source log-insight --field-map mapping.json，映射值
为实际返回fields中的原始字段名。可映射event_type、event_id、entity_id、role_id、
previous_role_id、principal、group、username、peer_ip及传播字段；event_time可指定明确的
时间字段，否则使用源timestamp_ms毫秒值。静态字段缺少类型/角色时仍列缺口，不匹配
非结构化正文关键词。

结果debug_evidence_args把Harden CLI标为派生证据来源；与报告payload一并交
Debug submit_case_evidence，再调用record_case_timeline。events载体使用源事件时间，
严重度/安全结论保持unknown。模板省略fetched_at，Debug记录提交时间回退，公开抓取
时间未知。原始源结果通过输入摘要/行号保留可复查入口。

[字段及官方来源](security-events.md)。本批为选定事件类型，其它schema及未取得的历史
类型分别补证；真实只读样本与合成正反例分别署结果。
