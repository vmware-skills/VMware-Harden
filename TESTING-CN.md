# VMware-Harden 测试入口

测试位于 `tests/`，本仓是产品仓库，与私有 handbook 分开。

```sh
make test-setup   # 按锁准备依赖，测试前单独执行
make test         # 全部本地回归，包含未标记用例和本地集成
make test-collect # 只收集同一组回归，不执行
```

没有 Make 时执行 Makefile 对应命令。测试使用 `uv run --no-sync`，不会隐式同步或修复依赖。
可传 `PYTEST_ARGS="--junitxml=/绝对路径/results.xml"` 保存结果。

- 本地回归：单元、模拟组件、临时数据库、真实本地 CLI/MCP 进程；不证明真机兼容性。
- 能力评估：合成夹具的质量观察，与回归闸门分开；不等于真实模型验收。
- 真机/UAT：需要明确授权、配置和验收步骤；`make test` 永不启用。

`unit`/`integration` 标记不是完整分类，不能只跑 `-m unit` 就声称全套通过。
默认排除 `lab` 和 `capability`，未知 marker 直接报错。

能力观察用 `make test-capability`，非零结果单独保留。

真机步骤按具体模块与配置指南执行，没有通用真机命令；不得猜测目标、凭据和写权限。
缺环境只把真机层记为未运行，不替代本地测试，也不冒充 UAT 通过。对话/模型评估另行记录。

CI 只验证本地回归。
英文正本：[TESTING.md](TESTING.md)。

能力评分默认写临时运行目录；设置 `VMWARE_CAPABILITY_OUTPUT=/绝对路径/scores.json` 可保留结果，不再隐式改写已跟踪基线。

旧数据库迁移回归读取仓内受控夹具 `tests/fixtures/schema-v1.8.9.json`，其中记录历史 `v1.8.9` schema 来源与摘要。测试运行无需 Git 历史或 tag，源码归档已包含该夹具。

规则判别夹具仅在生成字符串/JSON测试资产期间缓存已确认缺失的可选pandas模块，减少DuckDB重复模块发现；已安装模块和后续测试的导入状态保持原样。候选值、规则查询与判定断言不变。
