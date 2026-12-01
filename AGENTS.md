# AI 工程契约（极简宪法 · 上限 <= 3 KB）

## 1. 强制隔离与安全红线
- 默认只读写当前工作区；禁止访问父目录、兄弟仓库、用户全局配置（`.ssh`/`.aws`/`.gemini`/凭据）或修改系统全局工具链。
- 禁止擅自 `git push`、发布、签名或全局安装依赖（`npm/pnpm -g`、`pip install`）；Git 暂存必须使用精确文件路径，禁用 `git add -A` 或 `git add .`。
- 禁止提交真实密钥、用户隐私数据或私有模型权重；禁止为通过门禁删除测试、跳过断言（`.skip`/`#[ignore]`）或关闭 Lint 规则。

## 2. 会话与上下文铁律
1. **禁止开局扫全仓**：启动时依赖 `SessionStart` 简报或运行 `python scripts/harness/brief.py`；认领单任务运行 `brief.py --task <ID>`。禁止全量读取 `.ai/archive/` 或大体积自动生成索引（仅用 `rg -n`）。
2. **单切片 + 180k 上下文熔断**：一会话只完成一个切片；接近 **180k tokens 或 45 轮**时，立即更新 `.ai/handoff.md` 并本地提交后新开会话（或 `/compact`）。
3. **契约先行与自愈封顶**：涉及跨端契约（`protocols/`）先锁 schema 并重新生成绑定再写调用方；自动修复同一失败**最多 2 轮**，超限即停并升级人工。
4. **护栏不可绕过**：工作区启用 `.agents/hooks.json` 与 `lefthook.yml`，不得停用或绕过。

## 3. 分级验收与人类卡点
- **L0/L1/L2**：主会话单核实现 + 运行 `python scripts/harness/verify_router.py --gate`；L1/L2 由**最多 1 名** Reviewer 基于 `brief.py --review` Diff 包审查（复审复用同一会话）。
- **L3**（跨端协议/安全/数据库迁移/实时/发布）：另配 1 名轻量 `flash` Verifier 核对独立门禁与行为评测。
- **人类强制卡点**：新增架构 ADR、引入第三方依赖/许可变更、主观 UI 视觉验收、真实密钥/发布操作必须停下等待用户确认。
