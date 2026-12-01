# AI 工程契约（极简宪法 · 上限 <= 3 KB）

## 1. 强制隔离与安全红线
- 默认只读写当前工作区；禁止访问父目录、兄弟仓库、用户全局配置（`.ssh`/`.aws`/`.gemini`/凭据）或修改系统全局工具链。
- 禁止擅自 `git push`、发布、签名或全局安装依赖（`npm/pnpm -g`、`pip install`）；Git 暂存必须使用精确文件路径，禁用 `git add -A` 或 `git add .`。
- 禁止提交真实密钥、用户隐私数据或私有模型权重；禁止为通过门禁删除测试、跳过断言（`.skip`/`#[ignore]`）或关闭 Lint 规则。

## 2. 会话与上下文铁律
1. **禁止开局扫全仓**：启动时依赖 `SessionStart` 简报或运行 `python scripts/harness/brief.py`；认领单任务运行 `brief.py --task <ID>`。禁止全量读取 `.ai/archive/` 或大体积自动生成索引（仅用 `rg -n`）。
2. **单切片 + 上下文熔断**：一会话只完成一个切片；达 **150k tokens / 38 轮**预警收口，达 **180k tokens / 45 轮**硬熔断（阻断业务修改与构建测试，仅放行 `.ai/handoff.md` 与 `git commit` 交接）并新开会话（或 `/compact`）。
3. **契约先行与自愈封顶**：涉及跨端契约（`protocols/`）先锁 schema 并重新生成绑定再写调用方；自动修复同一失败**最多 2 轮**（`repair-state.json` 持久化），超限即熔断交接人工。
4. **护栏不可绕过**：工作区启用 `.agents/hooks.json` 与 `lefthook.yml`，不得停用或绕过。

## 3. 分级放行矩阵与防伪造人类审批
- **L0**（纯文档/无行为维护）：`verify_router.py --gate` `PASS`（免独立 Review）。
- **L1**（局部 UI/常规逻辑）：Gate `PASS` + 可选/抽样 Reviewer `PASS`。
- **L2**（跨模块/持久化/API/协议）：Gate `PASS` + 独立 Reviewer `PASS`。
- **L3**（安全/密钥/隐私/迁移/实时音视频/ADR/许可/发布）：Gate `PASS` + Verifier/Evals + Reviewer `PASS` + `WAITING_HUMAN` 审批；任何级别触碰 `humanGateWatchPaths`（如 `Cargo.toml`/`package.json`/`deny.toml`/`docs/adr/`）自动升格触发 `WAITING_HUMAN`。
- **工作区外人类审批**：回执仅由人类在独立终端执行 `task_ledger.py approve` 写入工作区外 `~/.ai-harness-approvals/<projectName>/<TASK_ID>.json`（支持 `HARNESS_APPROVAL_DIR`）；`hook_guard.py` 物理禁止 Agent 写工作区外路径或自调审批命令，`task_ledger.py` 只读核验 `worktree_tree_hash`（业务改动即失效）。

## 4. Harness 自举保护与根因自进化
- **自举保护**：修改 `scripts/harness/` 前先跑通上一基线全量单测并留存记录，改后跑通新脚本与全量回归验证对比结果后方可放行。
- **复发修底座**：门禁/Review/逃逸缺陷按 8 类根因标记；同类复发（>=2 次）须在 `.ai/tasks.json` 建工程修补任务或运行 `drift_gc.py` 还债，严禁叠长 Prompt 掩盖。
