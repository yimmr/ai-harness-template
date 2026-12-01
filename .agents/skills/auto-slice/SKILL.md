---
name: auto-slice
description: Execute one vertical slice using the deterministic 8-stage blueprint state machine with bounded retries, role isolation, and single-pass diff review.
---

# Auto-Slice Blueprint Workflow

严格遵循“确定性脚手架包住有界推理”与“Role 隔离”原则，全程通过 `scripts/harness/blueprint.py` 推进单个垂直切片：

## Step 1: 上下文编译与启动（`start` · `Role: Builder`）
1. 禁止开局全仓读文档。确认可认领任务与干净工作区（`git status -s`）：
   - `python scripts/harness/task_ledger.py next`
   - `python scripts/harness/blueprint.py start <ID>`
   该命令校验工作区干净后执行 `task_ledger claim`，记录 `baseCommit`，推至 `IMPLEMENTING` 并编译聚焦上下文包 `.cache/context/<ID>.md`。
2. 仅阅读 `.cache/context/<ID>.md`、任务 `Spec` 与关联规则文件；禁止全量扫描 `.ai/archive/`。

## Step 2: 契约先行与有界增量验证（`verify` · `Role: Builder`）
1. **契约先行**：若任务涉及 `protocols/` 或跨端 Schema，先改契约并重新生成绑定，再写业务调用方。
2. **模型路由与边界实现**：
   - `L0 / L1 / 单线 L2`：主会话（`Builder`）在 `boundaries` 内最小实现并补齐正/负向测试。
   - `L3`（协议/安全/迁移/实时/多模块）：由 `Builder` 实现，并由独立轻量 `Verifier`（`flash`）执行后续 `gate`。
3. **增量自愈与硬熔断**：运行 `python scripts/harness/blueprint.py verify <ID>` 执行变更域快速检查并压缩错误输出。
   - 同一错误指纹累计达 **2 轮**（`maxRepairAttempts = 2`，持久化于 `repair-state.json`）或上下文触及 **180k tokens / 45 轮** 时，`blueprint.py` 自动转入 `BLOCKED` 并触发熔断锁。
   - 熔断状态下禁止第 3 轮修改，仅允许 `blueprint.py status <ID>`、`blueprint.py handoff <ID>` 更新 `.ai/handoff.md` 与 `git commit` 交接；必须由人类运行 `python scripts/harness/blueprint.py reset-breaker <ID> --role Human --reason "..."` 解锁。

## Step 3: 独立完成门禁与运行时评测（`gate` · `Role: Verifier`）
1. 仅在当前 `worktree_tree_hash` 已通过 `verify` 后执行（严禁 `Verifier` 跳过 `verify` 或在门禁中修改业务代码）：
   `python scripts/harness/blueprint.py gate <ID> --role Verifier`
2. 自动执行 `verify_router.py --gate` 及适用运行时评测（`ui-verify` / `evals/` / `bench_gate`），落盘 `gate.json` 与 `eval.json`，生成 `.cache/harness/runs/<ID>/review-packet.md` 并推至 `REVIEWING`。

## Step 4: 隔离对抗审查、人类卡点与归档收口（`review` / `finish`）
1. **Role 隔离审查**：严禁 `Builder` 伪造或自审 `review`。仅启动 **1 名**独立只读 `Reviewer` 消费 `.cache/harness/runs/<ID>/review-packet.md` 并产出 `.cache/harness/runs/<ID>/review.json`（若退回 `FAIL`，修复后重跑 `verify` + `gate` 并通过 `send_message` 复用同一 `Reviewer`）。
2. 运行 `python scripts/harness/blueprint.py review <ID> --role Reviewer` 校验 `review.json`：按风险推进至 `WAITING_HUMAN` 或 `READY_TO_COMMIT`。
3. 若处于 `WAITING_HUMAN`（L3、触发 `humanGateWatchPaths`、ADR/依赖许可/视觉/发布），停下等待人类在工作区外终端写入审批回执。
4. 门禁与审查全绿后，精确 `git add -- <paths>` 本地提交，再运行：
   `python scripts/harness/blueprint.py finish <ID> --commit <SHA>`
   校验全套证据 `worktree_tree_hash == <SHA>^{tree}` 后写入 `final.json` 并归档至 `.ai/archive/tasks-done.jsonl`。
5. 若进程意外中断，先执行 `python scripts/harness/blueprint.py status <ID>`，再运行 `python scripts/harness/blueprint.py recover <ID>` 从最后已验证状态恢复（严禁跳过未过门禁）。

## Step 5: Harness 自举保护、8 类根因闭环与 Drift GC
1. **Harness 自举保护（修改 `scripts/harness/` 时强制执行）**：
   - 修改前必须先保留并跑通上一基线全量测试：`python -m unittest discover -s scripts/harness -p "test_*.py" -v`。
   - 仅使用 Python 标准库，先写负向/边界测试再写最小实现；修改后必须验证新脚本与全量基线回归并记录前后对比结果，方可进入 `gate` / `review`。
2. **8 类根因标记与复发建任务（禁止叠长 Prompt）**：
   - 门禁失败、Review 退回或逃逸缺陷须通过 `telemetry.py record-failure` / `record-defect` 标记 8 类根因之一：`spec_gap`、`contract_gap`、`env_issue`、`context_rot`、`impl_bug`、`gate_gap`、`eval_blindspot`、`review_miss`。
   - 运行 `python scripts/harness/telemetry.py hotspots` 排查热点；同一根因多次复发（默认 `>= 2` 次）必须执行 `python scripts/harness/telemetry.py hotspots --create-tasks` 在 `.ai/tasks.json` 建工程改进任务修补脚本/门禁/Evals/契约底座，严禁靠在 `AGENTS.md` 或 Prompt 叠长文字掩盖。
3. **本地按需 Drift GC（防漂移与存量还债）**：
   - 按需运行 `python scripts/harness/drift_gc.py` 确定性扫描死代码、未用依赖、`.ai/legacy-baseline.json` 存量债与边界违规，按模块生成 `L1` `TODO` 还债切片写入 `.ai/tasks.json` 持续清零。
