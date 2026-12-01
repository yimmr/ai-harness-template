---
name: auto-slice
description: Execute one vertical slice using the deterministic 8-stage blueprint loop with bounded retries and single-pass diff review.
---

# Auto-Slice Blueprint Workflow

严格遵循“确定性脚手架包住有界推理”原则推进单个垂直切片：

## Step 1: 上下文编译与认领（节点 1 & 3）
1. 不允许开局全仓读文档。运行：
   - `python scripts/harness/task_ledger.py next`
   - `python scripts/harness/brief.py --task <ID>`
   - 如存在 `.ai/specs/<ID>.md`，只读该一页纸 Spec 与简报列出的关联规则文件。
2. 认领前确认工作区干净（`git status -s`），运行 `python scripts/harness/task_ledger.py claim <ID>`。

## Step 2: 契约锁与有界编码（节点 4）
1. **契约先行**：若任务涉及 `protocols/` 或跨端 Schema，先改契约并生成绑定，再写业务调用方。
2. **模型路由**：
   - `L0 / L1 / 单线 L2`：由当前主会话直接实现并运行局部检查，保留 Prefix Cache，禁止冷启动多余子 Agent。
   - `L3`（协议/安全/迁移/实时/多模块并行）：可按需启用独立 `Builder`（主模型）+ `Verifier`（`flash` 轻量模型）。
3. **自愈封顶**：同一测试/构建失败自动修复 **最多 2 轮**；超限或上下文接近 `180k tokens / 45 轮` 立即止损停下，更新 `.ai/handoff.md` 并移交下一会话。

## Step 3: 确定性完成门禁与运行时验证（节点 5 & 6）
1. 运行 `python scripts/harness/verify_router.py --gate` 执行变更域测试及防作弊校验（禁止删测试、禁加 `.skip`/`#[ignore]`、禁超热文档字节上限）。
2. 若改动 UI / 界面交互，触发 `ui-verify`（Playwright CLI / CDP）真实运行验证并固化回归测试。
3. 若改动模型安全/行为逻辑，运行 `evals/` 离线评测（如 `npx promptfoo eval`）。

## Step 4: 单一审查、人类卡点与收口（节点 7 & 8）
1. 生成审查包：`python scripts/harness/brief.py --review --base <task-start-commit>`。
2. 仅启动 **1 名**独立只读 `Reviewer`，直接投喂审查包（修复后通过 `send_message` 复用同一 Reviewer，严禁多次冷启动新 Reviewer）。
3. 遇新增 ADR、第三方依赖/许可、主观视觉确认或发布签名时停下等待人类拍板。
4. 门禁与审查全绿后，精确 `git add <paths>` 本地提交，再运行：
   `python scripts/harness/task_ledger.py complete <ID> --commit <SHA>`
