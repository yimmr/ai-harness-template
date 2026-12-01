# AI Harness Template（标准化 8 环节 AI 开发工程闭环）

面向多语言、全栈或桌面端/WebView 项目的轻量级工业化 AI 工程底座：零常驻守护进程、以 Python 标准库内核 + 开源静态/安全/运行时门禁驱动，防止上下文滚雪球、任务状态腐化与“验证税”失控。

## 8 环节闭环速览

1. **规范与契约锚定**：`.ai/specs/<ID>.md`（一页纸 Spec）+ `protocols/buf.yaml`（Schema-First 跨端生成）。
2. **隔离环境与工具网关**：`.devcontainer/` + `AGENTS.md` + `scripts/harness/hook_guard.py`（沙箱越界与危险命令硬阻断）。
3. **结构化任务图与上下文编译**：`.ai/tasks.json` + `brief.py`（开局 `<250 tokens` 简报、按需单任务包、Repomix/rg 骨架提取）。
4. **Blueprints 有界编码环**：`.agents/skills/auto-slice/SKILL.md`（L0–L2 单会话直出，L3 按需并行；自愈最多 2 轮；180k/45 轮自动熔断）。
5. **确定性完成门禁**：`lefthook.yml` + `.gitleaks.toml` + `.semgrep/project-rules.yml` + `verify_router.py`（变更域路由 + 防删测试/防热文档膨胀检查）。
6. **真机 UI 与 AI 行为评测**：`playwright.config.ts`（Playwright CLI + `ui-verify` Skill）+ `evals/promptfooconfig.yaml`（Promptfoo 离线红线回归）。
7. **单一对抗审查与人工卡点**：`brief.py --review` 生成有界 Diff 审查包喂给单个 Reviewer（修复复用原会话）；ADR/视觉/密钥/发布人工拍板。
8. **交接归档与遥测闭环**：`task_ledger.py` 自动归档已完成任务并裁剪 `handoff.md`，`telemetry.py` 追踪轮次、缓存命中与峰值上下文。

## 3 步在新项目启用

1. 复制本目录文件到新仓库，按需修改 `harness.config.json` 中的语言域与路径映射。
2. 初始化环境自检与 Git 钩子：
   ```bash
   python scripts/harness/doctor.py
   lefthook install   # 若已安装 lefthook
   ```
3. 日常推进单任务：
   ```bash
   python scripts/harness/task_ledger.py next
   python scripts/harness/task_ledger.py claim DEMO-01
   python scripts/harness/brief.py --task DEMO-01
   python scripts/harness/verify_router.py --gate
   python scripts/harness/brief.py --review
   python scripts/harness/task_ledger.py complete DEMO-01
   ```
