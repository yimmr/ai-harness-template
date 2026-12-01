# AI Harness Template（标准化 8 环节 AI 开发工程闭环）

面向多语言、全栈或桌面端/WebView 项目的轻量级工业化 AI 工程底座：零常驻守护进程、以 Python 标准库内核 + 开源静态/安全/运行时门禁驱动，防止上下文滚雪球、任务状态腐化与“验证税”失控。

## 8 环节闭环速览

1. **规范与契约锚定**：`.ai/specs/<ID>.md`（一页纸 Spec）+ `protocols/buf.yaml` / `protocols/buf.gen.yaml`（Schema-First 跨端生成）。
2. **隔离环境与工具网关**：`.devcontainer/` + `AGENTS.md` + `scripts/harness/hook_guard.py`（沙箱越界、受保护路径与命令绕过硬阻断）。
3. **结构化任务图与上下文编译**：`.ai/tasks.json` + `brief.py`（开局简报、按需单任务包、Repomix/rg 骨架提取）。
4. **Blueprints 有界编码环**：`scripts/harness/blueprint.py` + `.agents/skills/auto-slice/SKILL.md`（自愈最多 2 轮；180k/45 轮硬熔断并保留交接逃生通道）。
5. **确定性完成门禁**：`lefthook.yml` + `.gitleaks.toml` + `.semgrep/project-rules.yml` + `verify_router.py`（变更域检查 + 契约/防作弊阻断 + 基线棘轮）。
6. **真机 UI 与 AI 行为评测**：`playwright.config.ts`（`E2E_MODE=fixture` / `CDP_ENDPOINT`）+ `evals/promptfooconfig.yaml` + `bench_gate.py`。
7. **单一对抗审查与人工卡点**：`brief.py --review` + 结构化 `review.json` 校验 + 工作区外人类审批。
8. **交接归档与遥测闭环**：`task_ledger.py`（`tree_hash == <SHA>^{tree}` 双锚定归档）+ `telemetry.py` 追踪轮次、命中率与事件账本。

## 快速启用（新仓库 / Devbox / 存量业务仓）

### 1. 可复现 Devbox（推荐）
`.devcontainer/devcontainer.json` 已预置 Node 22、Python 3.13、Rust、Go 1.23，创建容器后会自动运行 `.devcontainer/setup-tools.sh`（固定版本安装 `buf`、`lefthook`、`gitleaks`、`semgrep`、`repomix`、`pnpm`、`uv`、`ruff`、`cargo-deny` 与 Playwright 系统依赖），并执行严格自检与 Git 钩子安装：
```bash
python3 scripts/harness/doctor.py --profile devbox --strict
lefthook install
```

### 2. 本机快速自检与门禁
```bash
python scripts/harness/doctor.py --profile core --strict   # 校验 git/python 核心依赖
python scripts/harness/doctor.py --profile full            # 查看全量域/OSS 工具就绪度
lefthook install                                           # 启用 pre-commit (check-only) 与 pre-push
python scripts/harness/verify_router.py --gate             # 执行变更域检查与防作弊门禁
python scripts/harness/verify_router.py --gate --run-oss   # 含 gitleaks/semgrep 安全扫描
```

### 3. 存量业务仓平滑迁移（无冲突合入 + 棘轮基线）
```bash
python scripts/harness/migrate_init.py --target /path/to/your-repo
# 预览但不写入：
python scripts/harness/migrate_init.py --target /path/to/your-repo --dry-run
# 使用存量快照启动“新增零容忍、存量只减不增”门禁：
python scripts/harness/verify_router.py --gate --baseline .ai/legacy-baseline.json
```

### 4. 日常推进单切片
```bash
python scripts/harness/task_ledger.py next
python scripts/harness/task_ledger.py claim DEMO-01 --owner main
python scripts/harness/brief.py --task DEMO-01
python scripts/harness/verify_router.py --gate
python scripts/harness/brief.py --review
git commit -m "feat: implement DEMO-01"
python scripts/harness/task_ledger.py complete DEMO-01 --commit <SHA>
```
