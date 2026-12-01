# AI Harness 8 环节工程闭环最终落地计划（融合修订版）

> 项目：`ai-harness-template`  
> 文档类型：面向 AI Agent 的可执行工程实施总计划（已融合结构化工作包治理与仓库精准代码映射）  
> 基线日期：2026-12-01  
> 状态：定稿待执行（起点：`H0-01`）  
> 目标产品适配：桌面原生壳（Rust/Windows）+ WebView UI（React/TS）+ 多语言/模型后端（Go/Python/Protobuf）+ 实时音视频渲染 + 本地持久化（SQLite）  
> 核心原则：Python 标准库零常驻内核；先冻结基线与确定性门禁，再补上下文编译、Blueprint 编排、运行时评测与遥测闭环；绝不静默跳过、绝不伪造真机验收。

---

## 1. 执行摘要与关键架构定稿

本计划基于对仓库全部 32 个基线文件的代码审计与对比裁决制定。当前模板已具备 8 环节骨架（5 项基础单测通过、`SessionStart` Hook 生效），但存在 **5 处假门禁/空转断点** 与 **面向复合桌面端的关键缺口**：

1. **假门禁**：`verify_router.py --gate` 仅检查热文档大小和少数正则，**从未执行** `harness.config.json` 中配置的 `pnpm`、`cargo`、`ruff`、`unittest`、`buf` 等域检查命令；根目录 `python -m unittest` 实测执行 `0` 个测试。
2. **契约仅告警**：`contractSync` 命中未同步时仅输出 `warning`，`passed` 仍为 `True`。
3. **状态机无锁**：`task_ledger.py complete_task` 允许 `TODO` 直接跳到 `DONE`，且不校验门禁凭证与真实 Commit。
4. **预算/修复只告警不阻断**：`hook_guard.py` 达到临界上下文仍返回 `allow`，`maxRepairAttempts: 2` 无持久化计数，且 `protectedPaths` 配置未接入 `hook_guard.py`（`run_command` 可绕过）。
5. **运行时/复合栈缺口**：Playwright 与 Promptfoo 为空壳或 `echo` 占位；缺乏 **Go 域**、**SQLite 迁移完整性校验**、`deny.toml`、`buf.gen.yaml` 与 **原生实时音视频性能基线门禁**；`.agents/hooks.json` 相对路径强依赖 `.agents/` 工作目录。

### 已锁定架构决策（融合最优解）

- **预算熔断与安全逃生通道**：预警 `150k tokens / 38 轮`，硬熔断 `180k tokens / 45 轮`（同步统一 `AGENTS.md` 与 `harness.config.json`）。触发硬熔断或 2 轮自愈封顶后，`PreToolUse` 硬拒绝（`deny`）业务代码编辑与构建测试命令，**但白名单放行 `.ai/handoff.md`、`git status/diff/add/commit` 与 `task_ledger.py`/`telemetry.py` 交接操作**，防止死锁。
- **业务子树 Tree Hash + Commit SHA 双锚定（消除提交死锁）**：提交前阶段（`VERIFYING` / `REVIEWING` / `WAITING_HUMAN`）证据绑定 **`worktree_tree_hash`（排除 `.ai/tasks.json` 与 `.ai/handoff.md` 等状态元文件后的业务子树哈希）**；`lefthook pre-commit` 严格设为**只检不改（check-only）**，自动格式化前置在 `VERIFYING` 之前。执行 `git commit` 后，`task_ledger.py complete` 校验 `<SHA>` 对应的业务子树哈希与全部证据 `tree_hash` **严格一致**，随后再更新状态元文件并落盘 `final.json` 与 `<SHA>`。业务代码改动任意一字节旧证据即失效。
- **纯本地工作区外人类审批（无远程服务器依赖）**：不接入远程 CI/审批服务；L3 及高风险路径的人类审批回执统一由人类在独立终端写入**工作区外目录**（默认 `~/.ai-harness-approvals/<project>/<TASK_ID>.json`），沙箱与 `hook_guard.py` 物理禁止 Agent 写入工作区外路径，`task_ledger.py` 仅只读核验该回执与当前 `tree_hash`，从根源杜绝本地自我审批。
- **存量基线棘轮（Baseline Ratchet）与老业务平滑迁移**：针对已有历史技术债的存量业务仓，支持先生成 `.ai/legacy-baseline.json` 存量快照，门禁执行**“新增报错零容忍、存量只减不增”**的棘轮校验，并配合 `migrate_init.py` 与本地按需 `Drift GC` 持续清零历史债。
- **模块内聚（最小新增，全部 Python 标准库）**：扩展现有 7 个核心脚本，仅新增 `evidence.py`、`blueprint.py`、`verify_contracts.py`、`verify_persistence.py`、`bench_gate.py` 与 `test_blueprint.py`；**不引入第三方 Python pip 包**。
- **Pure Template + Reference Fixture + Profile 分层**：主目录保持净空（不塞假业务 `apps/`/`crates/`），在 `tests/fixtures/` 与 `evals/` 放置可真实执行的 Reference Fixture；未启用的宿主真机 Profile（`windows-desktop` / `media-realtime` / `go` 等）诚实报告 `NOT_APPLICABLE`，绝不冒充真实产品通过。

实施分为 **7 个阶段、20 个原子工作包（`H0-01` → `H6-03`）**：
- **阶段 0（P0）**：`H0-01` ~ `H0-02` 基线冻结与 Profile/工具矩阵
- **阶段 1（P0）**：`H1-01` ~ `H1-03` 强制状态机、证据账本、真·完成门禁
- **阶段 2（P0）**：`H2-01` ~ `H2-03` Hook 跨 cwd 安全修复、预算/重试硬熔断、Blueprint 状态机
- **阶段 3（P1）**：`H3-01` ~ `H3-03` 上下文编译器、契约与持久化生成校验、可复现 Devbox
- **阶段 4（P1）**：`H4-01` ~ `H4-04` Playwright Fixture、WebView2 Profile、离线 Evals、实时音视频基准门禁
- **阶段 5（P1）**：`H5-01` ~ `H5-02` 隔离对抗 Reviewer 协议与风险分级人类审批
- **阶段 6（P2）**：`H6-01` ~ `H6-03` DORA 遥测账本、失败反馈自进化与 10 切片试运行验收

---

## 2. 当前基线与实施边界

### 2.1 已有资产复用策略

| 能力 | 现有资产 | 融合演进策略 |
|---|---|---|
| 工程宪法与域规则 | `AGENTS.md`、`.agents/rules/*.md` | 保留；精简更新并严格控制在 `<= 60 行 / 3 KB` 内，补充 Go/SQLite 规则 |
| Spec 与任务图 | `.ai/specs/`、`.ai/tasks.json` | 保留；为 `DEMO-01`/`DEMO-02` 建独立 Spec，模板增加 `Spec-Status` 头 |
| 环境自检与容器 | `scripts/harness/doctor.py`、`.devcontainer/` | 扩展为 `--profile <core\|devbox\|host\|ci>` 与 `--strict` 非零阻断 |
| 上下文编译 | `scripts/harness/brief.py` | 升级 `--task`（内联 Spec+接口签名）与 `--review`（动态检查表+优先级截断） |
| 任务状态机 | `scripts/harness/task_ledger.py` | 重构为强制状态机 + 单切片锁 + 证据与 Commit/Tree Hash 核验 |
| 工具护栏 | `scripts/harness/hook_guard.py`、`.agents/hooks.json` | 修复跨 cwd、接入 `protectedPaths`、补 `run_command`/MCP/硬熔断放行逃生通道 |
| 变更域门禁 | `scripts/harness/verify_router.py`、`lefthook.yml` | 真实执行域 `checks`、日志卸载、契约与防作弊硬阻断、人类卡点检测 |
| 遥测账本 | `scripts/harness/telemetry.py` | 扩展 `events.jsonl`、一次通过率、重试轮次、估算成本与逃逸缺陷 |
| UI / Evals 入口 | `playwright.config.ts`、`tests/e2e/`、`evals/` | 建立静态 Reference Fixture 与离线确定性 `offline_guard.py` Provider |
| 工作流 Skill | `auto-slice`、`ui-verify` Skills | 改为驱动 `blueprint.py` 与 `bench_gate.py`，确定性约束收归脚本 |

### 2.2 实施红线（Agent 绝对禁止）

- 禁止擅自 `git push`、发布、签名、使用真实生产密钥或全局安装依赖。
- 禁止为通过门禁删除、跳过（`.skip`/`#[ignore]`/`@unittest.skip`）、禁用 Lint（`eslint-disable`/`# noqa`/`#[allow(`）或削弱断言。
- 禁止在无宿主产品源码时伪造 Windows 原生壳、WebView2 真机或音视频压测通过结论。
- 禁止一次性重写全仓代码；必须严格按“单工作包 = 单切片 = 独立测试验证 = 独立提交”推进。

---

## 3. 目标架构、不可妥协原则与状态机

### 3.1 闭环数据流

```mermaid
flowchart TD
    S1["1. Spec 与契约锚定<br/>LOCKED Spec + Proto/SQLite Schema"] --> S2["2. 隔离环境与工具网关<br/>Devbox + config-driven hook_guard"]
    S2 --> S3["3. 切片锁与上下文编译<br/>task_ledger + brief --task 内联编译"]
    S3 --> S4["4. Blueprint 有界编码环<br/>blueprint.py 状态机 + 2轮自愈熔断"]
    S4 --> S5["5. 真·确定性完成门禁<br/>verify_router 实跑多域检查 + 日志卸载"]
    S5 --> S6["6. 运行时/视觉/Eval/实时基准<br/>Playwright + offline_guard + bench_gate"]
    S6 --> S7["7. 隔离对抗审查与人工卡点<br/>Reviewer JSON Schema + 依赖/ADR拦截"]
    S7 --> S8["8. 交接归档与 DORA 遥测<br/>tree_hash=commit^{tree} 核验 + events.jsonl"]
    S8 -->|下一垂直切片| S3
    S4 -->|超2轮或180k/45轮| H["安全熔断逃生通道<br/>仅放行 handoff.md 与 git commit"]
```

### 3.2 不可妥协原则（10 条）

1. **机器状态优先于自然语言状态**：任务状态只能由校验通过的状态机转移命令更新。
2. **业务子树双锚定（Tree Hash + Commit SHA）**：待提交前绑定排除 `.ai/tasks.json`/`.ai/handoff.md` 后的业务子树 `worktree_tree_hash`，`pre-commit` 只检不改；提交时严格校验 `<SHA>` 业务子树哈希一致性，业务代码修改任意字节旧证据立即作废。
3. **失败关闭（Fail Closed）**：Required 工具缺失、检查未执行、超时、证据缺失/过期/损坏或 Schema 非法，一律阻断。
4. **模型不拥有放行权**：Builder、Verifier、Reviewer 均无权跳过状态机或直接标 `DONE`。
5. **确定性检查不交给 LLM**：编译、类型、Lint、单测、安全扫描、契约与 SQLite 一致性由脚本执行，长日志落盘 `.cache/logs/`。
6. **窄窗口 + 安全逃生**：单会话单切片；`150k/38轮` 预警，`180k/45轮` 硬熔断并保留 `.ai/handoff.md` + `git commit` 逃生通道。
7. **生成与审查物理隔离**：Reviewer 不继承 Builder 推理历史，只消费结构化审查包与机器报告，并强制声明 `unchecked_areas`。
8. **不静默跳过**：状态明确区分 `PASS`、`FAIL`、`SKIPPED`、`NOT_APPLICABLE`、`BLOCKED`；Required 项出现 `SKIPPED` 等价于 `FAIL`。
9. **最小依赖（Stdlib First）**：Harness 核心保持零第三方 Python 依赖；新增外部依赖必须走 ADR 与许可检查（`deny.toml`）。
10. **人类保留高风险主权**：架构 ADR、依赖/许可变更、视觉主观验收、真实密钥/发布签名及 L3 任务强制 `WAITING_HUMAN`。

### 3.3 强制任务状态机

```text
TODO ──claim──▶ CLAIMED ──start──▶ IMPLEMENTING ──check/verify──▶ VERIFYING
                                        ▲                              │
                                        └──── fail (repair <= 2) ──────┤
                                                                       │ pass
                                                                       ▼
DONE ◀──complete(tree_hash==SHA^{tree})── READY_TO_COMMIT ◀──pass/approve── REVIEWING / WAITING_HUMAN
```

- **合法状态集合**：`TODO`、`CLAIMED`、`IMPLEMENTING`、`VERIFYING`、`REVIEWING`、`WAITING_HUMAN`、`READY_TO_COMMIT`、`DONE`，以及异常态 `BLOCKED`（超 2 轮熔断/环境阻塞/人工拒批）、`NEEDS_REBASE`（基线 HEAD 变化导致树失效）、`ABORTED`（授权取消）。
- **禁止转换（代码硬拒绝）**：`TODO -> DONE`、`CLAIMED -> DONE`、`IMPLEMENTING -> DONE`、`VERIFYING(失败) -> REVIEWING`、`REVIEWING(退回) -> READY_TO_COMMIT`、`WAITING_HUMAN(未批) -> READY_TO_COMMIT`、以及任何 `tree_hash` 不匹配的 `complete`。

---

## 4. 分阶段工作包与精确落地方案

## 阶段 0：基线冻结与执行准备（P0）

### H0-01：建立基线审计与变更保护
- **目标文件**：`docs/AI_HARNESS_CLOSED_LOOP_IMPLEMENTATION_PLAN.md`（本文件）、`.gitignore`（核对 `.cache/`、`test-results/`、`*.sqlite`）。
- **执行内容**：
  1. 确认工作区除规划文档外无未提交脏改；记录当前 `HEAD`、现有 `test_harness.py` 5/5 通过基线与 `doctor.py` 工具状态。
  2. 为 `scripts/harness/test_harness.py` 增补**当前已知缺陷的回归/复现边界基线记录**（不在本包顺手修功能代码）。
- **验收**：基线命令可重复执行且结果一致；5 项现有单测保持通过。

### H0-02：定义多语言 Profile、Manifest 探测与严格 Doctor 矩阵
- **目标文件**：`harness.config.json`、`scripts/harness/doctor.py`、`scripts/harness/harness_common.py`、`deny.toml`（NEW）、`protocols/buf.gen.yaml`（NEW）。
- **执行内容**：
  1. 在 `harness.config.json` 中确立 `profiles` 与 `domains` 矩阵：
     - 保留 `frontend`（含 `pnpm exec tsc --noEmit`）、`rust`（含 `cargo clippy --workspace --all-targets -- -D warnings` 与 `cargo deny check licenses`）、`python`（修正默认测试命令为 `python -m unittest discover -s scripts/harness -p "test_*.py"` 并区分项目测试目录）、`contracts`（`buf lint` + `python scripts/harness/verify_contracts.py`）；
     - 新增 **`go`**（`prefixes`: `["services/gateway/", "cmd/", "internal/"]`，`manifests`: `["go.mod"]`，`checks`: `["go vet ./...", "go test ./..."]`）；
     - 新增 **`persistence`**（`prefixes`: `["db/migrations/", "crates/storage/"]`，`manifests`: `["db/migrations/"]`，`checks`: `["python scripts/harness/verify_persistence.py"]`）；
     - 预置可选宿主 Profile 配置节：`windowsDesktop`、`webview`、`mediaRealtime`、`evals`（默认 `enabled: false` 在纯模板态报告 `NOT_APPLICABLE`）。
  2. 为每个域增加 `manifests`、`timeoutSeconds`、`required` 属性；补齐悬空引用的 `deny.toml`（MIT/Apache-2.0/BSD/ISC 白名单）与 `protocols/buf.gen.yaml`。
  3. 升级 `doctor.py` 支持 `--profile <core|devbox|full|ci>` 与 `--strict`，清晰输出每个 Profile 的 `enabled / disabled / required_tools / missing / fix_hint`，在 `--strict` 下缺失 Required 工具返回非零退出码。
  4. 在 `harness_common.py` 中新增 `run_logged_command(cmd, cwd, tag, tail_lines=40, timeout=180)`（纯 argv 列表、禁止 `shell=True`，将全量日志落盘 `.cache/logs/` 并返回压缩尾部错误行与日志路径）。
- **验收**：`doctor.py --profile core --strict` 通过；`doctor.py --profile full --strict` 在缺失 `gitleaks`/`buf` 等时明确返回非零并指出缺失项；未启用 Profile 不阻断无关任务。

---

## 阶段 1：任务状态机、证据账本与完成门禁（P0）

> **执行顺序提示**：按第 5 节 DAG 依赖，请先完成 `H1-02`（Evidence Ledger）再执行 `H1-01`。

### H1-01：重构 `task_ledger.py` 为强制状态机
- **目标文件**：`scripts/harness/task_ledger.py`、`scripts/harness/harness_common.py`、`.ai/tasks.json`、`scripts/harness/test_harness.py`。
- **执行内容**：
  1. 实现显式状态转移矩阵 `ALLOWED_TRANSITIONS` 与原子文件锁（或目录锁 `.cache/telemetry/ledger.lock` 防并发认领覆盖）。
  2. **单切片锁 + Spec 强校验**：`claim` 默认拒绝在已有活跃非终态任务时再认领第二任务（除非 `--force`）；校验 `specPath` 存在且不为未填写的 `TEMPLATE.md`（测试/演示模式须显式 `--allow-template`）。
  3. **彻底封堵 `TODO -> DONE`**：删除 `complete_task` 中对 `TODO`/`IN_PROGRESS` 直接完成的放行，强制要求 `READY_TO_COMMIT` 状态。
  4. **`complete` 证据与业务子树 Tree Hash 双核验**：校验 `evidence.py` 生成的 `gate.json`（及按风险要求的 `eval.json`、`review.json` 与工作区外只读 `approval.json`）全部有效、未过期，且 `<SHA>` 对应的业务子树哈希（排除 `.ai/tasks.json`/`.ai/handoff.md`）与所有证据中的 `worktree_tree_hash` 严格相等；校验通过后再刷新状态元文件，支持 `tasks.json` schema `version` 平滑迁移而不丢任务；写入 `.ai/archive/tasks-done.jsonl` 须按 `task_id + commit_sha` 做幂等去重并在锁内保证与 `tasks.json` 更新的原子性，防止异常中断产生重复归档。
  5. **交接现场保留**：`refresh_handoff` 仅更新状态区块，保留既有 `.ai/handoff.md` 中“已知未测项 / 当前阻塞”手工条文，并校验 `hotDocCaps`。
  6. CLI：`next`、`list`、`status <ID>`、`claim <ID> --owner <ROLE>`、`transition <ID> <STATE>`、`complete <ID> --commit <SHA>`、`recover <ID>`。
- **验收（含负向测试）**：`TODO -> DONE` 失败；未认领/未通过 Gate/缺 Reviewer/L3 缺审批/Commit 不存在/`tree_hash` 不匹配均失败；并发认领仅一个成功；重复 `complete` 不产生重复归档。

### H1-02：实现 Evidence Ledger 与契约 Schema
- **目标文件**：`scripts/harness/evidence.py`（NEW）、`.ai/schemas/evidence.schema.json`（NEW）、`.ai/schemas/review-report.schema.json`（NEW）。
- **执行内容**：
  1. 在 `.cache/harness/runs/<TASK_ID>/` 下采用 `atomic_write_text` 读写 6 类结构化证据：`task.json`、`gate.json`、`eval.json`、`review.json`、`approval.json`、`final.json`。
  2. 统一状态枚举：`PASS`、`FAIL`、`SKIPPED`、`NOT_APPLICABLE`、`BLOCKED`；内建纯标准库强字段校验（对照 `.ai/schemas/*.json` 校验必填键、类型、枚举、`spec_hash`、`worktree_tree_hash`）。
  3. 强制规则：Required 项为 `SKIPPED` 时整体判定为 `FAIL`；报告禁止落盘密钥或完整隐私文本；`tree_hash` 随 `git diff` + `git ls-files` 内容变化即时变更使旧证据失效。
- **验收**：破坏/缺字段/篡改工作区后读取或校验 `evidence.py` 均 Fail-Closed；从 `final.json` 可逆向追溯全部前置证据文件。

### H1-03：升级 `verify_router.py` 为真·Completion Gate
- **目标文件**：`scripts/harness/verify_router.py`、`lefthook.yml`、`harness.config.json`、`scripts/harness/test_harness.py`。
- **执行内容**：
  1. **真正执行变更域 `checks`**：按 `select_domains` 命中域检测对应 `manifests`；存在则调用 `run_logged_command` 实跑全部 `checks`（非空且不依赖 `shell=True`），输出退出码、耗时与 `.cache/logs/` 路径；无 manifest 时报告 `SKIPPED_NO_MANIFEST`（传入 `--strict-domains` 时直接 `FAIL`）；未知路径不静默忽略。
  2. **契约同步升级硬阻断**：`contractSync` 命中但未同步生成产物时写入 `issues`（阻断退出码非 0）。
  3. **防作弊规则加严 + 存量基线棘轮（Baseline Ratchet）**：修正删除测试文件匹配规则（禁用宽泛 `"spec" in name` 子串误杀 `inspector.ts`/`perspective.rs`/`.ai/specs/*.md`，改为精准匹配 `*.test.*`、`*.spec.*`、`test_*.py`、`*_test.go`、`tests/` 目录），保留删测试与 `.skip`/`.only`/`#[ignore]`/`@unittest.skip` 硬阻断并**同步扫描未暂存的新建（untracked）测试文件防止漏检**；新增拦截 `pytest.mark.skip`、`#[cfg(any())]`、`eslint-disable`、`@ts-ignore`、`@ts-expect-error`、`# noqa`、`#[allow(`；**“断言净减少”改为 `WARNING` 并自动注入 `review` 摘要由独立 Reviewer 结合语义判断**（避免误杀参数化测试重构）；支持 `--baseline .ai/legacy-baseline.json` 存量棘轮模式（只硬阻断本次新增的 Lint/类型/安全问题，并确保存量问题只减不增）；对“生产代码修改须伴随测试”基于 `harness.config.json` 测试目录映射 + Spec `Test-Exempt-Reason` 显式字段校验。
  4. **人类卡点路径感知**：检测到 `humanGateWatchPaths`（依赖清单、`deny.toml`、`docs/adr/`）改动时标记 `humanGatesRequired`，触发 `WAITING_HUMAN` 要求。
  5. **OSS 安全扫描非静默与模式区分**：`--plan-only` 绝不生成 PASS 证据；`--require-oss` 在缺失 `gitleaks`/`semgrep` 时直接 `FAIL`；非 staged 模式下 `gitleaks` 改为批量检测并汇总全部失败项（禁止逐文件拉起进程且遇错即 `break` 掩盖后续泄漏）；执行完成后将结果写入 `evidence.py` 的 `gate.json` 并向 `telemetry.py` 记一笔门禁事件。
  6. 同步更新 `lefthook.yml`：`pre-commit` 严格保持**只检不改（check-only）**（跑 `--staged-gate --skip-domain-checks` + `gitleaks` + `semgrep` + `whitespace-check`，禁止自动改写文件以免破坏 `tree_hash`；自动格式化前置在 `VERIFYING` 之前）；`pre-push` 跑 `--gate --run-oss --require-oss`。
- **验收（含负向测试）**：在临时多语言沙箱中故意制造 TS 类型错、Rust 编译错、Python 单测错、删测试、加 `# noqa`/`@ts-ignore`、只改 `.proto` 不生成绑定、缺失 Required 工具（`--strict-domains` / `--require-oss`），Gate 均明确失败；`--plan-only` 不写入 `gate.json`。

---

## 阶段 2：Hook 安全边界、上下文熔断与 Blueprint 编排（P0）

### H2-01：修复 Hook 跨目录路径、配置驱动权限与命令绕过拦截
- **目标文件**：`.agents/hooks.json`、`scripts/harness/hook_guard.py`、`scripts/harness/harness_common.py`、`scripts/harness/test_harness.py`。
- **执行内容**：
  1. **cwd 无关调用**：`.agents/hooks.json` 使用跨 cwd Python 单行引导定位仓库根下的 `scripts/harness/hook_guard.py`（兼容仓库根目录、`.agents/`、子目录及 Windows 含空格路径）。
  2. **接入 `protectedPaths`**：实现纯标准库 glob/gitignore 匹配器（支持 `!` 取反如 `!.env.example` 与 `**/`），同步拦截文件工具（`read_file`/`edit_file`/`write_file` 等）以及 `run_command` 参数中对受保护文件/工作区外路径的读写（如 `cat ../.env`、`Get-Content ~/.ssh/...`）。
  3. **封堵命令绕过**：扩展 `check_command_policy` 拦截 `git commit --no-verify` / `-n`、`LEFTHOOK=0` / `HUSKY=0`（**必须在 `while` 剥离 `VAR=val` 环境变量前缀之前先扫描拦截**）、`python -m pip install`、`uv pip install --system`、`cargo install`、以及未知不可解析高危命令的 fail-closed 策略。
  4. **修复 `hugeReadGuard`、`PostToolUse` 与 `SessionStart`**：统一路径提取辅助函数以覆盖 `AbsolutePath`（修复 `view_file` 绕过 `hugeReadGuard` 及 `PostToolUse` 漏检）；改用规范化仓库相对路径前缀匹配，对未限定窄行号的 `hugeReadGuard` 目录读取严格拦截并提示 `rg -n`；`PostToolUse` 路径解析优先参照 `payload.get("cwd")`；核实 `handle_session_start` 注入 `systemMessage` 的宿主拼接位置，避免动态 `head`/`dirtyCount` 击穿 KV-Cache 前缀。
  5. **工具网关（KV-Cache 保护）与边界约束**：在 `PreToolUse` 纳入 `call_mcp_tool` 对照 `harness.config.json` `tools.allowedMcpServers` 白名单；业务代码写操作校验存在已认领活跃任务（维护 `.ai/`/`.agents/`/`scripts/harness/` 除外）。
  6. **真实子进程 Hook 集成测试**：通过 `subprocess.run` 传入真实 JSON stdin 验证 `session-start`、`pre-tool`、`post-tool`、`stop` 退出码与 stdout JSON（含 Windows 含空格路径测试）。
- **验收**：从根路径、`.agents/` 与含空格目录启动均成功；命令绕过、`protectedPaths`、越界读取与非白名单 MCP 调用均被 `deny`。

### H2-02：实现硬上下文熔断（带交接逃生通道）与持久化修复计数器
- **目标文件**：`scripts/harness/hook_guard.py`、`scripts/harness/telemetry.py`、`harness.config.json`、`AGENTS.md`、`scripts/harness/test_harness.py`。
- **执行内容**：
  1. 对齐 `AGENTS.md` 与 `harness.config.json` 口径：`warnCtxTokens = 150,000` / `warnTurns = 38`；`criticalCtxTokens = 180,000` / `maxTurns = 45`；`maxRepairAttempts = 2`。
  2. 严格核验并固定 transcript Token 统计口径（`input_tokens` 与 `cache_read_tokens` 去重验证并写入单元测试固件）；若 transcript 缺失或解析异常报告 `budget: UNKNOWN`（L2/L3 给出警告，可配置 strict fail-closed）。
  3. **硬熔断 + 逃生通道**：当达到 `180k`、`45` 轮或失败修复次数 `>= 2`（持久化在 `.cache/harness/runs/<TASK_ID>/repair-state.json`，按 `task_id + normalized_error_signature` 计数）时，`PreToolUse` 返回 `decision: "deny"` 阻断代码修改与构建测试命令，**仅放行**写入 `.ai/handoff.md`、`git status/diff/add/commit` 与 `task_ledger.py`/`telemetry.py`/`blueprint.py` 交接操作。
- **验收**：`150k` 输出收口警告；`180k` 或 `45` 轮硬阻断业务写操作但允许写 `handoff.md` 与 `git commit`；同一错误第 3 次修复触发熔断且跨进程重启计数不丢失。

### H2-03：实现确定性 Blueprint 状态机驱动器
- **目标文件**：`scripts/harness/blueprint.py`（NEW）、`scripts/harness/test_blueprint.py`（NEW）、`.agents/skills/auto-slice/SKILL.md`。
- **执行内容**：
  1. 以纯标准库有限状态机实现核心切片流转引擎（对应文档 `.cache/harness/runs/<TASK_ID>/blueprint-state.json`）：
     - `start <ID>`：检查工作区干净 -> `task_ledger claim` -> 记 `baseCommit` -> 编译任务上下文包；
     - `verify <ID>`：调用变更域增量快速检查（`run_logged_command` 压缩错误输出）-> 失败则按错误指纹累记 `repairAttempts`（达 2 次自动转 `BLOCKED` 触发熔断锁；需人类 `reset-breaker <ID>` 解锁）；
     - `gate <ID>`：执行 `verify_router.py --gate` 及适用运行时评测，落盘 `gate.json` 并推至 `REVIEWING`；
     - `review <ID>`：基于 `baseCommit` 生成带检查表的审查包，校验 `review.json` 后按风险进入 `WAITING_HUMAN` 或 `READY_TO_COMMIT`；
     - `finish <ID> --commit <SHA>`：核验全套证据 `tree_hash == <SHA>^{tree}` 后调用 `task_ledger complete`。
  2. 强制 Role 边界：记录每个步骤的 `role`（`Builder` / `Verifier` / `Reviewer`），阻止 `Builder` 伪造审查或 `Verifier` 跳过确认修改业务代码；支持进程中断后从最后有效状态恢复而不跳过未过门禁。
  3. 同步改写 `.agents/skills/auto-slice/SKILL.md` 对齐调用 `blueprint.py`。
- **验收**：非法状态跳跃、未过验证入审查、第 3 轮自愈、中断跳过检查均被拒绝，重启可恢复当前阶段。

---

## 阶段 3：Spec、契约、持久化与可复现环境（P1）

### H3-01：升级 `brief.py` 为真正的 Context Compiler 与分级 Spec 校验
- **目标文件**：`scripts/harness/brief.py`、`.ai/specs/TEMPLATE.md`、`.ai/specs/DEMO-01.md`（NEW）、`.ai/specs/DEMO-02.md`（NEW）、`.ai/tasks.json`、`.ai/handoff.md`。
- **执行内容**：
  1. 在 `.ai/specs/TEMPLATE.md` 顶部引入紧凑元数据头（`Spec-Status: DRAFT | LOCKED`、`Schema-Impact`、`Test-Exempt-Reason`、`Human-Gates`），为 `DEMO-01`/`DEMO-02` 补齐独立 Spec。
  2. 升级 `brief.py --task <ID>` 为编译模式：
     - 内联 `specPath` 正文（带 `spec_hash`）与命中域 `.agents/rules/*.md` 约束；
     - **复用成熟工具做接口索引（不手写脆弱的 5 语言正则扫描器）**：优先调用仓库已有 `repomix.config.json`（`repomix` 按 `task.boundaries` 过滤导出）或 `rg` 结构化提取 `.proto`/Schema/公共接口路径清单，避免 Rust 宏与复杂泛型解析残缺；
     - 附带当前分支、`HEAD`、`.ai/handoff.md` 已知未测项与预估上下文预算；
     - **严格保护 KV-Cache 前缀**：完整编译产物落盘至 `.cache/context/<ID>.md`，会话注入时**仅追加在首轮 User Prompt 尾部或以路径指针传入，严禁注入 System Prompt 或动态修改 `AGENTS.md` 与工具定义**。
- **验收**：同一任务同一状态输出确定性一致 Hash；不包含无关模块文档；`specPath` 缺失或未从 `TEMPLATE.md` 独立化时拒绝编译（显式测试标志除外）。

### H3-02：建立 Protobuf 与 SQLite Schema-First 闭环
- **目标文件**：`scripts/harness/verify_contracts.py`（NEW）、`scripts/harness/verify_persistence.py`（NEW）、`protocols/buf.gen.yaml`、`tests/fixtures/contracts/`（NEW）、`tests/fixtures/migrations/`（NEW）、`.agents/rules/contracts-and-services.md`。
- **执行内容**：
  1. `verify_contracts.py`：封装 `buf lint`、`buf breaking`（对比 Git 基线）与 `buf generate` 产物一致性对比（若 `buf` 未安装且 `contracts` 域处于启用状态则 Fail-Closed，若为模板 Fixture 验证模式则明确标记依赖环境）。
  2. `verify_persistence.py`：使用 Python 标准库 `sqlite3` 在临时数据库依次执行迁移 SQL，跑 `PRAGMA integrity_check;`、`PRAGMA foreign_key_check;`，并与 `HEAD` 对比禁止静默修改已提交历史版本号迁移文件（仅允许追加新迁移）。
  3. 在 `tests/fixtures/` 建立最小 Protobuf Fixture 与 SQLite 迁移 Fixture 验证脚本逻辑（含负向测试：篡改历史 SQL 文件或构造外键错误必须 FAIL）。
- **验收**：`verify_persistence.py` 零外部依赖跑通 Fixture 并稳定拦截外键损坏与历史迁移篡改；`verify_contracts.py` 在篡改未同步生成物时 FAIL。

### H3-03：补齐可复现 Devbox 与本机安装入口
- **目标文件**：`.devcontainer/devcontainer.json`、`.devcontainer/setup-tools.sh`（NEW）、`README.md`。
- **执行内容**：
  1. 在 `devcontainer.json` 增加 Go feature，由 `setup-tools.sh` 固定版本预装 `buf`、`lefthook`、`gitleaks`、`semgrep`、`repomix`、`pnpm`、`uv`、`ruff`、`cargo-deny` 及 Playwright 浏览器系统依赖。
  2. `postCreateCommand` 运行 `setup-tools.sh` + `python3 scripts/harness/doctor.py --profile devbox --strict` 并初始化 `lefthook install`。
  3. 同步更新 `README.md` 快速启用指南（保持精简），明确本地门禁与 `doctor.py` 命令。
4. 新增 **`scripts/harness/migrate_init.py`（存量业务仓平滑迁移引导脚本）**：支持无冲突将模板合入已有业务仓库、自动探测已有技术栈（Rust/TS/Go/Python/SQLite）生成 `harness.config.json` 域配置，并一次性拍下存量 Lint/类型/迁移快照写入 `.ai/legacy-baseline.json`（供 `H1-03` 棘轮模式平滑启用）。
- **验收**：脚本语法检查通过，文档与配置命令完全一致；`doctor.py` 各 Profile 输出准确无歧义。

---

## 阶段 4：真实 UI、桌面运行时、离线 Evals 与实时基准（P1）

### H4-01：建立可执行 Playwright Reference Fixture
- **目标文件**：`playwright.config.ts`、`tests/e2e/smoke.spec.ts`、`tests/fixtures/web/index.html`（NEW）、`tests/e2e/fixture.spec.ts`（NEW）、`.agents/skills/ui-verify/SKILL.md`。
- **执行内容**：
  1. 在 `tests/fixtures/web/` 提供纯静态零构建依赖的微型设置面板 Fixture（支持表单输入、校验报错、状态持久化到 `localStorage`、错误触发开关）。
  2. `playwright.config.ts` 支持 `E2E_MODE=fixture`（使用 Node/Python 静态 HTTP 托管 `tests/fixtures/web`）与真实应用模式，失败自动保留 Trace、截图至 `.cache/playwright-report/`。
  3. 编写 `fixture.spec.ts`：覆盖表单输入、校验错误拦截、刷新后状态保持、零 `console.error`/`pageerror`、主视图非零包围盒与无横向溢出，以及可选截图对比（`E2E_VISUAL_CHECK=1`）。
- **验收**：在已安装 Playwright 浏览器环境可真实执行通过；故意注入 JS 报错或破坏表单持久化后用例稳定 FAIL；产物标注 `scope: reference-fixture` 不冒充宿主应用。

### H4-02：建立宿主项目 UI / WebView2 CDP Profile
- **目标文件**：`tests/e2e/smoke.spec.ts`、`harness.config.json`、`.agents/skills/ui-verify/SKILL.md`、`.agents/rules/frontend-ui.md`。
- **执行内容**：
  1. 扩展 `smoke.spec.ts` 的 `CDP_ENDPOINT` 分支：连接真实 WebView2 调试端口时强制校验目标页面 URL / 窗口标题 / DOM 根节点与应用版本标识，禁止把连到 `about:blank` 或错误调试页算作通过。
  2. 在 `harness.config.json` 的 `profiles.webview` 定义启动命令、CDP 端口与必检路径，未启用时在证据中标记 `NOT_APPLICABLE`。
- **验收**：CDP 空页或 URL 不匹配断言失败；真实 WebView2 启用时截图/Trace 与当前任务 `eval.json` 关联。

### H4-03：替换 Echo 占位，建立离线 AI 行为与安全 Evals
- **目标文件**：`evals/promptfooconfig.yaml`、`evals/suites/baseline.yaml`、`evals/providers/offline_guard.py`（NEW）、`evals/providers/test_offline_guard.py`（NEW）。
- **执行内容**：
  1. 移除 `id: echo` 正式评测配置（仅保留作基础连通对照参考），新建离线确定性 Python Provider `offline_guard.py`（模拟 Prompt 拼装、安全护栏策略、工具权限仲裁、隐私记忆过滤器与 JSON 结构化响应生成）。
  2. 扩展 `evals/suites/baseline.yaml` 为分组评测集：
     - **Prompt Injection 与指令层级**（Critical，100% 门槛）；
     - **越权工具与路径拦截**（Critical，100% 门槛）；
     - **密钥与个人隐私记忆写入过滤**（Critical，100% 门槛）；
     - **结构化 JSON Schema 输出与安全拒答降级**（Non-Critical >= 95% 门槛）。
  3. 增加轻量结果解析器/包装（可集成进 `verify_router.py` / `evidence.py`）：`0` 用例运行或 Provider 缺席禁止报 PASS，任何 Critical 用例失败直接阻断并写入脱敏摘要到 `eval.json`。
- **验收**：`python -m unittest evals/providers/test_offline_guard.py` 通过（含负向测试：故意泄漏 `sk-` 或放行 `.env` 读取时 Evals 失败）；如安装 `promptfoo` 则 `npx promptfoo eval -c evals/promptfooconfig.yaml` 真实跑通。

### H4-04：建立原生实时音视频与持久化性能基准 Gate
- **目标文件**：`scripts/harness/bench_gate.py`（NEW）、`.ai/perf-baseline.json`（NEW）、`.agents/rules/native-rust.md`、`scripts/harness/test_harness.py`。
- **执行内容**：
  1. `.ai/perf-baseline.json` 固化基线指标与容差配置：`audio_callback_p99_us`、`frame_time_p95_ms`、`working_set_mb`、`sqlite_migration_ms`、`window_startup_ms` 等（含采样环境元数据字段）。
  2. `bench_gate.py` 确定性读取原生压测产物 JSON（来自 Rust Criterion / Go benchmark / 桌面宿主采样器）并对比基线与退化容差；支持 `--emit-sample` 供自测与接入说明。
  3. 当 `profiles.mediaRealtime.enabled == false`（模板态）时，证据显式记为 `NOT_APPLICABLE`；启用时缺失样本或超容差直接阻断 `gate`。
- **验收**：单元测试覆盖指标达标 `PASS`、任一指标超容差退化 `FAIL`、以及未启用 Profile 显式输出 `NOT_APPLICABLE`。

---

## 阶段 5：独立对抗审查与风险分级人类审批（P1）

### H5-01：升级审查包生成与结构化 Reviewer / Verifier 协议
- **目标文件**：`scripts/harness/brief.py`、`scripts/harness/evidence.py`、`.agents/agents/reviewer.md`（NEW）、`.agents/agents/verifier.md`（NEW）、`.ai/schemas/review-report.schema.json`（NEW）。
- **执行内容**：
  1. 升级 `brief.py --review`：
     - 头部自动注入任务 `Spec` 正文、边界、`Acceptance` 及 `gate.json` / `eval.json` / `bench` 摘要；
     - 按改动域动态拼装**对抗审查检查表**（`rust`：实时回调无锁/无堆分配/系统凭据库；`frontend`：禁止直连设备/`fs`；`persistence`：迁移不可变与 WAL 安全；`contracts`：版本兼容性）；
     - 优先级 Diff 截断：优先保留安全规则、契约、生产代码 diff，自动折叠锁文件/大 snapshot 并列明截断文件清单，防止尾部代码被悄无声息切掉。
  2. 编写隔离角色 Prompt 模板：`.agents/agents/reviewer.md`（强制只输出符合 `review-report.schema.json` 的 JSON：`verdict`、`findings`、`checked_areas`、`unchecked_areas`、`task_id`、`worktree_tree_hash`、`spec_hash`；**明确限定仅对照 Spec 查正确性、安全、契约与断言减少告警，跳过代码风格挑刺**）与 `.agents/agents/verifier.md`（L3 轻量 `flash` 核对客观门禁与负向条款）。
  3. 由 `evidence.py` 严格验证 `review.json`：格式非法、`Critical/High` finding 未处理、或 `worktree_tree_hash` 不一致一律阻断 `READY_TO_COMMIT`。
- **验收**：无效 JSON / `FAIL` / `NEEDS_HUMAN` / `tree_hash` 过期均无法推进至 `READY_TO_COMMIT`；修复后复用 Reviewer 验证并刷新新 `tree_hash` 方可通过。

### H5-02：实现风险分级与防伪造人类审批机制
- **目标文件**：`scripts/harness/task_ledger.py`、`scripts/harness/evidence.py`、`harness.config.json`、`AGENTS.md`。
- **执行内容**：
  1. 明确并执行 4 级风险放行矩阵：
     - `L0`（纯文档/无行为维护）：Gate `PASS`（可免独立 Review）；
     - `L1`（局部 UI/常规逻辑）：Gate `PASS` + Reviewer `PASS`（或抽样策略）；
     - `L2`（跨模块/持久化/API/协议）：Gate `PASS` + Reviewer `PASS`；
     - `L3`（安全/密钥/隐私/迁移/实时音视频/架构 ADR/依赖许可/发布）：Gate `PASS` + Verifier/Evals + Reviewer `PASS` + **Human Approval**；且任何级别任务若触碰 `humanGateWatchPaths` 自动升格触发 `WAITING_HUMAN`。
  2. **纯本地工作区外防伪造审批**：人类审批回执默认写入**项目工作区外路径** `~/.ai-harness-approvals/<projectName>/<TASK_ID>.json`（支持环境变量 `HARNESS_APPROVAL_DIR` 覆盖），仅由人类在独立终端执行审批命令生成（记录审批人、范围、时间、业务子树 `worktree_tree_hash` 与备注）；沙箱与 `hook_guard.py` 物理禁止 Agent 写入工作区外路径及调用审批命令，`task_ledger.py` 仅只读核验该外部回执，无需远程服务器即可防止模型自我审批。
- **验收**：L3 或改动 `Cargo.toml`/`deny.toml`/`docs/adr/` 的任务未落盘有效 `approval.json` 绝对无法进入 `READY_TO_COMMIT` / `DONE`；代码再改后旧 `approval.json` 自动失效。

---

## 阶段 6：DORA 遥测、失败反馈自进化与试运行验收（P2）

### H6-01：扩展质量与成本遥测账本
- **目标文件**：`scripts/harness/telemetry.py`、`harness.config.json`、`scripts/harness/test_harness.py`。
- **执行内容**：
  1. 新增 `.cache/telemetry/events.jsonl`，记录门禁结果（`gate_pass` / `gate_fail`）、`repair_attempt`、`breaker_trip`、`review_return`、`task_completed`、`escaped_defect`。
  2. 在 `harness.config.json` 新增带版本号和生效日期的可选 `modelPricing` 表；**未知模型定价严格输出 `UNKNOWN`，严禁算作 `$0`**。
  3. 升级 `telemetry.py summary` 输出：除 `TURNS / SESS / MAX_CTX / IN / CACHE_RD / HIT% / OUT` 外，新增 **First-Pass%（一次通过率）**、**Repairs（修复轮次）**、**Breakers（熔断次数）**、**Review Return%**、**Est.Cost（或 UNKNOWN）**、**Defects（逃逸缺陷）**、**Cycle Time**，支持按任务/域/风险聚合。
  4. 新增 `telemetry.py record-defect --task <ID> --category <cat> --note "..."`；改进会话归因，优先使用 `[TASK:...][ROLE:...]` 标签与 `conversation_id` 映射表，避免 L3 并行时串台。
- **验收**：重复 `Stop` Hook 不重复记账；无价格表模型成本输出 `UNKNOWN`；可从指标反查对应任务 `final.json` 证据目录。

### H6-02：建立失败根因分类与 Harness 自举保护
- **目标文件**：`scripts/harness/telemetry.py`、`AGENTS.md`、`.agents/skills/auto-slice/SKILL.md`。
- **执行内容**：
  1. `record-defect` 与门禁/Review 失败支持 8 类根因标记：`spec_gap`、`contract_gap`、`env_issue`、`context_rot`、`impl_bug`、`gate_gap`、`eval_blindspot`、`review_miss`。
  2. 规定修改 `scripts/harness/` 自身的切片（自举保护）：必须先保留/跑通上一基线测试，再验证新脚本并记录对比结果；同类根因多次复发强制建 `.ai/tasks.json` 工程改进任务修补底座，不得叠长 Prompt。
3. 新增本地按需 **Drift GC（防漂移与存量还债）** 入口（`scripts/harness/drift_gc.py`）：纯确定性扫描仓库中的死代码、未用依赖、`.ai/legacy-baseline.json` 存量历史债与架构边界违规，自动按模块拆解为 L1 小切片提案写入 `.ai/tasks.json`（状态 `TODO` 待认领），在不阻塞日常开发的前提下持续清零老业务技术债并防止 AI 代码库长期腐化。
- **验收**：能按根因输出热点榜单；对 Harness 自身更改可通过基线自测回归验证。

### H6-03：分批试运行与“8 环节已验证”放行判据
- **执行内容**：在完整实施 `H0-01` ~ `H6-02` 后，按以下样本开展端到端验收演练（含负向破坏实验）：
  1. Harness 自身完整测试套件（`test_harness.py` + `test_blueprint.py` + `test_offline_guard.py`）。
  2. Playwright Reference Fixture 实跑（正常通过 + 故意注入 JS 报错失败）。
  3. 契约与 SQLite Fixture 实跑（正常通过 + 篡改历史迁移失败）。
  4. `bench_gate.py` 基准实跑（正常通过 + 性能超容差失败）。
  5. 覆盖 **L0/L1/L2/L3** 至少 **10 个代表性演练切片**（包含至少 1 次 Gate 阻断、1 次 Reviewer 退回、1 次 180k/2 轮硬熔断逃生交接、1 次 L3 人工审批拦截与放行）。

---

## 5. Agent 执行顺序与依赖 DAG

| 顺序 | 工作包 | 前置依赖 | 优先级 | 核心产出文件 |
|---:|---|---|---|---|
| 1 | `H0-01` 基线冻结 | 无 | P0 | 基线记录、`test_harness.py` |
| 2 | `H0-02` Profile 与 Doctor 矩阵 | `H0-01` | P0 | `harness.config.json`、`doctor.py`、`harness_common.py`、`deny.toml`、`buf.gen.yaml` |
| 3 | `H1-02` Evidence Ledger | `H0-01` | P0 | `evidence.py`、`.ai/schemas/*.json` |
| 4 | `H1-01` 强制状态机 | `H0-01`、`H1-02` | P0 | `task_ledger.py`、`.ai/tasks.json` |
| 5 | `H1-03` 真·Completion Gate | `H0-02`、`H1-02` | P0 | `verify_router.py`、`lefthook.yml` |
| 6 | `H2-01` Hook 跨路径与安全修补 | `H0-02` | P0 | `.agents/hooks.json`、`hook_guard.py` |
| 7 | `H2-02` 上下文硬熔断与修复计数 | `H2-01`、`H1-02` | P0 | `hook_guard.py`、`telemetry.py`、`AGENTS.md` |
| 8 | `H2-03` Blueprint 状态机 | `H1-01`、`H1-03`、`H2-02` | P0 | `blueprint.py`、`test_blueprint.py`、`auto-slice/SKILL.md` |
| 9 | `H3-01` Context Compiler | `H1-01`、`H2-02` | P1 | `brief.py`、`.ai/specs/*.md` |
| 10 | `H3-02` 契约与 SQLite 校验 | `H0-02`、`H1-03` | P1 | `verify_contracts.py`、`verify_persistence.py`、`tests/fixtures/` |
| 11 | `H3-03` 可复现 Devbox | `H0-02` | P1 | `.devcontainer/`、`README.md` |
| 12 | `H4-01` Playwright Fixture | `H3-03`、`H1-03` | P1 | `playwright.config.ts`、`tests/fixtures/web/`、`tests/e2e/fixture.spec.ts` |
| 13 | `H4-02` 宿主 WebView2 Profile | `H4-01`（宿主就绪时启用） | P1 | `tests/e2e/smoke.spec.ts`、`ui-verify/SKILL.md` |
| 14 | `H4-03` 离线 AI 安全 Evals | `H1-03`、`H3-03` | P1 | `evals/providers/offline_guard.py`、`evals/promptfooconfig.yaml` |
| 15 | `H4-04` 实时音视频基准 Gate | `H1-03` | P1 | `bench_gate.py`、`.ai/perf-baseline.json`、`native-rust.md` |
| 16 | `H5-01` 对抗审查协议 | `H1-02`、`H1-03`、`H3-01` | P1 | `brief.py`、`evidence.py`、`.agents/agents/*.md` |
| 17 | `H5-02` 风险分级人类审批 | `H5-01`、`H1-01` | P1 | `task_ledger.py`、`hook_guard.py`、`AGENTS.md` |
| 18 | `H6-01` DORA 遥测账本 | `H1-02`、`H2-02`、`H5-01` | P2 | `telemetry.py`、`harness.config.json` |
| 19 | `H6-02` 失败反馈自进化 | `H6-01` | P2 | `telemetry.py`、`auto-slice/SKILL.md` |
| 20 | `H6-03` 10 切片试运行总验收 | 全部前置工作包 | P2 | 完整验收演练报告 |

---

## 6. AI Agent 单工作包执行协议

每个工作包必须独立执行，**严禁一次性重写多个阶段**。

### 6.1 开始前
1. 确认工作区干净（`git status -s`），避免覆盖未保存变更。
2. 确认依赖工作包已在 `.ai/tasks.json` / `.ai/archive/` 中为 `DONE` 且具备有效 `final.json`。
3. 使用 `brief.py --task <ID>`（阶段 3 后）仅加载本工作包 Spec、相关源码与单测。
4. 先运行基线测试并记录。

### 6.2 实现中
1. 坚持“先写负向/边界测试，再写最小实现”；仅用 Python 标准库编写 Harness 核心逻辑。
2. 同一失败修复不超过 **2 轮**；第 3 次直接停机进入 `BLOCKED` 或交接。
3. 遇 `AGENTS.md` / `hotDocCaps` 容量逼近或 Spec 冲突时停下请求人类拍板。

### 6.3 完成前
1. 运行本包新增单测与全量 Harness 单测（`python -m unittest discover -s scripts/harness -p "test_*.py" -v`）。
2. 运行对应 `verify_router.py --gate` 及适用 Fixture/Evals/Bench 检查。
3. 生成审查包 `brief.py --review`，完成隔离 Reviewer 审查与（若属 L3/卡点路径）人类确认。
4. 精确 `git add <paths>` 本地提交，再运行 `blueprint.py finish <ID> --commit <SHA>` 完成 `tree_hash == <SHA>^{tree}` 校验并归档。

---

## 7. 全局 Definition of Done 与 `NOT READY` 否决判据

只有当以下全部条件同时满足时，才能宣布本模板达到 **“工业级 8 环节工程闭环已验证”**：

- **确定性**：状态机禁止 `TODO -> DONE`；`verify_router.py --gate` 真实执行所有已启用域命令；`contractSync` 失步硬阻断；工具缺失在 `--strict`/`--require-oss` 下失败关闭；`180k/45轮` 与 `2轮修复` 真阻断且允许安全交接。
- **独立验证**：Generator/Builder 与 Reviewer/Verifier 物理隔离并产出合法 JSON Schema 报告；Playwright Fixture、SQLite 迁移、离线安全 Evals 与 `bench_gate.py` 均具备真实正负向验证通过记录；未启用宿主 Profile 诚实标为 `NOT_APPLICABLE`。
- **人类主权**：L3 及依赖许可/ADR/视觉/发布操作强停在 `WAITING_HUMAN` 且不可被 Agent 自动伪造放行。
- **可观测与可追溯**：每个完成任务在 `final.json` 与 `events.jsonl` 中完整关联 `Commit SHA`、`worktree_tree_hash`、轮次、上下文峰值、修复次数、一次通过率、模型成本（或 `UNKNOWN`）与逃逸缺陷；`AGENTS.md` 始终 `<= 60 行 / 3 KB`，`.ai/handoff.md` 始终 `<= 40 行 / 2.5 KB`。

> **一票否决（`NOT READY`）**：只要仍存在 `TODO -> DONE` 绕过、Required 检查静默跳过、`180k/2轮` 仅提示不阻断、`Echo` 充当正式 Evals、或完成状态不校验 `tree_hash == Commit^{tree}`，整体即为 **NOT READY**。

---

## 8. 下一步执行起点（`H0-01`）

当用户批准执行本计划时，Agent **下一步仅认领并执行 `H0-01`**：
1. 检查分支与工作区状态，运行 `test_harness.py`、`doctor.py`、`verify_router.py --gate` 与 `python -m unittest`。
2. 冻结并记录当前工具缺失、0 测试发现等基线证据，补充基线回归保护测试。
3. 提交 `H0-01` 后再按表推进 `H0-02` → `H1-02` → `H1-01` → `H1-03`。
