# AI Harness 8 环节工程闭环最终验收报告（H6-03）

- **工作包**：`H6-03`（P2 阶段收尾总验收）
- **基线提交**：`2bd7559af0aae33adb7c09cfdd92304ee3d451c4`（`H6-02`）
- **验收环境**：Windows / PowerShell (`pwsh`), Python stdlib only, Git `C:\Program Files\Git\cmd\git.EXE`, Node `v26.13.1`, Chromium (`ms-playwright/chromium-1255` + 缓存 `playwright@1.65.2`)
- **模板宿主机 Profile 状态说明**：`windowsDesktop` / `webview` / `mediaRealtime` / `evals` 在模板默认 `harness.config.json` 中保持 `enabled: false`（诚实报告 `NOT_APPLICABLE`）；各能力在隔离沙箱与 Reference Fixture 中完成真实正/负向验证，未伪造宿主原生客户端或真机结论。
- **最终结论**：**`READY`（工业级 8 环节工程闭环已验证）**

---

## 1. 五类端到端验收演练实证

### ① 全量 Harness + Evals 单测全绿与 Doctor 矩阵

| 检查项 | 执行命令 | 实测结果 | 退出码 |
|---|---|---|---:|
| Harness 基线单测（`H0-01`~`H6-02`） | `python -m unittest discover -s scripts/harness -p "test_*.py" -v` | `Ran 105 tests in 247.450s — OK` | `0` |
| 离线安全 Evals 单测 | `python -m unittest evals/providers/test_offline_guard.py -v` | `Ran 8 tests in 0.044s — OK`（覆盖 4 组 >=16 用例；含泄漏 `sk-` 与放行 `.env` 负向阻断） | `0` |
| `H6-03` 10 切片验收套件 | `python -m unittest scripts/harness/test_e2e_acceptance.py -v` | `Ran 4 tests in 183.304s — OK` | `0` |
| `doctor.py` Core 严格模式 | `python scripts/harness/doctor.py --profile core --strict` | `Core ready: True | Profile: core (ready=True, strict=True)` | `0` |
| `doctor.py` Full 严格模式（负向） | `python scripts/harness/doctor.py --profile full --strict` | `Missing required tools: lefthook, gitleaks, semgrep, repomix, buf, ruff, cargo-deny, go` | `1` |

---

### ② Playwright Reference Fixture 正/负向实跑

使用缓存的 `playwright@1.65.2` 与 `ms-playwright` Chromium（在系统临时目录挂载 `@playwright/test` shim，仓库保持零脏文件）执行真实无头浏览器渲染验证：

- **正向演练**（`E2E_MODE=fixture` 运行 `playwright.config.ts`）：
  - 结果：`Running 5 tests using 2 workers` -> **`5 passed (4.1s)`**，`EXIT=0`
  - 覆盖用例：`tests/e2e/fixture.spec.ts`（4 条：scope 标记与零报错渲染、非法表单拦截与禁止持久化、合法配置重载持久化与重置、1280x720 与 375x667 零横向溢出）+ `tests/e2e/smoke.spec.ts`（1 条：`scope: reference-fixture` 主视图零报错）。
- **负向演练**（在独立 `TEMP` 沙箱复制 `playwright.config.ts` / `tests/e2e/` / `tests/fixtures/web/` 并向 `index.html` 注入 `console.error("INJECTED_JS_RUNTIME_FAILURE")` 与 `throw new Error("INJECTED_PAGEERROR")`，端口 `http://127.0.0.1:4174`）：
  - 结果：**`5 failed`**，`PW_NEG_EXIT=1`
  - 失败产物：自动在沙箱 `.cache/playwright-artifacts/` 保留 `test-failed-1.png` 截图与 `trace.zip`，并准确捕获 `console.error: INJECTED_JS_RUNTIME_FAILURE` 与 `pageerror: INJECTED_PAGEERROR`。

---

### ③ 契约与 SQLite Fixture 正/负向实跑

| 检查项 | 执行命令 / 场景 | 实测关键输出 | 退出码 |
|---|---|---|---:|
| 契约 Fixture 正向 | `python scripts/harness/verify_contracts.py --fixture --json` | `"ok": true, "status": "PASS", "proto_files": ["harness/v1/echo.proto"], "environment_dependency": "buf_cli_missing: ran fixture structural & golden-manifest verification; live buf skipped"` | `0` |
| 契约 Fixture 负向 | 在临时沙箱篡改 `tests/fixtures/contracts/valid/harness/v1/echo.proto` 后运行 `verify_contracts.py --root <tmp> --fixture --json` | `"ok": false, "status": "FAIL", "issues": ["contract-fixture-drift: missing=0, modified=1, extra=0"]` | `1` |
| SQLite Fixture 正向 | `python scripts/harness/verify_persistence.py --fixture --json` | `"ok": true, "status": "PASS", "applied_migrations": ["0001_init.sql", "0002_add_messages.sql"], "integrity_check": "ok", "foreign_key_violations": [], "history_check": {"status": "PASS"}` | `0` |
| SQLite 外键破坏负向 | `python scripts/harness/verify_persistence.py --migrations-dir tests/fixtures/migrations/invalid_fk --json` | `"ok": false, "status": "FAIL", "issues": ["foreign-key-check-failed (0002_broken_fk.sql): 1 violation(s) detected"]` | `1` |
| SQLite 历史迁移篡改负向 | 在临时 Git 仓库提交 `0001_init.sql` 后修改其内容并运行 `verify_persistence.py --root <tmp> --require-git --json` | `"ok": false, "status": "FAIL", "history_check": {"status": "FAIL", "modified": ["db/migrations/0001_init.sql"]}, "issues": ["historical-migration-modified: db/migrations/0001_init.sql"]` | `1` |

---

### ④ `bench_gate.py` 正/负向与未启用 Profile 实跑

| 检查项 | 执行命令 / 场景 | 实测关键输出 | 退出码 |
|---|---|---|---:|
| 模板未启用 Profile | `python scripts/harness/bench_gate.py --gate --json` | `"ok": true, "status": "NOT_APPLICABLE", "profile_enabled": false` | `0` |
| 基准达标正向 | `--emit-sample <tmp>/pass.json` 后执行 `bench_gate.py --gate --force --sample <tmp>/pass.json --json` | `"ok": true, "status": "PASS", "passed_count": 5, "failed_count": 0`（5 项指标全优于基线 -5.0%） | `0` |
| 指标超容差退化负向 | 将 `audio_callback_p99_us` 篡改为 `1500.0` 后执行 `bench_gate.py --gate --force --sample <tmp>/fail.json --json` | `"ok": false, "status": "FAIL", "passed_count": 4, "failed_count": 1, "issues": ["metric-regression: 'audio_callback_p99_us' actual=1500.0us violates limit <= 920.0us (baseline=800.0us, delta=+87.50%)"]` | `1` |

---

### ⑤ 隔离沙箱 10 切片 `L0/L1/L2/L3` 试运行实证（`scripts/harness/test_e2e_acceptance.py`）

`TenSliceEndToEndAcceptanceTests.test_ten_representative_slices_and_dora_closeout` 在完全隔离的 `tempfile.TemporaryDirectory` Git 仓库与工作区外 `HARNESS_APPROVAL_DIR` 中串联执行以下 10 个垂直切片，并全部归档至 `.ai/archive/tasks-done.jsonl` 与 `.cache/harness/runs/<ID>/final.json`：

| 切片 ID | 风险级 | 演练场景与触发的关键防线 | 验证结果 |
|---|---|---|---|
| `SLICE-01` | `L0` | 纯文档更新（`docs/guide.md`）；先验证 `TODO -> DONE` 被 `task_ledger.complete_task` 硬拒绝，再经 `start -> verify -> gate -> finish` 闭环 | `DONE`（`eval_status=NOT_APPLICABLE`） |
| `SLICE-02` | `L1` | 本地 Python 功能（`calc.mul` + 单测）一次通过基线路径 | `DONE`（First-Pass） |
| `SLICE-03` | `L1` | **Gate 阻断与修复**：注入 `# noqa` 且不改测试 -> `gate_slice` 硬阻断（命中 `anti-cheat` 与 `missing-tests`），记录 `gate_fail(root_cause=gate_gap)`；清理并补测后重跑通过 | `DONE` |
| `SLICE-04` | `L2` | **Reviewer 退回闭环**：独立 `Reviewer` 返回 `FAIL(HIGH)` -> 自动退回 `IMPLEMENTING` 并清除 `last_verify`/`last_gate`，记录 `review_return(root_cause=review_miss)`；修复边界并重跑 `verify -> gate -> review PASS` | `DONE` |
| `SLICE-05` | `L2` | **2 轮自愈 + 180k/45 轮硬熔断逃生通道**：同错连败 2 轮触发 `repair-state.json` 熔断（`BLOCKED`）；`hook_guard.handle_pre_tool` 在 `185k/45轮` + 熔断态 `deny` 业务写与 `unittest` 命令，但**放行** `.ai/handoff.md`、`git commit`、`blueprint.py handoff`（并验证 `155k/10轮` `WARN` 允许编辑）；人类执行 `reset-breaker` 后修复完成 | `DONE` |
| `SLICE-06` | `L2` | **Protobuf `contractSync` 失步阻断**：仅改 `protocols/example.proto` 未生成 `packages/protocol/` -> `gate_slice` 硬阻断；补齐 `example_pb.ts` 后重跑通过 | `DONE` |
| `SLICE-07` | `L2` | **SQLite 持久化迁移门禁**：追加 `0003_audit_log.sql` -> `verify_persistence.py` 执行 `PRAGMA integrity_check` 与 `foreign_key_check` 并通过 `Reviewer` | `DONE` |
| `SLICE-08` | `L1 -> WAITING_HUMAN` | **高危路径自动升格**：修改 `deny.toml` 触发 `humanGateWatchPaths`，`humanGatesRequired=True` 强制拦截 `READY_TO_COMMIT`，经外部人工审批回执放行 | `DONE` |
| `SLICE-09` | `L3` | **离线 Evals + L3 工作区外人类审批防伪与 Tree Hash 失效验证**：启用 `profiles.evals` 实跑 `test_offline_guard.py`（`PASS`）；`hook_guard` 物理拒绝 Agent 写 `HARNESS_APPROVAL_DIR` 或调用 `task_ledger.py approve`；未批无法推进；人类批后故意修改业务代码 1 字节，验证旧 `approval.json` 与 `gate.json` 立即因 `worktree_tree_hash` 不匹配失效；重跑 `verify -> gate -> review -> re-approve` 并校验 `commit_tree_hash == commit^{tree}` | `DONE` |
| `SLICE-10` | `L3` | **`mediaRealtime` `bench_gate` + DORA 遥测与 `drift_gc.py` 收口**：启用 `profiles.mediaRealtime`，超容差样本（`1400.0us`）阻断 Gate，合规样本放行并经人工审批完成；`telemetry.py` 写入含未定价模型 `custom-unpriced-v1` 的转录（校验 `Est.Cost == "UNKNOWN"`，严禁算 `$0`）与 `record-defect`，验证 10 切片 `First-Pass%`/`Repairs`/`Breakers`/`Review Return%`/`Defects`/热点榜与 `final.json` 逆向追溯；`drift_gc.py` 确定性扫描生成 L1 还债 `TODO` 切片 | `DONE` |

---

## 2. 第 7 节全局 Definition of Done（DoD）逐项核验

| DoD 维度 | 核验条款 | 实测依据与模块支撑 | 状态 |
|---|---|---|---|
| **确定性** | 状态机禁止 `TODO -> DONE` | `task_ledger.py` `ALLOWED_TRANSITIONS` + `SLICE-01` 与 `test_harness.py` 负向断言 | `READY` |
| **确定性** | `verify_router.py --gate` 真实执行所有已启用域命令 | `verify_router.py` 调用 `run_logged_command` 实跑 `checks`（`unittest`/`verify_contracts`/`verify_persistence`），日志落盘 `.cache/logs/` | `READY` |
| **确定性** | `contractSync` 失步硬阻断 | `SLICE-06` 与 `test_harness.py` 验证写入 `issues` 并返回非零退出码 | `READY` |
| **确定性** | 工具缺失在 `--strict` / `--require-oss` 下失败关闭 | `doctor.py --profile full --strict` 返回 `EXIT=1`；`verify_router.py --strict-domains/--require-oss` 硬阻断 | `READY` |
| **确定性** | `180k/45轮` 与 `2轮修复` 真阻断且允许安全交接 | `SLICE-05` 验证 `hook_guard.py` 对业务写与测试命令返回 `deny`，逃生通道放行 `.ai/handoff.md`、`git commit` 与交接脚本 | `READY` |
| **独立验证** | Builder 与 Reviewer/Verifier 物理隔离并产出合法 JSON Schema 报告 | `blueprint.py` + `.ai/schemas/review-report.schema.json` + `.agents/agents/{reviewer,verifier}.md` 强制校验角色与 `unchecked_areas` | `READY` |
| **独立验证** | Playwright Fixture、SQLite 迁移、离线安全 Evals、`bench_gate.py` 均具真实正负向通过记录 | 上述第 ②③④ 节全部真实执行并留存正/负向命令输出 | `READY` |
| **独立验证** | 未启用宿主 Profile 诚实标为 `NOT_APPLICABLE` | `doctor.py`、`bench_gate.py` 与 `SLICE-01` `eval.json` 均输出 `NOT_APPLICABLE` | `READY` |
| **人类主权** | L3 及依赖许可/ADR/视觉/发布操作强停在 `WAITING_HUMAN` 且不可被 Agent 伪造放行 | `SLICE-08`/`SLICE-09`/`SLICE-10` 与 `test_human_approval.py` 验证工作区外 `HARNESS_APPROVAL_DIR` 只读核验及 `hook_guard.py` 物理拦截 | `READY` |
| **可观测与可追溯** | `final.json` 与 `events.jsonl` 完整关联 Commit SHA、`worktree_tree_hash`、轮次、上下文峰值、修复次数、一次通过率、模型成本（或 `UNKNOWN`）与逃逸缺陷 | `SLICE-10` 验证 10 切片 `final.json` 全量逆向可追溯，`telemetry.py summary` 输出全部 DORA 指标且未知模型严格输出 `UNKNOWN` | `READY` |
| **可观测与可追溯** | 热文档容量硬约束：`AGENTS.md <= 60 行 / 3 KB`，`.ai/handoff.md <= 40 行 / 2.5 KB` | 实测 `AGENTS.md` = **23 行 / 2,923 字节**；`.ai/handoff.md` = **10 行 / 644 字节**（且纳入 `verify_router.py` 门禁检查） | `READY` |

---

## 3. 第 7 节 `NOT READY` 一票否决判据审计

| 一票否决判据 | 审计结果 | 说明 |
|---|---|---|
| 是否仍存在 `TODO -> DONE` 绕过？ | **否（已封堵）** | `task_ledger.py` 强制要求 `READY_TO_COMMIT` 状态与完整证据链，`SLICE-01` 负向实测拦截 |
| 是否存在 Required 检查静默跳过？ | **否（已封堵）** | `evidence.py` 将 Required `SKIPPED` 判 `FAIL`；`--strict-domains`、`--require-oss`、`doctor --strict` 与 0 用例 Eval 均失败关闭 |
| 是否存在 `180k/2轮` 仅提示不阻断？ | **否（已封堵）** | `hook_guard.py` 在 `180k/45轮` 或 `repair >= 2` 时返回 `"decision": "deny"`，仅放行逃生通道 |
| 是否仍用 `Echo` 充当正式 Evals？ | **否（已替换）** | `evals/promptfooconfig.yaml` 已移除 `echo` 改用 `file://providers/offline_guard.py`，`offline_guard.py` 对 `echo` 显式判 `FAIL` |
| 是否存在完成状态不校验 `tree_hash == Commit^{tree}`？ | **否（已封堵）** | `task_ledger.complete_task` 与 `blueprint.finish_slice` 强制核验业务子树哈希一致性，`SLICE-09` 1 字节篡改实测使旧证据失效 |

---

## 4. 结论

上述 5 类端到端验收演练、第 7 节全局 DoD 全部条款及 `NOT READY` 否决判据均已通过实跑验证，**确认 `ai-harness-template` 达到 `READY`（8 环节工程闭环已验证）状态**。
