---
name: ui-verify
description: Drive reference fixtures, live web previews, or WebView2 CDP targets via Playwright CLI scripts, verify zero console/page errors and interactions, and persist regression tests.
---

# UI Runtime Verification Loop (Playwright CLI First)

编码阶段优先使用 **Playwright CLI 脚本**而非常驻挂载重型 MCP 工具定义，以保持主会话 KV-Cache 稳定并自动沉淀回归资产：

1. **三模式驱动与断言**：
   - **Reference Fixture（零构建静态夹具）**：运行 `E2E_MODE=fixture npx playwright test` 执行 `tests/e2e/fixture.spec.ts` 与 `smoke.spec.ts`（静态托管 `tests/fixtures/web/index.html`，覆盖表单校验、`localStorage` 刷新持久化、零 `console.error` / `pageerror`、非零包围盒与无横向溢出；可选设置 `E2E_VISUAL_CHECK=1` 启用截图比对）。夹具产物标注 `scope: reference-fixture`，**严禁**冒充宿主应用验收结论。
   - **Web / Vite 预览**：运行 `npx playwright test` 执行 `tests/e2e/smoke.spec.ts`（指向 `E2E_BASE_URL`，默认 `http://127.0.0.1:4173`）。
   - **桌面 WebView2 / Electron（`profiles.webview`）**：
     - 模板态 `harness.config.json` 中 `profiles.webview.enabled` 默认为 `false`，在 `.cache/harness/runs/<TASK_ID>/eval.json` 中显式记录为 `NOT_APPLICABLE`。
     - 宿主就绪后在 `harness.config.json` 的 `profiles.webview` 配置 `launchCommand`、`cdpPort`、`cdpEndpoint`、`requiredPaths`、`expectedUrlPattern`、`expectedTitle`、`rootSelector`、`versionSelector`、`expectedVersion` 并设为 `enabled: true`，通过环境变量 `CDP_ENDPOINT=http://127.0.0.1:9222`（及可选 `CDP_EXPECTED_URL` / `CDP_EXPECTED_TITLE` / `CDP_REQUIRED_PATHS` / `CDP_ROOT_SELECTOR` / `CDP_VERSION_SELECTOR` / `CDP_EXPECTED_VERSION` / `HARNESS_TASK_ID`）执行 `tests/e2e/smoke.spec.ts`。
     - `CDP_ENDPOINT` 分支严格拒绝 `about:blank`、`devtools://`、`chrome://`、`edge://`、`chrome-error://` 与错误页，强制校验目标 URL 协议/必检路径、非空窗口标题、已挂载且非零包围盒的 DOM 根节点及应用版本标识，并采集 `webview-cdp.png` 截图与 `webview-cdp-trace.zip` Trace 关联至当前任务 `.cache/harness/runs/<TASK_ID>/eval.json`。
2. **失败自愈与回归固化**：
   - 失败自动保留 Trace 与截图至 `.cache/playwright-report/` 与 `.cache/playwright-artifacts/`；遇到渲染异常、空面板或控制台报错时排查报告并自愈（同一失败最多 2 轮）；
   - 每个修复的 UI 缺陷都必须作为持久断言保留在 `tests/e2e/` 中，不得跑完即删或用 `.skip()` 绕过。
3. **视觉与技术分离**：
   - Playwright 全绿仅代表功能/可访问性/无报错通过；涉及整体审美与布局调整时仍需交由人类实机预览确认。
