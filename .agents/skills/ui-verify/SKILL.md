---
name: ui-verify
description: Drive live UI or WebView2 CDP targets via Playwright CLI scripts, verify zero console/page errors and interactions, and persist regression tests.
---

# UI Runtime Verification Loop (Playwright CLI First)

编码阶段优先使用 **Playwright CLI 脚本**而非常驻挂载重型 MCP 工具定义，以保持主会话 KV-Cache 稳定并自动沉淀回归资产：

1. **驱动与断言**：
   - Web / Vite 预览：运行 `npx playwright test` 执行 `tests/e2e/smoke.spec.ts`（覆盖页面可渲染、零 `console.error` / `pageerror`、核心交互状态变更及布局断言）。
   - 桌面 WebView2 / Electron：通过环境变量 `CDP_ENDPOINT=http://127.0.0.1:9222` 让 Playwright 挂载调试端口驱动真实桌面壳界面。
2. **失败自愈与回归固化**：
   - 遇到渲染异常、空面板或控制台报错时，查看 `.cache/playwright-report/` 或失败截图（最多自愈 2 轮）；
   - 每个修复的 UI 缺陷都必须作为持久断言保留在 `tests/e2e/` 中，不得跑完即删。
3. **视觉与技术分离**：
   - Playwright 全绿仅代表功能/可访问性/无报错通过；涉及整体审美与布局调整时仍需交由人类实机预览确认。
