---
trigger: glob
globs: "apps/**, packages/ui/**, src/**, tests/e2e/**"
description: "Frontend UI boundary, progressive cheatsheet, and runtime verification rules."
---

修改前端界面、共享控件或样式时：
1. 日常编码仅读取精简前端速查文档（如 `docs/design/UI-CHEATSHEET.md`）；仅在扩展基础组件原语或调整全局令牌时回查完整设计规范。
2. UI 层禁止直连原生设备、系统凭据或未封装的模型服务，统一通过类型化 Bridge 订阅宿主状态。
3. 视觉与交互修改完成后，须先通过 `ui-verify`（Playwright CLI / CDP）验证零控制台错误与交互可达性，再提交人类视觉确认。
4. 宿主 WebView2 / CDP 页面须渲染唯一可挂载 DOM 根节点（如 `#app` / `#root` / `[data-app-root]`）、有效窗口标题，并通过 `data-app-version`、`meta[name="app-version"]` 或 `window.__APP_VERSION__` 暴露应用版本标识；模板态未启用宿主壳时 `harness.config.json` 中 `profiles.webview.enabled` 保持 `false`（证据标记 `NOT_APPLICABLE`），宿主启用后运行 `CDP_ENDPOINT` 模式并保留截图与 Trace 关联当前任务 `.cache/harness/runs/<TASK_ID>/eval.json`。
