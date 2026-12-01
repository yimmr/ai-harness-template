---
trigger: glob
globs: "apps/**, packages/ui/**, src/**, tests/e2e/**"
description: "Frontend UI boundary, progressive cheatsheet, and runtime verification rules."
---

修改前端界面、共享控件或样式时：
1. 日常编码仅读取精简前端速查文档（如 `docs/design/UI-CHEATSHEET.md`）；仅在扩展基础组件原语或调整全局令牌时回查完整设计规范。
2. UI 层禁止直连原生设备、系统凭据或未封装的模型服务，统一通过类型化 Bridge 订阅宿主状态。
3. 视觉与交互修改完成后，须先通过 `ui-verify`（Playwright CLI / CDP）验证零控制台错误与交互可达性，再提交人类视觉确认。
