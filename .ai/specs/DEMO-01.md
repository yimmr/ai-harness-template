# Task Spec: DEMO-01 — Bootstrap core user settings panel with Playwright smoke test

- Spec-Status: LOCKED
- Schema-Impact: 无
- Test-Exempt-Reason: 无
- Human-Gates: 主观 UI 视觉拍板（涉及真实产品界面布局调整时）

> 控制在 1 页纸以内。只写边界、契约与负向约束，不写大段背景故事。

## 1. 目标与边界
- **改什么**：`apps/`、`packages/ui/`、`tests/e2e/` 下的用户设置面板与 Playwright 冒烟测试。
- **不改什么**：禁止触碰 `crates/`、`protocols/`、`services/`，禁止在 UI 层直连原生设备或明文凭据。

## 2. 接口与契约（Schema-First）
- 通过类型化前端 Bridge 读取/保存设置草稿状态，不新增或修改 `.proto` / SQLite Schema。

## 3. 负向验收（What Must NOT Happen）
- [ ] 未经校验的非法配置输入不得静默覆盖已持久化设置。
- [ ] 页面渲染与交互流程不得出现 `console.error`、`pageerror` 或横向溢出。

## 4. 人类确认卡点（Human Gates）
- [ ] 若调整全局视觉规范或新增第三方 UI 依赖，须提交人类确认。
