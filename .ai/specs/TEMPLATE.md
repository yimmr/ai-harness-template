# Task Spec: <TASK_ID> — <一句话目标>

- Spec-Status: DRAFT | LOCKED
- Schema-Impact: 无
- Test-Exempt-Reason: 无
- Human-Gates: 无

> 控制在 1 页纸以内。只写边界、契约与负向约束，不写大段背景故事。

## 1. 目标与边界
- **改什么**：`<精确模块/文件范围>`
- **不改什么**：`<明确禁止触碰的边界或模块>`

## 2. 接口与契约（Schema-First）
- 新增/修改的 `.proto`、OpenAPI、IPC 命令或数据结构签名（未变更填“无”）。

## 3. 负向验收（What Must NOT Happen）
- [ ] `<例如：未授权状态下不得落盘明文凭据或访问真实外部网络>`
- [ ] `<例如：异常输入或超时不得阻塞主线程/丢失用户已有草稿>`

## 4. 人类确认卡点（Human Gates）
- [ ] 新增第三方依赖 / 许可变更 / 主观 UI 视觉拍板 / 涉及真实发布（如无填“无”）。
