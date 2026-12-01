# Task Spec: DEMO-02 — Add typed IPC contract for settings persistence and offline security eval

- Spec-Status: LOCKED
- Schema-Impact: protocols/settings.proto（新增设置持久化类型化消息与 IPC 契约）
- Test-Exempt-Reason: 无
- Human-Gates: L3 高风险变更（契约锁定/离线安全评测通过后须人类确认）

> 控制在 1 页纸以内。只写边界、契约与负向约束，不写大段背景故事。

## 1. 目标与边界
- **改什么**：`protocols/`、`crates/`、`evals/` 下的类型化设置持久化契约、绑定生成校验与离线安全评测。
- **不改什么**：禁止跳过 `buf lint`/绑定同步直接手改生成目录，禁止修改无关前端业务页面。

## 2. 接口与契约（Schema-First）
- 锁定 `protocols/` 中设置读取/更新 IPC 消息契约并重新生成绑定产物，禁止非类型化 JSON 透传。

## 3. 负向验收（What Must NOT Happen）
- [ ] 未授权状态或未过滤的敏感凭据/PII 不得写入持久化存储或评测日志。
- [ ] Prompt Injection 与越权路径请求不得绕过离线安全护栏（Critical 用例 100% 拦截）。

## 4. 人类确认卡点（Human Gates）
- [ ] L3 高风险任务：须经独立 Verifier 门禁、Reviewer 审查与工作区外人类审批后方可完成提交。
