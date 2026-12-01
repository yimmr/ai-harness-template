---
trigger: glob
globs: "protocols/**, services/**, evals/**, buf.yaml"
description: "Schema-first contract locking, service boundaries, and offline evals rules."
---

修改跨语言协议、后端服务或评测套件时：
1. 修改 `.proto` / Schema 前先锁定契约，同步重新生成绑定产物与 golden fixtures，禁止手改生成目录。
2. 后端服务不得绕过或伪造前端/原生宿主的权威状态；外部模型调用默认 mock-first。
3. 涉及提示安全隔离、权限仲裁或结构化抽取逻辑变更，须同步运行 `evals/` 离线回归套件。
