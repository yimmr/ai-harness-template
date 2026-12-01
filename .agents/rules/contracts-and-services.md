---
trigger: glob
globs: "protocols/**, services/**, evals/**, db/migrations/**, tests/fixtures/contracts/**, tests/fixtures/migrations/**, buf.yaml"
description: "Schema-first contract locking, SQLite migration immutability, service boundaries, and offline evals rules."
---

修改跨语言协议、持久化迁移、后端服务或评测套件时：
1. **Schema-First 契约闭环**：修改 `.proto` 前先锁定契约，通过 `buf lint`、`buf breaking` 与 `python scripts/harness/verify_contracts.py` 校验生成目录（`services/gateway/gen/`、`packages/protocol/ts/`、`services/model-adapters/gen/`）与 golden fixtures 完全同步，禁止手改生成目录。
2. **SQLite 迁移不可变**：`db/migrations/` 仅允许追加更大版本号的新 `.sql` 迁移，严禁修改或删除已提交到 `HEAD` 的历史迁移；每次变更须通过 `python scripts/harness/verify_persistence.py`（`PRAGMA integrity_check;` 与 `PRAGMA foreign_key_check;`）。
3. **服务边界与 Mock-First**：后端服务不得绕过或伪造前端/原生宿主的权威状态；外部模型调用默认 mock-first。
4. **离线 Evals 回归**：涉及提示安全隔离、权限仲裁或结构化抽取逻辑变更，须同步运行 `evals/` 离线回归套件。
