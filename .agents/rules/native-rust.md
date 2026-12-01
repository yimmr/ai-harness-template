---
trigger: glob
globs: "crates/**, src-tauri/**, Cargo.toml, Cargo.lock, deny.toml"
description: "Native host boundary, realtime safety, and credential isolation rules."
---

修改原生宿主、窗口壳或实时媒体路径时：
1. 若项目配置了隔离 Rust 工具链脚本，禁止绕过包装脚本直接调用全局 `cargo`/`rustup`。
2. 跨端 IPC 必须强类型并携带版本/会话/序号/取消令牌；高频音视频帧与纹理严禁走 JSON 序列化。
3. 音频/实时回调路径严禁阻塞锁、堆分配、网络请求或同步日志 flush；敏感凭据必须走系统凭据库，禁止明文落盘。
4. **实时与宿主性能基准门禁**：涉及音视频回调、帧渲染、内存占用、SQLite 迁移或窗口冷启动的改动，须对齐 `.ai/perf-baseline.json`（`audio_callback_p99_us`、`frame_time_p95_ms`、`working_set_mb`、`sqlite_migration_ms`、`window_startup_ms`）并输出可由 `python scripts/harness/bench_gate.py --gate` 校验的 JSON 压测产物（格式参考 `--emit-sample`）；`profiles.mediaRealtime.enabled == false` 时门禁显式记为 `NOT_APPLICABLE`，启用后缺失样本或超容差退化直接阻断。
