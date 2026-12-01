"""Dedicated unit tests for H3-01 Context Compiler and tiered Spec validation in brief.py."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

HARNESS_DIR = Path(__file__).resolve().parent
TEMPLATE_ROOT = HARNESS_DIR.parents[1]
if str(HARNESS_DIR) not in sys.path:
    sys.path.insert(0, str(HARNESS_DIR))

import brief  # noqa: E402


class BriefContextCompilerTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self._init_sandbox()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _git(self, *args: str) -> str:
        return subprocess.check_output(
            ["git", *args],
            cwd=self.root,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )

    def _init_sandbox(self) -> None:
        self._git("init", "-q")
        (self.root / ".gitignore").write_text(
            (TEMPLATE_ROOT / ".gitignore").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        (self.root / "harness.config.json").write_text(
            (TEMPLATE_ROOT / "harness.config.json").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        (self.root / "repomix.config.json").write_text(
            (TEMPLATE_ROOT / "repomix.config.json").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        (self.root / "AGENTS.md").write_text("# Agents\nStatic prefix.\n", encoding="utf-8")

        (self.root / ".agents" / "rules").mkdir(parents=True, exist_ok=True)
        for rule_name in ("frontend-ui.md", "native-rust.md", "contracts-and-services.md"):
            (self.root / ".agents" / "rules" / rule_name).write_text(
                (TEMPLATE_ROOT / ".agents" / "rules" / rule_name).read_text(encoding="utf-8"),
                encoding="utf-8",
            )

        (self.root / ".ai" / "specs").mkdir(parents=True, exist_ok=True)
        (self.root / ".ai" / "archive").mkdir(parents=True, exist_ok=True)
        (self.root / ".ai" / "archive" / "tasks-done.jsonl").write_text(
            json.dumps({"id": "OLD-00", "title": "Archived unrelated task"}) + "\n",
            encoding="utf-8",
        )
        (self.root / "docs").mkdir(parents=True, exist_ok=True)
        (self.root / "docs" / "unrelated.md").write_text(
            "# Unrelated Legacy Doc\nSHOULD_NOT_BE_INLINED_UNRELATED_DOC\n",
            encoding="utf-8",
        )

        for spec_name in ("TEMPLATE.md", "DEMO-01.md", "DEMO-02.md"):
            (self.root / ".ai" / "specs" / spec_name).write_text(
                (TEMPLATE_ROOT / ".ai" / "specs" / spec_name).read_text(encoding="utf-8"),
                encoding="utf-8",
            )

        (self.root / ".ai" / "handoff.md").write_text(
            "# 当前交接（热状态 · 上限 <= 40 行 / 2.5 KB）\n\n"
            "- **当前阻塞**：等待真机设备\n"
            "- **已知未测项**：WebView2 真机渲染未测\n",
            encoding="utf-8",
        )
        (self.root / ".ai" / "tasks.json").write_text(
            (TEMPLATE_ROOT / ".ai" / "tasks.json").read_text(encoding="utf-8"),
            encoding="utf-8",
        )

        # Create scoped files inside and outside boundaries.
        (self.root / "apps" / "web").mkdir(parents=True, exist_ok=True)
        (self.root / "apps" / "web" / "settings.ts").write_text(
            "export interface SettingsDraft {\n  theme: string;\n}\n"
            "export function saveSettings(draft: SettingsDraft): boolean {\n  return true;\n}\n",
            encoding="utf-8",
        )
        (self.root / "packages" / "ui").mkdir(parents=True, exist_ok=True)
        (self.root / "packages" / "ui" / "toggle.ts").write_text(
            "export class ToggleSwitch {}\n",
            encoding="utf-8",
        )
        (self.root / "protocols").mkdir(parents=True, exist_ok=True)
        (self.root / "protocols" / "settings.proto").write_text(
            "syntax = \"proto3\";\npackage settings.v1;\n"
            "service SettingsService {\n  rpc SaveSettings(SaveRequest) returns (SaveReply);\n}\n"
            "message SaveRequest {\n  string theme = 1;\n}\n",
            encoding="utf-8",
        )
        (self.root / "crates" / "core" / "src").mkdir(parents=True, exist_ok=True)
        (self.root / "crates" / "core" / "src" / "lib.rs").write_text(
            "pub struct AudioConfig { pub sample_rate: u32 }\n"
            "pub fn apply_config(cfg: &AudioConfig) -> bool { true }\n",
            encoding="utf-8",
        )
        (self.root / "services" / "billing").mkdir(parents=True, exist_ok=True)
        (self.root / "services" / "billing" / "secret_billing.py").write_text(
            "def charge_customer_secret_internal():\n    return 42\n",
            encoding="utf-8",
        )

        self._git(
            "add",
            "--",
            ".gitignore",
            "harness.config.json",
            "repomix.config.json",
            "AGENTS.md",
            ".agents/rules",
            ".ai",
            "docs/unrelated.md",
            "apps",
            "packages",
            "protocols",
            "crates",
            "services",
        )
        self._git(
            "-c",
            "user.name=Test",
            "-c",
            "user.email=t@e.invalid",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-qm",
            "init sandbox",
        )

    def test_template_specs_and_tasks_alignment(self):
        tpl = (TEMPLATE_ROOT / ".ai" / "specs" / "TEMPLATE.md").read_text(encoding="utf-8")
        for header in ("Spec-Status", "Schema-Impact", "Test-Exempt-Reason", "Human-Gates"):
            self.assertIn(header, tpl)
        self.assertIn("DRAFT | LOCKED", tpl)

        for tid in ("DEMO-01", "DEMO-02"):
            spec_file = TEMPLATE_ROOT / ".ai" / "specs" / f"{tid}.md"
            self.assertTrue(spec_file.is_file(), f"Missing {spec_file}")
            text = spec_file.read_text(encoding="utf-8")
            meta = brief.parse_spec_metadata(text)
            self.assertIn(meta.get("specStatus"), {"DRAFT", "LOCKED"})
            self.assertNotIn("<TASK_ID>", text)

        tasks_doc = json.loads((TEMPLATE_ROOT / ".ai" / "tasks.json").read_text(encoding="utf-8"))
        by_id = {t["id"]: t for t in tasks_doc["tasks"]}
        self.assertEqual(by_id["DEMO-01"]["specPath"], ".ai/specs/DEMO-01.md")
        self.assertEqual(by_id["DEMO-02"]["specPath"], ".ai/specs/DEMO-02.md")

        handoff_text = (TEMPLATE_ROOT / ".ai" / "handoff.md").read_text(encoding="utf-8")
        self.assertLessEqual(len(handoff_text.splitlines()), 40)
        self.assertLessEqual(len(handoff_text.encode("utf-8")), 2560)
        self.assertIn("已知未测项", handoff_text)

    def test_compile_task_context_deterministic_hash_and_inlining(self):
        agents_before = (self.root / "AGENTS.md").read_text(encoding="utf-8")

        res1 = brief.compile_task_context(self.root, "DEMO-01")
        ctx_path = self.root / ".cache" / "context" / "DEMO-01.md"
        self.assertTrue(ctx_path.is_file())
        self.assertEqual(res1["contextPath"], ".cache/context/DEMO-01.md")
        content1 = ctx_path.read_text(encoding="utf-8")

        res2 = brief.compile_task_context(self.root, "DEMO-01")
        content2 = ctx_path.read_text(encoding="utf-8")

        self.assertEqual(content1, content2)
        self.assertEqual(res1["packetHash"], res2["packetHash"])
        self.assertEqual(res1["specHash"], res2["specHash"])

        # Contains spec body, spec hash, matched rule, branch/HEAD, handoff untested, budget, KV-Cache policy.
        self.assertIn(res1["specHash"], content1)
        self.assertIn("Spec-Status", content1)
        self.assertIn("UI 层禁止直连原生设备", content1)
        self.assertIn("WebView2 真机渲染未测", content1)
        self.assertIn(res1["branch"], content1)
        self.assertIn(res1["head"], content1)
        self.assertIn("warnCtxTokens", content1)
        self.assertIn("USER_PROMPT_TAIL_OR_PATH_POINTER_ONLY", content1)

        # Must NOT include unrelated rules, unrelated docs, or archive contents.
        self.assertNotIn("音频/实时回调路径严禁阻塞锁", content1)
        self.assertNotIn("SHOULD_NOT_BE_INLINED_UNRELATED_DOC", content1)
        self.assertNotIn("Archived unrelated task", content1)
        self.assertNotIn("charge_customer_secret_internal", content1)

        # Must NOT mutate AGENTS.md.
        self.assertEqual((self.root / "AGENTS.md").read_text(encoding="utf-8"), agents_before)

        # Modifying the spec changes specHash and packetHash.
        spec_file = self.root / ".ai" / "specs" / "DEMO-01.md"
        spec_file.write_text(spec_file.read_text(encoding="utf-8") + "\n- Extra note\n", encoding="utf-8")
        res3 = brief.compile_task_context(self.root, "DEMO-01")
        self.assertNotEqual(res3["specHash"], res1["specHash"])
        self.assertNotEqual(res3["packetHash"], res1["packetHash"])

    def test_compile_rejects_missing_or_unspecialized_template_unless_exempt(self):
        tasks_path = self.root / ".ai" / "tasks.json"
        doc = json.loads(tasks_path.read_text(encoding="utf-8"))
        doc["tasks"].extend([
            {
                "id": "T-MISSING-PATH",
                "title": "Missing specPath",
                "riskLevel": "L1",
                "status": "TODO",
                "deps": [],
                "boundaries": ["apps/"],
                "specPath": "",
                "acceptance": "n/a",
            },
            {
                "id": "T-MISSING-FILE",
                "title": "Missing spec file",
                "riskLevel": "L1",
                "status": "TODO",
                "deps": [],
                "boundaries": ["apps/"],
                "specPath": ".ai/specs/NO_SUCH_SPEC.md",
                "acceptance": "n/a",
            },
            {
                "id": "T-ESCAPE",
                "title": "Escaping specPath",
                "riskLevel": "L1",
                "status": "TODO",
                "deps": [],
                "boundaries": ["apps/"],
                "specPath": "../outside.md",
                "acceptance": "n/a",
            },
            {
                "id": "T-TPL",
                "title": "Points directly to TEMPLATE.md",
                "riskLevel": "L1",
                "status": "TODO",
                "deps": [],
                "boundaries": ["apps/"],
                "specPath": ".ai/specs/TEMPLATE.md",
                "acceptance": "n/a",
            },
            {
                "id": "T-UNFILLED",
                "title": "Copied TEMPLATE.md unfilled",
                "riskLevel": "L1",
                "status": "TODO",
                "deps": [],
                "boundaries": ["apps/"],
                "specPath": ".ai/specs/T-UNFILLED.md",
                "acceptance": "n/a",
            },
            {
                "id": "T-HEADER-UNFILLED",
                "title": "Unfilled Spec-Status header",
                "riskLevel": "L1",
                "status": "TODO",
                "deps": [],
                "boundaries": ["apps/"],
                "specPath": ".ai/specs/T-HEADER-UNFILLED.md",
                "acceptance": "n/a",
            },
        ])
        tasks_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
        (self.root / ".ai" / "specs" / "T-UNFILLED.md").write_text(
            (self.root / ".ai" / "specs" / "TEMPLATE.md").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        (self.root / ".ai" / "specs" / "T-HEADER-UNFILLED.md").write_text(
            "# Task Spec: T-HEADER-UNFILLED — Custom\n\n- Spec-Status: DRAFT | LOCKED\n",
            encoding="utf-8",
        )

        for bad_id in ("T-MISSING-PATH", "T-MISSING-FILE", "T-ESCAPE", "T-TPL", "T-UNFILLED", "T-HEADER-UNFILLED"):
            with self.subTest(task=bad_id):
                with self.assertRaises(brief.BriefError):
                    brief.compile_task_context(self.root, bad_id)
                self.assertFalse((self.root / ".cache" / "context" / f"{bad_id}.md").exists())

        # Explicit test exemption allows TEMPLATE.md / unfilled copy.
        exempt_res = brief.compile_task_context(self.root, "T-TPL", allow_template=True)
        self.assertTrue((self.root / exempt_res["contextPath"]).is_file())
        exempt_copy = brief.compile_task_context(self.root, "T-UNFILLED", allow_template=True)
        self.assertTrue((self.root / exempt_copy["contextPath"]).is_file())

    def test_interface_index_scoped_to_boundaries_rg_and_repomix(self):
        # 1. Verify rg or stdlib indexing for DEMO-01 excludes protocols/crates/services.
        res_fe = brief.compile_task_context(self.root, "DEMO-01")
        idx_fe = res_fe["interfaceIndex"]
        fe_text = "\n".join(idx_fe["entries"])
        self.assertIn("apps/web/settings.ts", fe_text)
        self.assertIn("saveSettings", fe_text)
        self.assertIn("packages/ui/toggle.ts", fe_text)
        self.assertNotIn("protocols/settings.proto", fe_text)
        self.assertNotIn("crates/core/src/lib.rs", fe_text)
        self.assertNotIn("charge_customer_secret_internal", fe_text)

        # 2. Verify DEMO-02 (with deps met / compile independent of lock) indexes protocols & crates.
        res_be = brief.compile_task_context(self.root, "DEMO-02")
        be_text = "\n".join(res_be["interfaceIndex"]["entries"])
        self.assertIn("protocols/settings.proto", be_text)
        self.assertIn("SettingsService", be_text)
        self.assertIn("crates/core/src/lib.rs", be_text)
        self.assertIn("apply_config", be_text)
        self.assertNotIn("apps/web/settings.ts", be_text)
        self.assertNotIn("charge_customer_secret_internal", be_text)

        # 3. Verify repomix integration when repomix binary is available.
        real_which = shutil.which
        real_run = subprocess.run

        def fake_which_repomix(cmd: str) -> str | None:
            if cmd == "repomix":
                return "/usr/local/bin/repomix"
            return real_which(cmd)

        def fake_run(cmd, *args, **kwargs):
            if cmd and Path(cmd[0]).name.startswith("repomix"):
                self.assertIn("--compress", cmd)
                self.assertIn("repomix.config.json", cmd)
                self.assertIn("--include", cmd)
                inc_val = cmd[cmd.index("--include") + 1]
                self.assertIn("apps/**", inc_val)
                out_file = Path(cmd[cmd.index("-o") + 1])
                out_file.write_text(
                    "# File: apps/web/settings.ts\n"
                    "export interface SettingsDraft\n"
                    "export function saveSettings(draft: SettingsDraft): boolean\n",
                    encoding="utf-8",
                )
                return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")
            return real_run(cmd, *args, **kwargs)

        with patch("brief.shutil.which", side_effect=fake_which_repomix), patch(
            "brief.subprocess.run", side_effect=fake_run
        ):
            res_rmx = brief.compile_task_context(self.root, "DEMO-01")
        self.assertEqual(res_rmx["interfaceIndex"]["source"], "repomix")
        self.assertTrue(any("saveSettings" in e for e in res_rmx["interfaceIndex"]["entries"]))

        # 4. Verify stdlib fallback when neither repomix nor rg is available.
        with patch("brief.shutil.which", return_value=None):
            res_fb = brief.compile_task_context(self.root, "DEMO-02")
        self.assertEqual(res_fb["interfaceIndex"]["source"], "stdlib-outline")
        fb_text = "\n".join(res_fb["interfaceIndex"]["entries"])
        self.assertIn("protocols/settings.proto", fb_text)
        self.assertIn("apply_config", fb_text)

    def test_kv_cache_user_prompt_tail_injection_helper(self):
        brief.compile_task_context(self.root, "DEMO-01")
        base_prompt = "Implement the settings panel per task acceptance."

        ptr_prompt = brief.format_user_prompt_injection(self.root, "DEMO-01", base_prompt, mode="pointer")
        self.assertTrue(ptr_prompt.startswith(base_prompt))
        self.assertIn(".cache/context/DEMO-01.md", ptr_prompt)

        inline_prompt = brief.format_user_prompt_injection(self.root, "DEMO-01", base_prompt, mode="inline")
        self.assertTrue(inline_prompt.startswith(base_prompt))
        self.assertIn("Spec-Status", inline_prompt)

        with self.assertRaises(brief.BriefError):
            brief.format_user_prompt_injection(self.root, "DEMO-01", base_prompt, target="system")

    def test_cli_task_json_and_backward_compatibility(self):
        # CLI --task --json compiles packet and prints structured JSON.
        proc = subprocess.run(
            [sys.executable, str(HARNESS_DIR / "brief.py"), "--root", str(self.root), "--task", "DEMO-01", "--json"],
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["id"], "DEMO-01")
        self.assertEqual(payload["contextPath"], ".cache/context/DEMO-01.md")
        self.assertTrue((self.root / ".cache" / "context" / "DEMO-01.md").is_file())

        # CLI rejects TEMPLATE.md without --allow-template, accepts with --allow-template.
        tasks_path = self.root / ".ai" / "tasks.json"
        doc = json.loads(tasks_path.read_text(encoding="utf-8"))
        doc["tasks"].append({
            "id": "DEMO-TPL",
            "title": "Template test",
            "riskLevel": "L1",
            "status": "TODO",
            "deps": [],
            "boundaries": ["apps/"],
            "specPath": ".ai/specs/TEMPLATE.md",
        })
        tasks_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")

        fail_proc = subprocess.run(
            [sys.executable, str(HARNESS_DIR / "brief.py"), "--root", str(self.root), "--task", "DEMO-TPL"],
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        self.assertNotEqual(fail_proc.returncode, 0)
        self.assertFalse((self.root / ".cache" / "context" / "DEMO-TPL.md").exists())

        ok_proc = subprocess.run(
            [
                sys.executable,
                str(HARNESS_DIR / "brief.py"),
                "--root",
                str(self.root),
                "--task",
                "DEMO-TPL",
                "--allow-template",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        self.assertEqual(ok_proc.returncode, 0, ok_proc.stderr)
        self.assertTrue((self.root / ".cache" / "context" / "DEMO-TPL.md").is_file())

        # Backward compatibility: build_task_brief works even if spec file is missing in minimal test sandbox.
        (self.root / ".ai" / "specs" / "DEMO-01.md").unlink()
        tb = brief.build_task_brief(self.root, "DEMO-01")
        self.assertIsNotNone(tb)
        self.assertTrue(tb["unlocked"])
        self.assertIn(".agents/rules/frontend-ui.md", tb["recommendedRules"])


if __name__ == "__main__":
    unittest.main()
