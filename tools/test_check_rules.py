#!/usr/bin/env python3
"""Unit tests for tools/check-rules.py."""

from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("check_rules", TOOLS_DIR / "check-rules.py")
assert SPEC is not None and SPEC.loader is not None
check_rules = importlib.util.module_from_spec(SPEC)
sys.modules["check_rules"] = check_rules
SPEC.loader.exec_module(check_rules)


class CheckRulesTests(unittest.TestCase):
    def test_ts_filename_case_enforces_lower_camel_and_exemptions(self) -> None:
        self.assertEqual(check_rules.check_ts_filename("ui/src/lib/handoff.ts", set()), [])
        self.assertEqual(check_rules.check_ts_filename("sdk/ts/sdk/src/clusterClient.test.ts", set()), [])
        self.assertEqual(check_rules.check_ts_filename("ui/vite.config.ts", set()), [])
        self.assertEqual(check_rules.check_ts_filename("ui/src/routes/forensics.$clusterId.tsx", set()), [])
        self.assertEqual(check_rules.check_ts_filename("examples/cluster/compose.d.yaml.ts", set()), [])
        self.assertEqual(check_rules.check_ts_filename("examples/cluster/ping_pong.ts", set()), [])

        bad = check_rules.check_ts_filename("sdk/ts/sdk/src/bad-name.ts", set())
        self.assertEqual(len(bad), 1)
        self.assertEqual(bad[0].rule, "ts-filename-case")

        bad_pascal = check_rules.check_ts_filename("ui/src/components/NewWidget.tsx", set())
        self.assertEqual(len(bad_pascal), 1)
        self.assertEqual(bad_pascal[0].rule, "ts-filename-case")

    def test_embedded_source_catches_heredoc_env_prefix_short_shebang_and_ignores_herestring(
        self,
    ) -> None:
        bad_sh = "\n".join(["#!/usr/bin/env bash", "python3 - <<'PY'", "print(1)", "PY"])
        v_sh = check_rules.check_embedded_source_script("tools/demo.sh", bad_sh)
        self.assertEqual(len(v_sh), 1)
        self.assertEqual(v_sh[0].rule, "no-embedded-source")

        bad_env_sh = "\n".join(["#!/usr/bin/env bash", "FOO=1 BAR=2 python3 - <<PY", "print(1)", "PY"])
        v_env = check_rules.check_embedded_source_script("tools/demo.sh", bad_env_sh)
        self.assertEqual(len(v_env), 1)

        ok_herestring = "\n".join(["#!/usr/bin/env bash", "python3 -c 'print(1)' <<<input"])
        self.assertEqual(check_rules.check_embedded_source_script("tools/demo.sh", ok_herestring), [])

        ok_conf = "\n".join(["#!/usr/bin/env bash", "cat > /tmp/app.conf <<EOF", "port: 4222", "EOF"])
        self.assertEqual(check_rules.check_embedded_source_script("tools/demo.sh", ok_conf), [])

        # Even a 2-line script with a shebang (or single-line escaped newline) must be caught.
        short_shebang = 'SCRIPT = """' + "#!/usr/bin/env bash\necho hi\n" + '"""\n'
        v_short = check_rules.check_embedded_source_python("tools/demo.py", short_shebang)
        self.assertEqual(len(v_short), 1)
        self.assertEqual(v_short[0].rule, "no-embedded-source")

        escaped_shebang = 'SCRIPT = "#!/usr/bin/env bash\\necho hi\\n"\n'
        v_esc = check_rules.check_embedded_source_python("tools/demo.py", escaped_shebang)
        self.assertEqual(len(v_esc), 1)
        self.assertEqual(v_esc[0].rule, "no-embedded-source")

        docstring_only = '"""Module doc.\n\nimport os\ndef f():\n    pass\n"""\n'
        self.assertEqual(
            check_rules.check_embedded_source_python("tools/demo.py", docstring_only), []
        )

    def test_python_fspath_restricted_to_host_path_helpers(self) -> None:
        ok_py = (
            "import os\n"
            "class Cluster:\n"
            "    def _host_path(self, p):\n"
            "        return os.fspath(p)\n"
            "    @staticmethod\n"
            "    def _context_relative_path(p):\n"
            "        return os.fspath(p)\n"
        )
        self.assertEqual(check_rules.check_python_fspath("sdk/python/falsim/cluster.py", ok_py), [])

        bad_py = (
            "import os\n"
            "class Cluster:\n"
            "    def export(self, p):\n"
            "        return os.fspath(p)\n"
        )
        v = check_rules.check_python_fspath("sdk/python/falsim/cluster.py", bad_py)
        self.assertEqual(len(v), 1)
        self.assertEqual(v[0].rule, "no-raw-host-fs-path")

    def test_rust_cluster_grpc_fs_handles_multiline_inline_and_unrelated_bindings(self) -> None:
        good_rs = "\n".join(
            [
                "fn handle_worker_op() {",
                "    WorkerOp::One => {",
                "        let resolved = resolve_path(PathBuf::from(p.path), defaults);",
                "        if let Some(parent) = resolved.parent() {",
                "            std::fs::create_dir_all(parent)?;",
                "        }",
                "        let _ = std::fs::read_to_string(&resolved);",
                "    }",
                "    WorkerOp::Inline => {",
                "        let _ = std::fs::read(resolve_path(PathBuf::from(p.path), defaults));",
                "    }",
                "}",
            ]
        )
        self.assertEqual(
            check_rules.check_rust_cluster_grpc_fs(
                "crates/falsim-core/src/cluster_grpc.rs", good_rs
            ),
            [],
        )

        # Multiline raw call must be rejected.
        bad_multiline = "\n".join(
            [
                "fn handle_worker_op() {",
                "    let _ = std::fs::read(",
                "        &p.path,",
                "    );",
                "}",
            ]
        )
        v_multi = check_rules.check_rust_cluster_grpc_fs(
            "crates/falsim-core/src/cluster_grpc.rs", bad_multiline
        )
        self.assertEqual(len(v_multi), 1)
        self.assertEqual(v_multi[0].rule, "no-raw-host-fs-path")

        # Unrelated resolve_path for output must NOT excuse raw `input` binding.
        bad_unrelated = "\n".join(
            [
                "fn handle_worker_op() {",
                "    let out = resolve_path(PathBuf::from(p.out_path), defaults);",
                "    let input = p.path;",
                "    let _ = std::fs::read(&input);",
                "    let _ = std::fs::write(&out, b\"ok\");",
                "}",
            ]
        )
        v_unrel = check_rules.check_rust_cluster_grpc_fs(
            "crates/falsim-core/src/cluster_grpc.rs", bad_unrelated
        )
        self.assertEqual(len(v_unrel), 1)
        self.assertEqual(v_unrel[0].line, 4)

        # An intervening #[cfg(test)] helper between build_explore_plan and
        # handle_worker_op must NOT stop scanning handle_worker_op.
        intervening_cfg_test = "\n".join(
            [
                "fn build_explore_plan() {",
                "    let resolved = resolve_path(spec_path, defaults);",
                "    let _ = std::fs::read_to_string(&resolved);",
                "}",
                "#[cfg(test)]",
                "pub(crate) fn test_helper() {",
                "    let _ = std::fs::read(\"/tmp/ok-in-test\");",
                "}",
                "fn handle_worker_op() {",
                "    WorkerOp::ExportPcap(p) => {",
                "        let resolved = PathBuf::from(p.path);",
                "        let _ = std::fs::File::create(&resolved);",
                "    }",
                "}",
            ]
        )
        v_worker = check_rules.check_rust_cluster_grpc_fs(
            "crates/falsim-core/src/cluster_grpc.rs", intervening_cfg_test
        )
        self.assertEqual(len(v_worker), 1)
        self.assertEqual(v_worker[0].line, 12)

    def test_suppression_reasons_python_and_ts(self) -> None:
        self.assertEqual(
            len(check_rules.check_python_suppression_reasons("a.py", "x = 1  # noqa: E402\n")),
            1,
        )
        self.assertEqual(
            check_rules.check_python_suppression_reasons(
                "a.py", "x = 1  # noqa: E402 -- after sys.path setup\n"
            ),
            [],
        )
        self.assertEqual(
            check_rules.check_python_suppression_reasons(
                "a.py", "# Reason above.\nx = 1  # type: ignore[arg-type]\n"
            ),
            [],
        )

        self.assertEqual(
            len(check_rules.check_js_suppression_reasons("a.ts", "// @ts-expect-error\nconst x = 1;\n")),
            1,
        )
        self.assertEqual(
            check_rules.check_js_suppression_reasons(
                "a.ts", "// @ts-expect-error testing invalid payload shape\nconst x = 1;\n"
            ),
            [],
        )
        self.assertEqual(
            len(
                check_rules.check_js_suppression_reasons(
                    "a.ts", "// eslint-disable-next-line no-console\nconsole.log(1);\n"
                )
            ),
            1,
        )
        self.assertEqual(
            check_rules.check_js_suppression_reasons(
                "a.ts", "// eslint-disable-next-line no-console -- CLI stdout output\nconsole.log(1);\n"
            ),
            [],
        )

    def test_python_dataclass_kw_only_init_false_and_override_guards(self) -> None:
        rel = "sdk/python/falsim/types.py"
        kw_only_ok = (
            "from dataclasses import dataclass\n"
            "@dataclass(kw_only=True)\n"
            "class NewConfig:\n"
            "    alpha: int = 1\n"
        )
        self.assertEqual(check_rules.check_python_dataclasses(rel, kw_only_ok, {})[0], [])

        # kw_only=True class with a field(kw_only=False) positional override must FAIL.
        kw_override_bad = (
            "from dataclasses import dataclass, field\n"
            "@dataclass(kw_only=True)\n"
            "class NewConfig:\n"
            "    alpha: int = field(default=1, kw_only=False)\n"
        )
        v_ov, _ = check_rules.check_python_dataclasses(rel, kw_override_bad, {})
        self.assertEqual(len(v_ov), 1)
        self.assertEqual(v_ov[0].rule, "python-dataclass-kw-only")

        # Legacy class changing a frozen positional field to field(init=False) must FAIL.
        legacy = {f"{rel}:Legacy": ["a", "b"]}
        init_false_bad = (
            "from dataclasses import dataclass, field\n"
            "@dataclass\n"
            "class Legacy:\n"
            "    a: int = field(default=1, init=False)\n"
            "    b: int = 2\n"
        )
        v_init, _ = check_rules.check_python_dataclasses(rel, init_false_bad, legacy)
        self.assertEqual(len(v_init), 1)
        self.assertEqual(v_init[0].rule, "python-dataclass-kw-only")

        # Inheritance, explicit __init__, and @dataclass(init=False) must all FAIL.
        inherited_bad = (
            "from dataclasses import dataclass\n"
            "@dataclass\n"
            "class Legacy(Base):\n"
            "    a: int = 1\n"
            "    b: int = 2\n"
        )
        self.assertEqual(
            len(check_rules.check_python_dataclasses(rel, inherited_bad, legacy)[0]), 1
        )
        custom_init_bad = (
            "from dataclasses import dataclass\n"
            "@dataclass\n"
            "class Legacy:\n"
            "    a: int = 1\n"
            "    b: int = 2\n"
            "    def __init__(self, b: int, a: int) -> None:\n"
            "        self.a = a\n"
        )
        self.assertEqual(
            len(check_rules.check_python_dataclasses(rel, custom_init_bad, legacy)[0]), 1
        )
        class_init_false_bad = (
            "from dataclasses import dataclass\n"
            "@dataclass(init=False)\n"
            "class Legacy:\n"
            "    a: int = 1\n"
            "    b: int = 2\n"
        )
        self.assertEqual(
            len(check_rules.check_python_dataclasses(rel, class_init_false_bad, legacy)[0]), 1
        )

        # Appending a new kw_only field or trailing positional field keeps the prefix intact.
        appended_ok = (
            "from dataclasses import dataclass, field\n"
            "@dataclass\n"
            "class Legacy:\n"
            "    a: int = 1\n"
            "    b: int = 2\n"
            "    c: int = field(default=3, kw_only=True)\n"
        )
        self.assertEqual(check_rules.check_python_dataclasses(rel, appended_ok, legacy)[0], [])

    def test_allowlist_ratchet_growth_and_count_pinning(self) -> None:
        base = {
            "ts-filename-case": ["ui/src/server/old-file.ts"],
            "no-embedded-source": {"tests/preempt.sh": 1},
            "legacy_positional_dataclasses": {"sdk/python/falsim/types.py:Legacy": ["a"]},
        }
        grown = {
            "ts-filename-case": ["ui/src/server/old-file.ts", "ui/src/server/new-bad.ts"],
            "no-embedded-source": {"tests/preempt.sh": 2},
            "legacy_positional_dataclasses": {
                "sdk/python/falsim/types.py:Legacy": ["a", "b"],
                "sdk/python/falsim/types.py:Added": ["x"],
            },
        }
        growth_v = check_rules.check_allowlist_growth(base, grown, "tools/check-rules-allowlist.json")
        self.assertEqual(len(growth_v), 4)
        self.assertTrue(all(v.rule == "allowlist-growth" for v in growth_v))

        # Count pinning: 2 inline scripts in a file pinned to 1 must fail with 1 violation.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sh_path = root / "tests" / "preempt.sh"
            sh_path.parent.mkdir(parents=True)
            sh_path.write_text(
                "\n".join(
                    [
                        "#!/usr/bin/env bash",
                        "python3 - <<'PY'",
                        "print(1)",
                        "PY",
                        "python3 - <<'PY'",
                        "print(2)",
                        "PY",
                    ]
                ),
                encoding="utf-8",
            )
            # Also verify .venv files are pruned and ignored.
            venv_py = root / "sdk" / "python" / ".venv" / "lib" / "dep.py"
            venv_py.parent.mkdir(parents=True)
            venv_py.write_text("x = 1  # noqa: E402\n", encoding="utf-8")

            allow = root / "allow.json"
            allow.write_text(
                json.dumps({"no-embedded-source": {"tests/preempt.sh": 1}}),
                encoding="utf-8",
            )
            violations = check_rules.run_checks(root=root, allowlist_path=allow)
            self.assertEqual(len(violations), 1)
            self.assertEqual(violations[0].rule, "no-embedded-source")
            self.assertEqual(violations[0].line, 5)

    def test_invalid_base_ref_fails_closed(self) -> None:
        violations = check_rules.run_checks(
            paths=[TOOLS_DIR / "check-rules.py"],
            base_ref="nonexistent-ref-does-not-exist-000000",
        )
        self.assertEqual(len(violations), 1)
        self.assertEqual(violations[0].rule, "invalid-base")


if __name__ == "__main__":
    unittest.main()
