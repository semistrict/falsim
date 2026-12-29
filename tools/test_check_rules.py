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

    def test_embedded_source_catches_heredoc_and_multiline_python_script(self) -> None:
        bad_sh = "\n".join(["#!/usr/bin/env bash", "python3 - <<'PY'", "print(1)", "PY"])
        v_sh = check_rules.check_embedded_source_script("tools/demo.sh", bad_sh, set())
        self.assertEqual(len(v_sh), 1)
        self.assertEqual(v_sh[0].rule, "no-embedded-source")

        ok_conf = "\n".join(["#!/usr/bin/env bash", "cat > /tmp/app.conf <<EOF", "port: 4222", "EOF"])
        self.assertEqual(check_rules.check_embedded_source_script("tools/demo.sh", ok_conf, set()), [])

        bad_py = 'SCRIPT = """' + "#!/bin/sh\nset -e\necho hi\n" + '"""\n'
        v_py = check_rules.check_embedded_source_python("tools/demo.py", bad_py, set())
        self.assertEqual(len(v_py), 1)
        self.assertEqual(v_py[0].rule, "no-embedded-source")

        docstring_only = '"""Module doc.\n\nimport os\ndef f():\n    pass\n"""\n'
        self.assertEqual(
            check_rules.check_embedded_source_python("tools/demo.py", docstring_only, set()), []
        )

    def test_python_fspath_restricted_to_host_path_helper(self) -> None:
        ok_py = (
            "import os\n"
            "class Cluster:\n"
            "    def _host_path(self, p):\n"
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

    def test_rust_cluster_grpc_fs_requires_resolve_path(self) -> None:
        good_rs = "\n".join(
            [
                "fn handle_worker_op() {",
                "    let resolved = resolve_path(PathBuf::from(p.path), defaults);",
                "    let _ = std::fs::read_to_string(&resolved);",
                "}",
            ]
        )
        self.assertEqual(
            check_rules.check_rust_cluster_grpc_fs(
                "crates/falsim-core/src/cluster_grpc.rs", good_rs
            ),
            [],
        )

        bad_rs = "\n".join(
            [
                "fn handle_worker_op() {",
                "    let _ = std::fs::read_to_string(&p.path);",
                "}",
            ]
        )
        v = check_rules.check_rust_cluster_grpc_fs(
            "crates/falsim-core/src/cluster_grpc.rs", bad_rs
        )
        self.assertEqual(len(v), 1)
        self.assertEqual(v[0].rule, "no-raw-host-fs-path")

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

    def test_python_dataclass_kw_only_and_legacy_prefix_lock(self) -> None:
        rel = "sdk/python/falsim/types.py"
        kw_only_ok = (
            "from dataclasses import dataclass\n"
            "@dataclass(kw_only=True)\n"
            "class NewConfig:\n"
            "    alpha: int = 1\n"
        )
        self.assertEqual(check_rules.check_python_dataclasses(rel, kw_only_ok, {})[0], [])

        new_pos_bad = (
            "from dataclasses import dataclass\n"
            "@dataclass\n"
            "class NewConfig:\n"
            "    alpha: int = 1\n"
        )
        v_new, _ = check_rules.check_python_dataclasses(rel, new_pos_bad, {})
        self.assertEqual(len(v_new), 1)
        self.assertEqual(v_new[0].rule, "python-dataclass-kw-only")

        legacy = {f"{rel}:Legacy": ["a", "b"]}
        appended_ok = (
            "from dataclasses import dataclass\n"
            "@dataclass\n"
            "class Legacy:\n"
            "    a: int = 1\n"
            "    b: int = 2\n"
            "    c: int = 3\n"
        )
        self.assertEqual(check_rules.check_python_dataclasses(rel, appended_ok, legacy)[0], [])

        shifted_bad = (
            "from dataclasses import dataclass\n"
            "@dataclass\n"
            "class Legacy:\n"
            "    a: int = 1\n"
            "    inserted: int = 0\n"
            "    b: int = 2\n"
        )
        v_shift, _ = check_rules.check_python_dataclasses(rel, shifted_bad, legacy)
        self.assertEqual(len(v_shift), 1)
        self.assertEqual(v_shift[0].rule, "python-dataclass-kw-only")

    def test_allowlist_ratchet_flags_stale_entry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            allow = root / "allow.json"
            allow.write_text(
                json.dumps({"ts-filename-case": ["ui/src/components/Gone.tsx"]}),
                encoding="utf-8",
            )
            violations = check_rules.run_checks(root=root, allowlist_path=allow)
            self.assertEqual(len(violations), 1)
            self.assertEqual(violations[0].rule, "stale-allowlist")


if __name__ == "__main__":
    unittest.main()
