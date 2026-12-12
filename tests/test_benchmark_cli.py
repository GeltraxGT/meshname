"""Slice C tests: benchmark determinism/schema, CLI, web demo files."""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from meshname.benchmark import main as benchmark_main
from meshname.benchmark import run_benchmark
from meshname.cli import main as cli_main

REPO_ROOT = Path(__file__).resolve().parents[1]
WEB_DIR = REPO_ROOT / "web"

EXPECTED_ROW_KEYS = {
    "size",
    "churn",
    "propagation_rounds",
    "propagation_messages",
    "resolve_hops",
    "resolve_latency_ms",
    "resolve_success_rate",
    "dns_latency_ms",
    "dns_success_rate",
}


def run_cli(argv):
    stdout = io.StringIO()
    stderr = io.StringIO()
    with contextlib.redirect_stdout(stdout), \
            contextlib.redirect_stderr(stderr):
        code = cli_main(argv)
    return code, stdout.getvalue(), stderr.getvalue()


class BenchmarkTests(unittest.TestCase):
    def test_determinism_same_seed_same_rows(self):
        kwargs = dict(sizes=(8, 12), churn=(0.0, 0.3), seed=7, trials=2)
        first = run_benchmark(**kwargs)
        second = run_benchmark(**kwargs)
        self.assertEqual(first["rows"], second["rows"])
        self.assertEqual(first["notes"], second["notes"])

    def test_row_schema_and_ranges(self):
        result = run_benchmark(sizes=(10,), churn=(0.0, 0.5),
                               seed=3, trials=2)
        self.assertEqual(len(result["rows"]), 2)
        for row in result["rows"]:
            self.assertEqual(set(row), EXPECTED_ROW_KEYS)
            self.assertEqual(row["size"], 10)
            self.assertGreaterEqual(row["propagation_rounds"], 0)
            self.assertGreater(row["propagation_messages"], 0)
            self.assertGreaterEqual(row["resolve_hops"], 0)
            self.assertGreaterEqual(row["resolve_latency_ms"], 0)
            self.assertGreaterEqual(row["resolve_success_rate"], 0.0)
            self.assertLessEqual(row["resolve_success_rate"], 1.0)
            # DNS model: 20 ms + Uniform(0, 10) jitter.
            self.assertGreaterEqual(row["dns_latency_ms"], 20.0)
            self.assertLessEqual(row["dns_latency_ms"], 30.0)
        self.assertTrue(result["notes"])
        joined = " ".join(result["notes"]).lower()
        self.assertIn("dns", joined)
        self.assertIn("central", joined)

    def test_dns_success_rate_model(self):
        result = run_benchmark(sizes=(6,), churn=(0.0, 0.1, 0.3, 0.5),
                               seed=11, trials=1)
        by_churn = {row["churn"]: row for row in result["rows"]}
        self.assertEqual(by_churn[0.0]["dns_success_rate"], 1.0)
        self.assertEqual(by_churn[0.1]["dns_success_rate"], 0.9)
        self.assertEqual(by_churn[0.3]["dns_success_rate"], 0.7)
        self.assertEqual(by_churn[0.5]["dns_success_rate"], 0.5)

    def test_mesh_resolves_without_churn(self):
        result = run_benchmark(sizes=(12,), churn=(0.0,), seed=5, trials=2)
        self.assertEqual(result["rows"][0]["resolve_success_rate"], 1.0)

    def test_invalid_arguments_raise(self):
        with self.assertRaises(ValueError):
            run_benchmark(sizes=(0,), churn=(0.0,), trials=1)
        with self.assertRaises(ValueError):
            run_benchmark(sizes=(10,), churn=(1.5,), trials=1)
        with self.assertRaises(ValueError):
            run_benchmark(sizes=(10,), churn=(0.0,), trials=0)

    def test_benchmark_main_quick_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "benchmark.json"
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                code = benchmark_main(
                    ["--quick", "--seed", "9", "--json", str(path)])
            self.assertEqual(code, 0)
            self.assertIn("size", stdout.getvalue())
            data = json.loads(path.read_text(encoding="utf-8"))
            self.assertIn("rows", data)
            self.assertIn("notes", data)
            self.assertTrue(data["rows"])
            for row in data["rows"]:
                self.assertEqual(set(row), EXPECTED_ROW_KEYS)


class CliTests(unittest.TestCase):
    def test_name_exit_zero_and_seed_hidden_by_default(self):
        code, out, _err = run_cli(["name"])
        self.assertEqual(code, 0)
        self.assertIn(".mesh", out)
        self.assertIn("Mesh name:", out)
        self.assertIn("Short name:", out)
        self.assertNotIn("seed", out.lower())

    def test_name_show_seed_opt_in(self):
        code, out, _err = run_cli(["name", "--show-seed"])
        self.assertEqual(code, 0)
        self.assertIn("seed", out.lower())

    def test_bench_quick_exit_zero(self):
        code, out, _err = run_cli(["bench", "--quick", "--seed", "4"])
        self.assertEqual(code, 0)
        self.assertIn("MeshName benchmark", out)
        self.assertIn("dns_ok", out)

    def test_demo_exit_zero(self):
        code, out, _err = run_cli(["demo", "--size", "12", "--seed", "3"])
        self.assertEqual(code, 0)
        self.assertIn("publish", out.lower())
        self.assertIn("resolve", out.lower())
        self.assertIn(".mesh", out)

    def test_usage_errors_exit_two(self):
        for argv in ([], ["bogus"], ["name", "--bogus"],
                     ["demo", "--size", "x"], ["bench", "--json"]):
            code, _out, _err = run_cli(argv)
            self.assertEqual(code, 2, argv)

    def test_help_exit_zero(self):
        code, out, _err = run_cli(["--help"])
        self.assertEqual(code, 0)
        self.assertIn("demo", out)


class WebDemoTests(unittest.TestCase):
    def test_web_files_exist(self):
        for name in ("index.html", "meshname.css", "meshname.js"):
            self.assertTrue((WEB_DIR / name).is_file(), name)

    def test_no_external_resources(self):
        for name in ("index.html", "meshname.css", "meshname.js"):
            text = (WEB_DIR / name).read_text(encoding="utf-8")
            self.assertNotIn("http://", text, name)
            self.assertNotIn("https://", text, name)
            self.assertNotIn("//cdn", text, name)

    def test_honest_header_and_controls(self):
        html = (WEB_DIR / "index.html").read_text(encoding="utf-8")
        self.assertIn(
            "Simulation — programmatic nodes, real gossip rules", html)
        for label in ("Publish", "Resolve", "Kill 30% nodes", "Reset"):
            self.assertIn(label, html)
        self.assertIn("Loading", html)

    def test_reduced_motion_and_benchmark_fallback(self):
        css = (WEB_DIR / "meshname.css").read_text(encoding="utf-8")
        js = (WEB_DIR / "meshname.js").read_text(encoding="utf-8")
        self.assertIn("prefers-reduced-motion", css)
        self.assertIn("prefers-reduced-motion", js)
        self.assertIn("benchmark.json", js)
        self.assertIn("Embedded sample", js)
        self.assertIn("not measured", js)


if __name__ == "__main__":
    unittest.main()
