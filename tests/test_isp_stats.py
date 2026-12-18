"""Regression tests for single-node 24h Zhejiang 3-ISP quality metrics in template.html."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TEMPLATE_PATH = REPO_ROOT / "template.html"

SCRIPT_BLOCKS_RE = re.compile(r"<script(?:\s+[^>]*)?>(.*?)</script>", re.DOTALL | re.IGNORECASE)


def extract_main_script(html: str) -> str:
    """Return the main inline application <script> body (excluding vault-data JSON)."""
    blocks = [b for b in SCRIPT_BLOCKS_RE.findall(html) if "computeIspQualityStats" in b]
    if len(blocks) != 1:
        raise AssertionError(f"Expected 1 app script containing computeIspQualityStats, found {len(blocks)}")
    return blocks[0]


def extract_function(script_src: str, func_name: str) -> str:
    """Extract a top-level `function <name>(...) { ... }` definition by brace matching."""
    marker = f"function {func_name}("
    start = script_src.find(marker)
    if start == -1:
        raise AssertionError(f"Function {func_name} not found in template.html")
    brace_start = script_src.find("{", start)
    if brace_start == -1:
        raise AssertionError(f"Opening brace for {func_name} not found")
    depth = 0
    in_str: str | None = None
    in_line_comment = False
    in_block_comment = False
    escaped = False
    idx = brace_start
    n = len(script_src)
    while idx < n:
        ch = script_src[idx]
        nxt = script_src[idx + 1] if idx + 1 < n else ""
        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
            idx += 1
            continue
        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                idx += 2
                continue
            idx += 1
            continue
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_str:
                in_str = None
            idx += 1
            continue
        if ch == "/" and nxt == "/":
            in_line_comment = True
            idx += 2
            continue
        if ch == "/" and nxt == "*":
            in_block_comment = True
            idx += 2
            continue
        if ch in ('"', "'", "`"):
            in_str = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return script_src[start : idx + 1]
        idx += 1
    raise AssertionError(f"Unclosed braces in function {func_name}")


@unittest.skipUnless(shutil.which("node"), "node is required to evaluate template.html JS helpers")
class TestIspQualityStats(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.html = TEMPLATE_PATH.read_text(encoding="utf-8")
        cls.script = extract_main_script(cls.html)
        fn_names = [
            "isValidMs",
            "isValidLoss",
            "isValidTs",
            "getCstSecondsOfDay",
            "fmtCstHM",
            "isEveningPeakTs",
            "calcPercentile",
            "computeIspQualityStats",
            "computeCompareQualityRows",
            "findBestMetricWinners",
            "sortCompareQualityRows",
        ]
        cls.helper_bundle = "\n\n".join(extract_function(cls.script, name) for name in fn_names)

    def _run_node(self, expr_js: str) -> object:
        program = f"""
{self.helper_bundle}
const out = (() => {{
{expr_js}
}})();
process.stdout.write(JSON.stringify(out));
"""
        proc = subprocess.run(
            ["node", "-e", program],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise AssertionError(f"Node execution failed:\nSTDERR: {proc.stderr}\nSTDOUT: {proc.stdout}")
        return json.loads(proc.stdout)

    def test_template_script_passes_node_syntax_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            js_file = Path(tmpdir) / "app.js"
            js_file.write_text(self.script, encoding="utf-8")
            proc = subprocess.run(["node", "--check", str(js_file)], capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, f"Syntax check failed:\n{proc.stderr}")

    def test_template_contains_digvps_headers_and_dark_theme_peak_token(self) -> None:
        for required in [
            'id="singleStatsBlock"',
            'id="singleStatsBody"',
            "<th>线路 · ICMP</th>",
            "丢包趋势",
            "丢包率",
            "平均延迟",
            "P50",
            "P95",
            "晚高峰 P95",
            "波动",
            "高延迟占比",
            "--peak-band:",
            "singleStatsBody",
            "drawEveningPeakBands",
        ]:
            self.assertIn(required, self.html, f"Missing required template marker: {required}")
        self.assertGreaterEqual(self.html.count("--peak-band:"), 3, "Expected --peak-band in light, dark, and prefers-color-scheme")

    def test_beijing_evening_peak_boundaries_utc8(self) -> None:
        # 2026-12-17 00:00:00 UTC+8 == 2026-12-16 16:00:00 UTC == 1797436800
        base_cst_midnight = 1797436800
        res = self._run_node(
            f"""
            const base = {base_cst_midnight};
            return {{
              before: isEveningPeakTs(base + 19 * 3600 + 59 * 60 + 59),
              start: isEveningPeakTs(base + 20 * 3600),
              middle: isEveningPeakTs(base + 21 * 3600 + 30 * 60),
              lastSec: isEveningPeakTs(base + 22 * 3600 + 59 * 60 + 59),
              end: isEveningPeakTs(base + 23 * 3600),
              invalid: isEveningPeakTs(null),
            }};
            """
        )
        self.assertEqual(
            res,
            {"before": False, "start": True, "middle": True, "lastSec": True, "end": False, "invalid": False},
        )

    def test_outlier_spike_does_not_explode_mad_jitter_and_marks_high_latency(self) -> None:
        base_cst_midnight = 1797436800
        history = []
        # 19 normal off-peak points around 135ms + 1 massive 1900ms spike + 5 evening peak points around 150ms
        for i in range(19):
            history.append({"ts": base_cst_midnight + (10 * 3600) + i * 300, "ct": {"avg_ms": 135.0 + (i % 3) * 0.2, "loss_pct": 0.0}})
        history.append({"ts": base_cst_midnight + (12 * 3600), "ct": {"avg_ms": 1900.0, "loss_pct": 20.0}})
        for i in range(5):
            history.append({"ts": base_cst_midnight + (20 * 3600) + i * 300, "ct": {"avg_ms": 148.0 + i * 2.0, "loss_pct": 0.0}})

        res = self._run_node(f"return computeIspQualityStats({json.dumps(history)}, 'ct');")
        assert isinstance(res, dict)
        self.assertEqual(res["sampleCount"], 25)
        self.assertEqual(res["validCount"], 25)
        self.assertEqual(res["peakCount"], 5)
        self.assertAlmostEqual(res["lossRate"], 20.0 / 25.0, places=5)
        self.assertEqual(res["lossPoints"], 1)
        self.assertEqual(res["maxLoss"], 20.0)
        # MAD jitter remains tiny despite the 1900ms spike
        self.assertLess(res["jitter"], 1.0)
        # P50 stays near 135.4ms; peakP95 near 155.6ms
        self.assertAlmostEqual(res["p50"], 135.4, delta=0.5)
        self.assertAlmostEqual(res["peakP95"], 155.6, delta=0.5)
        # Only the 1900ms point exceeds max(p50+20, p50*1.2) => 1/25 = 4.0%
        self.assertAlmostEqual(res["highLatencyPct"], 4.0, places=3)

    def test_all_timeout_and_empty_histories_handled_cleanly(self) -> None:
        base_cst_midnight = 1797436800
        all_timeout = [
            {"ts": base_cst_midnight + 20 * 3600 + i * 300, "cm": {"avg_ms": None, "loss_pct": 100.0}}
            for i in range(4)
        ]
        res = self._run_node(
            f"""
            return {{
              timeout: computeIspQualityStats({json.dumps(all_timeout)}, 'cm'),
              empty: computeIspQualityStats([], 'ct'),
              missingIsp: computeIspQualityStats({json.dumps(all_timeout)}, 'cu'),
            }};
            """
        )
        assert isinstance(res, dict)
        self.assertEqual(res["timeout"]["lossRate"], 100.0)
        self.assertEqual(res["timeout"]["validCount"], 0)
        self.assertIsNone(res["timeout"]["avgMs"])
        self.assertIsNone(res["timeout"]["p50"])
        self.assertIsNone(res["timeout"]["peakP95"])
        self.assertIsNone(res["timeout"]["jitter"])
        self.assertIsNone(res["timeout"]["highLatencyPct"])
        self.assertEqual(res["empty"]["sampleCount"], 0)
        self.assertIsNone(res["empty"]["lossRate"])
        self.assertEqual(res["missingIsp"]["sampleCount"], 0)

    def test_single_point_even_percentile_zero_ms_and_malformed_inputs(self) -> None:
        base_cst_midnight = 1797436800
        res = self._run_node(
            f"""
            const base = {base_cst_midnight};
            const oneOffPeak = [{{ ts: base + 10 * 3600, ct: {{ avg_ms: 0, loss_pct: 0 }} }}];
            const onePeak = [{{ ts: base + 21 * 3600, ct: {{ avg_ms: 142.5, loss_pct: 0 }} }}];
            const malformed = [
              {{ ts: -10, ct: {{ avg_ms: 100, loss_pct: 0 }} }},
              {{ ts: base + 11 * 3600, ct: {{ avg_ms: NaN, loss_pct: Infinity }} }},
              {{ ts: base + 11 * 3600 + 300, ct: {{ avg_ms: -5, loss_pct: 120 }} }},
              {{ ts: base + 11 * 3600 + 600, ct: {{ avg_ms: "130", loss_pct: "0" }} }},
              {{ ts: base + 11 * 3600 + 900, ct: {{ avg_ms: 120, loss_pct: 0 }} }},
              {{ ts: base + 11 * 3600 + 1200, ct: {{ avg_ms: 140, loss_pct: 0 }} }},
            ];
            return {{
              oneOffPeak: computeIspQualityStats(oneOffPeak, "ct"),
              onePeak: computeIspQualityStats(onePeak, "ct"),
              malformed: computeIspQualityStats(malformed, "ct"),
              evenP50: calcPercentile([10, 20, 30, 40], 0.5),
              evenP95: calcPercentile([10, 20, 30, 40], 0.95),
              cstFmt: fmtCstHM(base + 20 * 3600 + 5 * 60),
            }};
            """
        )
        assert isinstance(res, dict)
        self.assertEqual(res["oneOffPeak"]["avgMs"], 0)
        self.assertEqual(res["oneOffPeak"]["p50"], 0)
        self.assertEqual(res["oneOffPeak"]["jitter"], 0)
        self.assertIsNone(res["oneOffPeak"]["peakP95"])
        self.assertEqual(res["onePeak"]["peakP95"], 142.5)
        self.assertEqual(res["malformed"]["sampleCount"], 2)
        self.assertEqual(res["malformed"]["avgMs"], 130)
        self.assertEqual(res["evenP50"], 25)
        self.assertAlmostEqual(res["evenP95"], 38.5, places=5)
        self.assertEqual(res["cstFmt"], "20:05")

    def test_lock_portal_clears_single_stats_block(self) -> None:
        lock_fn = extract_function(self.script, "lockPortal")
        for token in ["singleStatsBody", "singleStatsTitle", "singleStatsMeta", "singleStatsBlock", "zontHostStrip", "dmitHostStrip", "activeCompareMode"]:
            self.assertIn(token, lock_fn, f"lockPortal() must reset {token}")

    def test_compare_quality_rows_winners_and_sorting(self) -> None:
        base_cst_midnight = 1797436800
        res = self._run_node(
            f"""
            const base = {base_cst_midnight};
            const nodesMap = {{
              zont: {{
                history: [
                  {{ ts: base + 10 * 3600, ct: {{ avg_ms: 135, loss_pct: 0 }} }},
                  {{ ts: base + 21 * 3600, ct: {{ avg_ms: 140, loss_pct: 0 }} }},
                ]
              }},
              dmit: {{
                history: [
                  {{ ts: base + 10 * 3600, ct: {{ avg_ms: 140, loss_pct: 0 }} }},
                  {{ ts: base + 21 * 3600, ct: {{ avg_ms: 145, loss_pct: 0 }} }},
                ]
              }},
              panstar: {{
                history: [
                  {{ ts: base + 10 * 3600, ct: {{ avg_ms: 190, loss_pct: 10 }} }},
                  {{ ts: base + 21 * 3600, ct: {{ avg_ms: 210, loss_pct: 0 }} }},
                ]
              }},
              emptyNode: {{ history: [] }}
            }};
            const rows = computeCompareQualityRows(nodesMap, ["panstar", "dmit", "emptyNode", "zont"], "ct");
            const keys = ["lossRate", "avgMs", "p50", "p95", "peakP95", "jitter", "highLatencyPct"];
            const winners = findBestMetricWinners(rows, keys);
            const singleWinners = findBestMetricWinners(rows.slice(0, 1), keys);
            const sortedAsc = sortCompareQualityRows(rows, "peakP95", "asc").map((r) => r.nid);
            const sortedDesc = sortCompareQualityRows(rows, "peakP95", "desc").map((r) => r.nid);
            return {{ winners, singleWinners, sortedAsc, sortedDesc }};
            """
        )
        assert isinstance(res, dict)
        self.assertEqual(res["winners"]["lossRate"], ["dmit", "zont"])
        self.assertEqual(res["winners"]["avgMs"], ["zont"])
        self.assertEqual(res["winners"]["peakP95"], ["zont"])
        self.assertEqual(res["singleWinners"], {})
        self.assertEqual(res["sortedAsc"], ["zont", "dmit", "panstar", "emptyNode"])
        self.assertEqual(res["sortedDesc"], ["panstar", "dmit", "zont", "emptyNode"])

    def test_zont_card_not_overwritten_and_compare_controls_present(self) -> None:
        for required in [
            'id="compareModeBar"',
            'data-compare-mode="ct"',
            'data-compare-mode="cu"',
            'data-compare-mode="cm"',
            'data-compare-mode="live"',
            'id="compareHead"',
            "800 GiB 双向",
            "znHost.mem_used_pct",
        ]:
            self.assertIn(required, self.html, f"Missing expected marker: {required}")
        self.assertNotIn("1 TiB 占位", self.html, "Stale Zont 1 TiB placeholder text must be removed")
        # Ensure DMIT section does not contain stray zontMainEl overwrite
        dmit_idx = self.script.index("// DMIT Pro US read-only card")
        dmit_if_idx = self.script.index("if (dmitMainEl)", dmit_idx)
        between = self.script[dmit_idx:dmit_if_idx]
        self.assertNotIn("zontMainEl", between, "Stray zontMainEl overwrite under DMIT comment must stay removed")


if __name__ == "__main__":
    unittest.main()
