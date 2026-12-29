import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from traceguard.report import render_html
from traceguard.core import evaluate

class ReportCliTests(unittest.TestCase):
    def test_html_escape(self):
        event = {"seq":1,"type":"tool_call","tool":"<img src=x onerror=alert(1)>","args":{},"call_id":"x"}
        report = evaluate([event,{"seq":2,"type":"run_end"}], {"tools":{}})
        html = render_html(report)
        self.assertNotIn("<img src=x", html)
        self.assertIn("&lt;img", html)

    def test_cli_baseline(self):
        process = subprocess.run([sys.executable,"-m","traceguard","--policy","examples/policy.json","--trace","examples/baseline.jsonl"],capture_output=True,text=True)
        self.assertEqual(process.returncode,0)
        self.assertTrue(json.loads(process.stdout)["passed"])

    def test_cli_failed_trace_and_reports(self):
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp)/"report.json"
            html = Path(temp)/"report.html"
            process = subprocess.run([sys.executable,"-m","traceguard","--policy","examples/policy.json","--trace","examples/candidate.jsonl","--baseline","examples/baseline.jsonl","--output",str(out),"--html",str(html)],capture_output=True,text=True)
            self.assertEqual(process.returncode,1)
            self.assertEqual(json.loads(out.read_text())["candidate"]["errors"],6)
            self.assertIn("Baseline comparison",html.read_text())

    def test_cli_invalid_file(self):
        process = subprocess.run([sys.executable,"-m","traceguard","--policy","examples/policy.json","--trace","does-not-exist.jsonl"],capture_output=True,text=True)
        self.assertEqual(process.returncode,2)
        self.assertIn("traceguard:",process.stderr)
