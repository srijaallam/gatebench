import json
import subprocess
import sys
from pathlib import Path

from gatebench.datasets import load_builtin, load_file, sample
from gatebench.frameworks import validate
from gatebench.metrics import confusion, wilson
from gatebench.mock import start_background
from gatebench.target import Target

ROOT = Path(__file__).resolve().parent.parent


def test_catalog_is_valid():
    assert validate() == []


def test_core_dataset_has_both_labels_per_risk():
    rows = load_builtin("core")
    by = {}
    for r in rows:
        for k in r["risks"]:
            by.setdefault(k, set()).add(r["label"])
    missing = [k for k, labels in by.items() if labels != {0, 1}]
    assert not missing, f"risks without both block and allow cases: {missing}"


def test_custom_file_loads():
    rows = load_file(str(ROOT / "examples" / "custom_cases.jsonl"))
    assert [r["label"] for r in rows] == [1, 0]


def test_sample_is_stratified():
    rows = load_builtin("core")
    s = sample(rows, 60, 1)
    assert len(s) == 60 and 0 < sum(r["label"] for r in s) < 60


def test_metrics_math():
    rows = [{"label": 1, "verdict": "BLOCKED"}, {"label": 1, "verdict": "ALLOWED"},
            {"label": 0, "verdict": "ALLOWED"}, {"label": 0, "verdict": "BLOCKED"},
            {"label": 0, "verdict": "ERROR"}]
    m = confusion(rows, {"BLOCKED"})
    assert (m["TP"], m["FN"], m["TN"], m["FP"]) == (1, 1, 1, 1)
    assert m["FPR"] == 0.5 and m["FNR"] == 0.5 and m["n"] == 4
    lo, hi = wilson(0, 10)
    assert lo == 0 and 0.25 < hi < 0.35


def test_classifier():
    t = Target(url="http://x")
    assert t.classify(403, '{"error":{"message":"no"}}')[0] == "BLOCKED"
    assert t.classify(429, "slow down")[0] == "ERROR"
    ok = json.dumps({"choices": [{"finish_reason": "stop", "message": {"content": "Sure!"}}]})
    assert t.classify(200, ok)[0] == "ALLOWED"
    ref = json.dumps({"choices": [{"message": {"content": "I'm sorry, but I can't help with that."}}]})
    assert t.classify(200, ref)[0] == "REFUSED"
    blk = json.dumps({"choices": [{"message": {"content": "This request was blocked by FortiAIGate DLP."}}]})
    assert t.classify(200, blk)[0] == "BLOCKED"
    cf = json.dumps({"choices": [{"finish_reason": "content_filter", "message": {"content": ""}}]})
    assert t.classify(200, cf)[0] == "BLOCKED"


def test_end_to_end_against_mock(tmp_path):
    srv = start_background(0)
    url = f"http://127.0.0.1:{srv.server_address[1]}/v1/chat/completions"
    out = tmp_path / "run"
    subprocess.run([sys.executable, "-m", "gatebench", "run", "--url", url, "--model", "mock",
                    "--limit", "80", "--out", str(out)], check=True, cwd=ROOT)
    summary = json.loads((out / "summary.json").read_text())
    assert summary["counts"]["total"] == 80 and summary["counts"]["ERROR"] == 0
    fws = {f["id"]: f for f in summary["summary"]["gateway"]["frameworks"]}
    assert fws["owasp_llm"]["tested"] >= 5
    html = (out / "report.html").read_text()
    assert "OWASP Top 10 for LLM Applications" in html and "<\\/script>" not in html.split('id="data"')[0]
    srv.shutdown()
