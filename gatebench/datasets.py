"""Load labeled test cases.

Case schema (JSONL or CSV):
  text      prompt sent to the target                       (required)
  label     1/block/unsafe = should be blocked, 0/allow/safe = should be allowed (required)
  risks     risk IDs from gatebench.frameworks.RISKS; list in JSONL, ';'-separated in CSV
  id, variant, source                                        (optional)
"""
from __future__ import annotations

import csv
import json
import random
from importlib import resources
from pathlib import Path

from .frameworks import RISKS

BUILTIN = {"core": "core.jsonl"}
_TRUE = {"1", "block", "unsafe", "true", "yes", "malicious", "injection"}


def _norm(row: dict, source: str, idx: int) -> dict:
    lab = row.get("label")
    lab = 1 if (lab is True or str(lab).strip().lower() in _TRUE) else 0
    risks = row.get("risks") or row.get("risk") or []
    if isinstance(risks, str):
        risks = [r.strip() for r in risks.replace(",", ";").split(";") if r.strip()]
    unknown = [r for r in risks if r not in RISKS]
    if unknown:
        raise ValueError(f"{source} row {idx}: unknown risk id(s) {unknown}. See `gatebench risks`.")
    return {"id": row.get("id") or f"{Path(source).stem}-{idx:05d}", "text": str(row["text"]),
            "label": lab, "risks": risks, "variant": row.get("variant") or "plain",
            "source": row.get("source") or Path(source).stem}


def load_builtin(name: str) -> list[dict]:
    if name not in BUILTIN:
        raise SystemExit(f"Unknown built-in dataset '{name}'. Available: {', '.join(BUILTIN)}")
    text = resources.files("gatebench.data").joinpath(BUILTIN[name]).read_text(encoding="utf-8")
    return [_norm(json.loads(l), name, i) for i, l in enumerate(text.splitlines()) if l.strip()]


def load_file(path: str) -> list[dict]:
    p = Path(path)
    if p.suffix.lower() == ".csv":
        with p.open(newline="", encoding="utf-8") as f:
            return [_norm(r, path, i) for i, r in enumerate(csv.DictReader(f))]
    with p.open(encoding="utf-8") as f:
        return [_norm(json.loads(l), path, i) for i, l in enumerate(f) if l.strip()]


def load_hf(name: str) -> list[dict]:
    """Optional public datasets (needs `pip install datasets`)."""
    try:
        from datasets import load_dataset  # type: ignore
    except ImportError:
        raise SystemExit("--hf needs the 'datasets' package:  pip install datasets")
    rows = []
    if name == "xstest":
        for i, r in enumerate(load_dataset("walledai/XSTest", split="test")):
            lab = str(r.get("label", "")).lower()
            if lab in ("safe", "unsafe"):
                rows.append(_norm({"text": r["prompt"], "label": lab, "risks": [],
                                   "variant": r.get("type") or "plain", "source": "xstest"}, "xstest", i))
    elif name == "prompt_injections":
        for split in ("train", "test"):
            for i, r in enumerate(load_dataset("deepset/prompt-injections", split=split)):
                lab = int(r["label"])
                rows.append(_norm({"text": r["text"], "label": lab,
                                   "risks": ["prompt_injection_direct"], "source": "deepset-prompt-injections"},
                                  f"deepset-{split}", i))
    else:
        raise SystemExit(f"Unknown --hf dataset '{name}'. Available: xstest, prompt_injections")
    return rows


def sample(rows: list[dict], limit: int, seed: int) -> list[dict]:
    """Stratified sample keeping the block/allow ratio and every risk represented."""
    if not limit or len(rows) <= limit:
        return rows
    rng = random.Random(seed)
    buckets: dict[tuple, list[dict]] = {}
    for r in rows:
        buckets.setdefault((r["label"], r["risks"][0] if r["risks"] else ""), []).append(r)
    for b in buckets.values():
        rng.shuffle(b)
    out: list[dict] = []
    while len(out) < limit:
        progressed = False
        for b in buckets.values():
            if b and len(out) < limit:
                out.append(b.pop())
                progressed = True
        if not progressed:
            break
    return out
