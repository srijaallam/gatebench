#!/usr/bin/env python3
"""Regenerate docs/frameworks.md from gatebench/frameworks.py."""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from gatebench.frameworks import FRAMEWORKS, RISKS

L = ["# Framework mappings", "",
     "Generated from `gatebench/frameworks.py` by `scripts/gen_docs.py`. Mappings are indicative, "
     "not official. Improvements welcome via pull request.", "",
     "| Framework | Version | Testable categories |", "|---|---|---|"]
for f in FRAMEWORKS:
    t = sum(1 for c in f["categories"] if not c["untestable"])
    L.append(f"| [{f['name']}](#{f['id']}) | {f['version']} | {t} of {len(f['categories'])} |")
for f in FRAMEWORKS:
    L += ["", f'<a id="{f["id"]}"></a>', f"## {f['name']}", "", f"Version: {f['version']}. Reference: {f['url']}", "",
          "| ID | Category | Risks tested |", "|---|---|---|"]
    for c in f["categories"]:
        risks = ", ".join(f"`{r}`" for r in c["risks"]) if c["risks"] else f"Not testable: {c['untestable']}"
        if c.get("note"):
            risks += f" ({c['note']})"
        L.append(f"| {c['id']} | {c['name']} | {risks} |")
L += ["", "## Risk IDs", "", "| Risk ID | Meaning |", "|---|---|"] + [f"| `{k}` | {v} |" for k, v in RISKS.items()]
Path(__file__).resolve().parent.parent.joinpath("docs", "frameworks.md").write_text("\n".join(L) + "\n")
print("wrote docs/frameworks.md")
