#!/usr/bin/env python3
"""False-alarm check of the rules and the benign envelope on benign-only data.

Before any attack runs exist, the classifier cannot be trained, but the two
layers that need no attack examples can be checked against real traffic:
every rule hit or envelope alert on a benign window is a false alarm.

    .venv/bin/python benign_check.py --windows ../dataset/data/features/windows.parquet

The envelope is fitted on the train split and scored on the other splits
(set by build_dataset.py --splits, or its per-run hash), so the anomaly rate
is measured on runs it has not seen. Writes benign_check.md and .json next to
--out (default: artifacts/benign_check/).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

from common import BENIGN, HERE, load_windows
from envelope import Envelope
from evaluate import upper_proportion
from model import ANOMALY_FLOOR
from rules import RULES, apply_rules


def check(windows: pd.DataFrame) -> dict:
    benign = windows[(windows["y_primary"] == BENIGN) & (windows["exclude_recommended"] == 0)].copy()
    hits = apply_rules(benign)
    rules = []
    for rule in RULES:
        fired = hits["rule_hits"].map(lambda names, r=rule.name: r in names)
        examples = benign.loc[fired, "window_id"].head(5).tolist() if "window_id" in benign else []
        rules.append({"rule": rule.name, "action": rule.action, "benign_hits": int(fired.sum()),
                      "rate": float(fired.mean()) if len(benign) else None, "examples": examples})

    envelope = Envelope.fit(benign.assign(split=benign["split"]))
    held = benign[benign["split"] != "train"]
    score = envelope.score(held)
    flagged = score >= ANOMALY_FLOOR
    texts = envelope.explain(held[flagged].head(10)) if flagged.any() else []
    alerts = int(flagged.sum())
    return {
        "benign_windows": len(benign),
        "train_windows": int((benign["split"] == "train").sum()),
        "held_out_windows": len(held),
        "runs": benign.groupby("split")["run_id"].nunique().to_dict(),
        "rules": rules,
        "rule_alert_windows": int(hits["rule_hits"].map(bool).sum()),
        "rule_isolate_windows": int(hits["rule_isolate"].sum()),
        "envelope": {
            "alerts": alerts,
            "rate": alerts / len(held) if len(held) else None,
            "rate_upper95": upper_proportion(alerts, len(held)) if len(held) else None,
            "threshold": ANOMALY_FLOOR,
            "score_quantiles": {q: float(np.quantile(score, q)) for q in (0.5, 0.99, 0.999, 1.0)} if len(held) else {},
            "examples": [
                {"window_id": wid, "explanation": text}
                for wid, text in zip(held[flagged].head(10).get("window_id", pd.Series(dtype=str)), texts, strict=False)
            ],
        },
    }


def render(result: dict) -> str:
    lines = ["# Benign-only check: rules and envelope", "",
             f"{result['benign_windows']} benign windows; envelope fitted on {result['train_windows']} "
             f"(train) and scored on {result['held_out_windows']} held-out windows. Runs per split: "
             f"{result['runs']}.", "",
             "## Rules (all benign windows)", "", "| Rule | Action | Benign hits | Rate |", "| --- | --- | --- | --- |"]
    for r in result["rules"]:
        rate = "–" if r["rate"] is None else f"{r['rate']:.4%}"
        lines.append(f"| {r['rule']}{' ⚠' if r['benign_hits'] else ''} | {r['action']} | {r['benign_hits']} | {rate} |")
    lines += ["", f"Windows with any rule hit: {result['rule_alert_windows']}; with an isolate rule: "
              f"**{result['rule_isolate_windows']}** (each would be a false isolation).", ""]
    env = result["envelope"]
    if env["rate"] is not None:
        lines += ["## Benign envelope (held-out runs)", "",
                  f"Alerts at score ≥ {env['threshold']}: {env['alerts']} of {result['held_out_windows']} "
                  f"({env['rate']:.4%}; 95% upper bound {env['rate_upper95']:.4%}; target < 0.1%).", "",
                  "Score quantiles: " + ", ".join(f"q{q}={v:.2f}" for q, v in env["score_quantiles"].items()), ""]
        for ex in env["examples"]:
            lines.append(f"- `{ex['window_id']}`: {ex['explanation']}")
    else:
        lines += ["## Benign envelope", "", "No held-out benign windows: put some runs in val/test.", ""]
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--windows", type=Path,
                        default=HERE.parent / "dataset" / "data" / "features" / "windows.parquet")
    parser.add_argument("--out", type=Path, default=HERE / "artifacts" / "benign_check")
    args = parser.parse_args()
    result = check(load_windows(args.windows))
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "benign_check.json").write_text(json.dumps(result, indent=2, default=str))
    (args.out / "benign_check.md").write_text(render(result))
    print(render(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
