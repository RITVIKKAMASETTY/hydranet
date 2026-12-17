#!/usr/bin/env python3
"""Evaluate rules + model against the acceptance criteria in detection/README.md.

    .venv/bin/python evaluate.py --windows ../dataset/data/features/windows.parquet \\
        --artifacts artifacts/lab

Writes <artifacts>/report/report.md, metrics.json and decisions.parquet.
With --strict, exits 1 if any acceptance criterion fails.

Counting:
- An *incident* is a run of attack windows of one Pod with no gap longer than
  one window. It is detected if any of its windows alerts.
- A *false isolation* is a run of isolating benign windows of one Pod.
- Pod-hours are the observed span of every Pod in the split; the cluster-week
  projection multiplies the per-Pod-hour rate by --cluster-pods x 168.

Every rate also gets a one-sided 95% bound (Clopper-Pearson for proportions,
Poisson for isolation counts). A criterion is PASS only if the bound meets
the target, FAIL if the point estimate misses it, and UNRESOLVED otherwise:
the data agree with the target but are too few to show it.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import lightgbm as lgb
import numpy as np
import pandas as pd
from scipy import stats

from common import BENIGN, HERE, KEYS, load_windows
from envelope import Envelope
from model import Policy, decide
from rules import RULES, apply_rules

CRITERIA = {
    "false_isolations_per_cluster_week": ("<=", 1.0),
    "benign_alert_rate": ("<", 0.001),
    "known_incident_detection": (">=", 0.95),
    "heldout_incident_detection": (">=", 0.80),
    "macro_f1": (">=", 0.85),
    "explained_decisions": (">=", 1.0),
}


def upper_proportion(k: int, n: int) -> float:
    return float(stats.beta.ppf(0.95, k + 1, n - k)) if n else float("nan")


def lower_proportion(k: int, n: int) -> float:
    return float(stats.beta.ppf(0.05, k, n - k + 1)) if n and k else 0.0 if n else float("nan")


def upper_poisson(k: int) -> float:
    return float(stats.chi2.ppf(0.95, 2 * (k + 1)) / 2)


def incident_ids(frame: pd.DataFrame, mask: np.ndarray, window_s: int) -> pd.Series:
    """Contiguous masked windows of one Pod share an id; other rows get -1."""
    rows = frame.loc[mask, KEYS + ["window_start"]].sort_values(KEYS + ["window_start"], kind="stable")
    if rows.empty:
        return pd.Series(-1, index=frame.index)
    new_pod = ~(rows[KEYS] == rows[KEYS].shift()).all(axis=1)
    gap = (rows["window_start"] - rows["window_start"].shift()) > pd.Timedelta(seconds=window_s)
    ids = (new_pod | gap).cumsum()
    out = pd.Series(-1, index=frame.index)
    out.loc[ids.index] = ids
    return out


def pod_hours(frame: pd.DataFrame, window_s: int) -> float:
    if frame.empty:
        return 0.0
    end = frame["window_start"] + pd.Timedelta(seconds=window_s)
    spans = frame.assign(end=end).groupby(KEYS).agg(start=("window_start", "min"), end=("end", "max"))
    return float((spans["end"] - spans["start"]).dt.total_seconds().sum() / 3600)


def f1_table(truth: pd.Series, pred: pd.Series) -> tuple[float, dict]:
    labels = sorted(set(truth) | set(pred), key=lambda c: (c != BENIGN, c))
    table = {}
    for label in labels:
        tp = int(((truth == label) & (pred == label)).sum())
        fp = int(((truth != label) & (pred == label)).sum())
        fn = int(((truth == label) & (pred != label)).sum())
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        table[label] = {"support": int((truth == label).sum()), "precision": round(precision, 4),
                        "recall": round(recall, 4), "f1": round(f1, 4)}
    present = [label for label in labels if table[label]["support"] > 0]
    macro = float(np.mean([table[label]["f1"] for label in present])) if present else float("nan")
    return macro, table


def incident_detection(frame: pd.DataFrame, decisions: pd.DataFrame, window_s: int) -> dict:
    attack = (frame["is_attack"] == 1).to_numpy()
    ids = incident_ids(frame, attack, window_s)
    rows = frame.assign(incident=ids, alert=decisions["alert"], isolate=decisions["isolate"],
                        pred=decisions["pred_class"])
    rows = rows[rows["incident"] >= 0].sort_values(["incident", "window_start"])
    if rows.empty:
        return {"incidents": 0}
    per = rows.groupby("incident").agg(
        y=("y_primary", lambda s: s.mode().iloc[0]), detected=("alert", "any"), isolated=("isolate", "any"),
        start=("window_start", "min"), windows=("alert", "size"))
    first_alert = rows[rows["alert"]].groupby("incident")["window_start"].min()
    per["delay_s"] = (first_alert - per["start"]).dt.total_seconds()
    per["class_correct"] = (rows["alert"] & (rows["pred"] == rows["y_primary"])).groupby(rows["incident"]).any()
    by_class = {}
    for label, group in per.groupby("y"):
        by_class[label] = {"incidents": len(group), "detected": int(group["detected"].sum()),
                           "isolated": int(group["isolated"].sum()),
                           "class_correct": int(group["class_correct"].sum()),
                           "median_delay_s": float(group["delay_s"].median()) if group["detected"].any() else None}
    detected = int(per["detected"].sum())
    return {
        "incidents": len(per),
        "detected": detected,
        "detection_rate": detected / len(per),
        "detection_rate_lower95": lower_proportion(detected, len(per)),
        "isolated": int(per["isolated"].sum()),
        "median_delay_s": float(per["delay_s"].median()) if per["detected"].any() else None,
        "window_recall": float(rows["alert"].mean()),
        "by_class": by_class,
    }


def benign_metrics(frame: pd.DataFrame, decisions: pd.DataFrame, window_s: int, cluster_pods: int) -> dict:
    benign = ((frame["is_attack"] == 0) & (frame["exclude_recommended"] == 0)).to_numpy()
    n = int(benign.sum())
    if n == 0:
        return {"benign_windows": 0}
    isolated = benign & decisions["isolate"].to_numpy()
    false_isolations = int(incident_ids(frame, isolated, window_s).loc[isolated].nunique()) if isolated.any() else 0
    hours = pod_hours(frame[benign], window_s)
    hard = benign & (frame["any_hard_negative"] > 0).to_numpy()
    rate_per_pod_hour = false_isolations / hours if hours else float("nan")
    week = cluster_pods * 168
    alerts = int((benign & decisions["alert"].to_numpy()).sum())
    return {
        "benign_windows": n,
        "benign_alerts": alerts,
        "benign_alert_rate": alerts / n,
        "benign_alert_rate_upper95": upper_proportion(alerts, n),
        "false_isolations": false_isolations,
        "benign_pod_hours": round(hours, 3),
        "false_isolations_per_pod_hour": rate_per_pod_hour,
        "false_isolations_per_cluster_week": rate_per_pod_hour * week if hours else float("nan"),
        "false_isolations_per_cluster_week_upper95": upper_poisson(false_isolations) / hours * week
        if hours else float("nan"),
        "hard_negative_windows": int(hard.sum()),
        "hard_negative_alert_rate": float((hard & decisions["alert"].to_numpy()).sum() / hard.sum())
        if hard.any() else None,
    }


def rule_hits(frame: pd.DataFrame) -> list[dict]:
    hits = apply_rules(frame)["rule_hits"]
    benign = (frame["is_attack"] == 0).to_numpy()
    out = []
    for rule in RULES:
        fired = hits.map(lambda names, r=rule.name: r in names).to_numpy()
        correct = fired & ~benign & (frame["y_primary"] == rule.label).to_numpy()
        out.append({"rule": rule.name, "action": rule.action, "label": rule.label,
                    "benign_hits": int((fired & benign).sum()), "attack_hits": int((fired & ~benign).sum()),
                    "attack_hits_same_class": int(correct.sum())})
    return out


def latency(booster: lgb.Booster | None, frame: pd.DataFrame, policy: Policy, envelope: Envelope | None,
            samples: int = 200) -> dict:
    """Single-window decision time in Python (model + rules), median and p99 in ms."""
    if frame.empty:
        return {}
    rows = frame.sample(min(samples, len(frame)), random_state=0, replace=len(frame) < samples)
    times = []
    for i in range(len(rows)):
        one = rows.iloc[[i]]
        start = time.perf_counter()
        decide(one, booster, policy, envelope)
        times.append((time.perf_counter() - start) * 1000)
    raw = [0.0]
    if booster is not None:
        raw = []
        x = rows[policy.feature_columns].astype(float).to_numpy()
        for i in range(len(rows)):
            start = time.perf_counter()
            booster.predict(x[i:i + 1])
            raw.append((time.perf_counter() - start) * 1000)
    return {"decide_ms_median": float(np.median(times)), "decide_ms_p99": float(np.percentile(times, 99)),
            "predict_ms_median": float(np.median(raw)), "trees": booster.num_trees() if booster else 0}


def _missing(value) -> bool:
    return value is None or (isinstance(value, float) and np.isnan(value))


def check(name: str, value, bound=None) -> str:
    """bound: the one-sided 95% bound in the direction that matters, if any."""
    if _missing(value):
        return "N/A"
    op, limit = CRITERIA[name]
    meets = {"<=": lambda v: v <= limit, "<": lambda v: v < limit, ">=": lambda v: v >= limit}[op]
    if not meets(value):
        return "FAIL"
    if bound is not None and not _missing(bound) and not meets(bound):
        return "UNRESOLVED"
    return "PASS"


def evaluate(windows: pd.DataFrame, booster: lgb.Booster | None, policy: Policy, cluster_pods: int,
             envelope: Envelope | None = None) -> tuple[dict, pd.DataFrame]:
    decisions = decide(windows, booster, policy, envelope)
    metrics: dict = {"policy": {"tau_alert": policy.tau_alert, "tau_isolate": policy.tau_isolate,
                                "tau_anomaly": policy.tau_anomaly,
                                "classes": policy.classes, "calibration": policy.calibration},
                     "splits": {}}
    for split in ("train", "val", "test", "heldout"):
        mask = (windows["split"] == split).to_numpy()
        if not mask.any():
            continue
        frame, dec = windows[mask], decisions[mask]
        entry = {"windows": int(mask.sum()), **benign_metrics(frame, dec, policy.window_s, cluster_pods),
                 "incidents": incident_detection(frame, dec, policy.window_s)}
        keep = (frame["exclude_recommended"] == 0).to_numpy()
        macro, table = f1_table(frame.loc[keep, "y_primary"], dec.loc[keep, "pred_class"])
        entry["macro_f1"] = macro
        entry["per_class"] = table
        alerts = dec["alert"].to_numpy()
        rule_hit = dec["rule_hits"].map(bool)
        anomaly_only = dec["pred_class"] == "anomaly"
        entry["alerts_by_source"] = {"rule": int(rule_hit.sum()),
                                     "model": int((dec["alert"] & ~rule_hit & ~anomaly_only).sum()),
                                     "anomaly_only": int(anomaly_only.sum())}
        entry["explained_decisions"] = float((dec.loc[alerts, "explanation"] != "").mean()) if alerts.any() else None
        metrics["splits"][split] = entry

    test = metrics["splits"].get("test", {})
    heldout = metrics["splits"].get("heldout", {})
    values = {
        "false_isolations_per_cluster_week": (test.get("false_isolations_per_cluster_week"),
                                              test.get("false_isolations_per_cluster_week_upper95")),
        "benign_alert_rate": (test.get("benign_alert_rate"), test.get("benign_alert_rate_upper95")),
        "known_incident_detection": (test.get("incidents", {}).get("detection_rate"),
                                     test.get("incidents", {}).get("detection_rate_lower95")),
        "heldout_incident_detection": (heldout.get("incidents", {}).get("detection_rate"),
                                       heldout.get("incidents", {}).get("detection_rate_lower95")),
        # Macro-F1 over benign alone is trivially 1: not a result without attack windows.
        "macro_f1": (test.get("macro_f1") if test.get("incidents", {}).get("incidents") else None, None),
        "explained_decisions": (test.get("explained_decisions"), None),
    }
    metrics["acceptance"] = {
        name: {"value": value, "bound95": bound, "target": f"{CRITERIA[name][0]} {CRITERIA[name][1]}",
               "status": check(name, value, bound)}
        for name, (value, bound) in values.items()}
    metrics["rules"] = rule_hits(windows)
    metrics["latency"] = latency(booster, windows[windows["split"] == "test"] if "test" in metrics["splits"]
                                 else windows, policy, envelope)
    metrics["cluster_pods"] = cluster_pods
    return metrics, decisions


def _fmt(value) -> str:
    if value is None:
        return "–"
    if isinstance(value, float):
        return "–" if np.isnan(value) else f"{value:.4g}"
    return str(value)


def render(metrics: dict, windows: pd.DataFrame, decisions: pd.DataFrame) -> str:
    lines = ["# HydraNet detection: evaluation report", "",
             f"Thresholds: alert at P(attack) ≥ {metrics['policy']['tau_alert']:.4f}; isolate at "
             f"≥ {metrics['policy']['tau_isolate']:.4f} in 2 consecutive windows, or on an isolate rule. "
             f"Anomaly alert at envelope score ≥ {metrics['policy']['tau_anomaly']:.3f} (never isolates).", ""]
    if "warning" in metrics["policy"]["calibration"]:
        lines += [f"> **Calibration warning:** {metrics['policy']['calibration']['warning']}", ""]

    lines += ["## Acceptance criteria (test split; held-out variants on the heldout split)", "",
              "| Criterion | Value | 95% bound | Target | Status |", "| --- | --- | --- | --- | --- |"]
    for name, row in metrics["acceptance"].items():
        lines.append(f"| {name} | {_fmt(row['value'])} | {_fmt(row['bound95'])} | {row['target']} | "
                     f"**{row['status']}** |")
    lat = metrics["latency"]
    if lat:
        lines.append(f"| decision latency (Python) | {lat['decide_ms_median']:.2f} ms median per window "
                     f"(model alone {lat['predict_ms_median']:.2f} ms, {lat['trees']} trees) | – | "
                     "< 1 ms in Go | INFO: verify after the Go port |")
    lines += ["| decision within 1–2 s | – | – | after window close | INFO: measure in the cluster |", "",
              "UNRESOLVED: the point estimate meets the target but the data are too few to show it at 95% "
              "confidence (for example, zero false alerts in 700 windows bounds the rate only below 0.43%).", ""]

    lines += ["## Per split", "", "| Split | Windows | Benign alert rate | False isolations | Pod-hours | "
              "Incidents | Detected | Isolated | Median delay (s) | Macro-F1 |",
              "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for split, s in metrics["splits"].items():
        inc = s["incidents"]
        lines.append(f"| {split} | {s['windows']} | {_fmt(s.get('benign_alert_rate'))} | "
                     f"{_fmt(s.get('false_isolations'))} | {_fmt(s.get('benign_pod_hours'))} | "
                     f"{inc.get('incidents', 0)} | {_fmt(inc.get('detected'))} | {_fmt(inc.get('isolated'))} | "
                     f"{_fmt(inc.get('median_delay_s'))} | {_fmt(s['macro_f1'])} |")

    for split in ("test", "heldout"):
        s = metrics["splits"].get(split)
        if not s or not s["incidents"].get("by_class"):
            continue
        lines += ["", f"## Incidents by class ({split})", "",
                  "| Class | Incidents | Detected | Isolated | Right class | Median delay (s) |",
                  "| --- | --- | --- | --- | --- | --- |"]
        for label, c in s["incidents"]["by_class"].items():
            lines.append(f"| {label} | {c['incidents']} | {c['detected']} | {c['isolated']} | "
                         f"{c['class_correct']} | {_fmt(c['median_delay_s'])} |")

    if "test" in metrics["splits"]:
        lines += ["", "## Window-level scores (test)", "", "| Class | Support | Precision | Recall | F1 |",
                  "| --- | --- | --- | --- | --- |"]
        for label, c in metrics["splits"]["test"]["per_class"].items():
            lines.append(f"| {label} | {c['support']} | {c['precision']} | {c['recall']} | {c['f1']} |")
        test = windows["split"] == "test"
        confusion = pd.crosstab(windows.loc[test, "y_primary"], decisions.loc[test, "pred_class"])
        lines += ["", "## Confusion matrix (test; rows = truth, columns = decision)", "",
                  "| truth \\ decision | " + " | ".join(confusion.columns) + " |",
                  "| --- |" + " --- |" * len(confusion.columns)]
        for label, row in confusion.iterrows():
            lines.append(f"| {label} | " + " | ".join(str(v) for v in row) + " |")

    lines += ["", "## Rules (all splits)", "", "| Rule | Action | Class | Benign hits | Attack hits | Same class |",
              "| --- | --- | --- | --- | --- | --- |"]
    for r in metrics["rules"]:
        flag = " ⚠" if r["benign_hits"] else ""
        lines.append(f"| {r['rule']}{flag} | {r['action']} | {r['label']} | {r['benign_hits']} | "
                     f"{r['attack_hits']} | {r['attack_hits_same_class']} |")
    lines += ["", "A rule with benign hits (⚠) must be narrowed or demoted from isolate to alert."]

    false_alerts = windows.loc[(windows["is_attack"] == 0) & decisions["alert"] & (windows["split"] != "train")]
    if len(false_alerts):
        lines += ["", "## False alerts outside train (first 20)", "", "| Window | Split | Decision | Explanation |",
                  "| --- | --- | --- | --- |"]
        for idx, row in false_alerts.head(20).iterrows():
            d = decisions.loc[idx]
            action = "isolate" if d["isolate"] else "alert"
            lines.append(f"| {row.get('window_id', idx)} | {row['split']} | {action} {d['pred_class']} | "
                         f"{d['explanation']} |")
    lines += ["", f"Cluster-week projection assumes {metrics['cluster_pods']} Pods (`--cluster-pods`).", ""]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--windows", type=Path,
                        default=HERE.parent / "dataset" / "data" / "features" / "windows.parquet")
    parser.add_argument("--artifacts", type=Path, default=HERE / "artifacts" / "lab")
    parser.add_argument("--out", type=Path, help="default: <artifacts>/report")
    parser.add_argument("--cluster-pods", type=int, default=50)
    parser.add_argument("--strict", action="store_true", help="exit 1 if an acceptance criterion fails")
    args = parser.parse_args()

    windows = load_windows(args.windows).reset_index(drop=True)
    model_file = args.artifacts / "model.txt"
    booster = lgb.Booster(model_file=str(model_file)) if model_file.exists() else None  # None: benign-only
    policy = Policy.load(args.artifacts / "policy.json")
    envelope_path = args.artifacts / "envelope.json"
    envelope = Envelope.load(envelope_path) if envelope_path.exists() else None
    metrics, decisions = evaluate(windows, booster, policy, args.cluster_pods, envelope)

    out = args.out or args.artifacts / "report"
    out.mkdir(parents=True, exist_ok=True)
    (out / "metrics.json").write_text(json.dumps(metrics, indent=2, default=float))
    (out / "report.md").write_text(render(metrics, windows, decisions))
    keep = [c for c in ("window_id", "run_id", "pod", "window_start", "split", "y_primary") if c in windows]
    pd.concat([windows[keep], decisions.drop(columns=["rule_hits"]),
               decisions["rule_hits"].map(list).rename("rule_hits")], axis=1).to_parquet(
        out / "decisions.parquet", index=False)

    for name, row in metrics["acceptance"].items():
        print(f"{row['status']:10}  {name:36} {_fmt(row['value']):>8}  (95% bound {_fmt(row['bound95'])})  "
              f"target {row['target']}")
    print(f"report: {out / 'report.md'}")
    failed = any(row["status"] == "FAIL" for row in metrics["acceptance"].values())
    return 1 if args.strict and failed else 0


if __name__ == "__main__":
    sys.exit(main())
