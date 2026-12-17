#!/usr/bin/env python3
"""Evaluate rules, sequence model and envelope against the acceptance criteria in detection/README.md.

    .venv/bin/python evaluate.py --data ../dataset/data/features --artifacts artifacts/lab

Writes <artifacts>/report/report.md, metrics.json and decisions.parquet.
With --strict, exits 1 if any acceptance criterion fails.

Counting:
- An *incident* is a run of attack events of one Pod with no gap longer than
  INCIDENT_GAP_S. It is detected (isolated) if any of its events alerts (isolates).
- Benign rates cover the events of Pods that were never attacked. A *false
  isolation* is a run of isolating events of such a Pod.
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
from dataclasses import asdict
from pathlib import Path

import numpy as np
import pandas as pd
from scipy import stats

from common import HERE, KEYS, load_events, load_windows
from envelope import Envelope
from model import Policy, benign_windows, decide, decide_windows
from rules import RULES, apply_rules
from seqmodel import SequenceModel
from stress import stress_test

INCIDENT_GAP_S = 5
CRITERIA = {
    "false_isolations_per_cluster_week": ("<=", 1.0),
    "benign_alert_rate": ("<", 0.001),
    "known_incident_detection": (">=", 0.95),
    "heldout_incident_detection": (">=", 0.80),
    "explained_decisions": (">=", 1.0),
}


def upper_proportion(k: int, n: int) -> float:
    return float(stats.beta.ppf(0.95, k + 1, n - k)) if n else float("nan")


def lower_proportion(k: int, n: int) -> float:
    return float(stats.beta.ppf(0.05, k, n - k + 1)) if n and k else 0.0 if n else float("nan")


def upper_poisson(k: int) -> float:
    return float(stats.chi2.ppf(0.95, 2 * (k + 1)) / 2)


def incident_ids(frame: pd.DataFrame, mask: np.ndarray) -> pd.Series:
    """Masked events of one Pod without a gap over INCIDENT_GAP_S share an id; other rows get -1."""
    rows = frame.loc[mask, [*KEYS, "ts"]].sort_values([*KEYS, "ts"], kind="stable")
    if rows.empty:
        return pd.Series(-1, index=frame.index)
    new_pod = ~(rows[KEYS] == rows[KEYS].shift()).all(axis=1)
    gap = (rows["ts"] - rows["ts"].shift()) > pd.Timedelta(seconds=INCIDENT_GAP_S)
    ids = (new_pod | gap).cumsum()
    out = pd.Series(-1, index=frame.index)
    out.loc[ids.index] = ids
    return out


def pod_hours(events: pd.DataFrame) -> float:
    spans = events.groupby(KEYS)["ts"].agg(["min", "max"])
    return float((spans["max"] - spans["min"]).dt.total_seconds().sum() / 3600)


def incident_detection(events: pd.DataFrame, decisions: pd.DataFrame) -> dict:
    """Detection by the rules and the sequence model; envelope alerts are not counted."""
    ids = incident_ids(events, events["is_attack"].to_numpy(dtype=bool))
    rows = events.assign(incident=ids, alert=decisions["alert"], isolate=decisions["isolate"],
                         pred=decisions["pred_class"])
    rows = rows[rows["incident"] >= 0].sort_values(["incident", "ts"], kind="stable")
    if rows.empty:
        return {"incidents": 0}
    per = rows.groupby("incident").agg(
        y=("label", lambda s: s.mode().iloc[0]), detected=("alert", "any"), isolated=("isolate", "any"),
        start=("ts", "min"))
    for column, name in (("alert", "alert_s"), ("isolate", "isolate_s")):
        first = rows[rows[column]].groupby("incident")["ts"].min()
        per[name] = (first - per["start"]).dt.total_seconds()
    per["class_correct"] = (rows["alert"] & (rows["pred"] == rows["label"])).groupby(rows["incident"]).any()

    def median(group: pd.DataFrame, column: str) -> float | None:
        return float(group[column].median()) if group[column].notna().any() else None

    by_class = {str(label): {"incidents": len(group), "detected": int(group["detected"].sum()),
                             "isolated": int(group["isolated"].sum()),
                             "class_correct": int(group["class_correct"].sum()),
                             "median_alert_s": median(group, "alert_s"), "median_isolate_s": median(group, "isolate_s")}
                for label, group in per.groupby("y")}
    detected = int(per["detected"].sum())
    return {
        "incidents": len(per),
        "detected": detected,
        "detection_rate": detected / len(per),
        "detection_rate_lower95": lower_proportion(detected, len(per)),
        "isolated": int(per["isolated"].sum()),
        "median_alert_s": median(per, "alert_s"),
        "median_isolate_s": median(per, "isolate_s"),
        "by_class": by_class,
    }


def benign_metrics(events: pd.DataFrame, decisions: pd.DataFrame, cluster_pods: int) -> dict:
    """False alerts and isolations, over ``events`` of Pods that were never attacked."""
    n = len(events)
    if n == 0:
        return {"benign_events": 0}
    isolated = decisions["isolate"].to_numpy(dtype=bool)
    false_isolations = int(incident_ids(events, isolated).loc[isolated].nunique()) if isolated.any() else 0
    hours = pod_hours(events)
    hard = events["hard_negative"].to_numpy(dtype=bool)
    rate_per_pod_hour = false_isolations / hours if hours else float("nan")
    week = cluster_pods * 168
    alerts = int(decisions["alert"].sum())
    return {
        "benign_events": n,
        "benign_alerts": alerts,
        "benign_alert_rate": alerts / n,
        "benign_alert_rate_upper95": upper_proportion(alerts, n),
        "highest_benign_severity": float(decisions["severity"].max()),
        "false_isolations": false_isolations,
        "benign_pod_hours": round(hours, 3),
        "false_isolations_per_pod_hour": rate_per_pod_hour,
        "false_isolations_per_cluster_week": rate_per_pod_hour * week if hours else float("nan"),
        "false_isolations_per_cluster_week_upper95": upper_poisson(false_isolations) / hours * week
        if hours else float("nan"),
        "hard_negative_events": int(hard.sum()),
        "hard_negative_alert_rate": float(decisions["alert"].to_numpy()[hard].mean()) if hard.any() else None,
    }


def rule_hits(events: pd.DataFrame) -> list[dict]:
    hits = pd.Series(apply_rules(events), index=events.index)
    attack = events["is_attack"].to_numpy(dtype=bool)
    out = []
    for rule in RULES:
        fired = hits.map(lambda names, r=rule.name: r in names).to_numpy(dtype=bool)
        out.append({"rule": rule.name, "label": rule.label,
                    "benign_hits": int((fired & ~attack).sum()), "attack_hits": int((fired & attack).sum()),
                    "attack_hits_same_class": int((fired & attack & (events["label"] == rule.label)).sum())})
    return out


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


def evaluate(events: pd.DataFrame, windows: pd.DataFrame, model: SequenceModel, policy: Policy, envelope: Envelope,
             cluster_pods: int) -> tuple[dict, pd.DataFrame, pd.DataFrame]:
    decisions = decide(events, model, policy)
    window_decisions = decide_windows(windows, envelope, policy)
    metrics: dict = {"policy": {k: v for k, v in asdict(policy).items() if k != "feature_columns"}, "splits": {}}
    attacked = events.groupby(KEYS)["is_attack"].transform("any")
    clean = ~attacked & ~events["in_attack_window"]
    for split in ("train", "val", "test", "heldout"):
        mask = events["split"] == split
        if not mask.any():
            continue
        dec = decisions[mask]
        entry = {"events": int(mask.sum()), **benign_metrics(events[mask & clean], decisions[mask & clean], cluster_pods),
                 "incidents": incident_detection(events[mask], dec)}
        benign = benign_windows(windows, split)
        entry["envelope"] = {"benign_windows": len(benign),
                             "benign_alerts": int(window_decisions.loc[benign.index, "alert"].sum())}
        alerts = dec["alert"].to_numpy(dtype=bool)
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
        "explained_decisions": (test.get("explained_decisions"), None),
    }
    metrics["acceptance"] = {
        name: {"value": value, "bound95": bound, "target": f"{CRITERIA[name][0]} {CRITERIA[name][1]}",
               "status": check(name, value, bound)}
        for name, (value, bound) in values.items()}
    metrics["rules"] = rule_hits(events)
    metrics["stress"] = stress_test(events, model, policy)
    metrics["cluster_pods"] = cluster_pods
    return metrics, decisions, window_decisions


def _fmt(value) -> str:
    if value is None:
        return "–"
    if isinstance(value, float):
        return "–" if np.isnan(value) else f"{value:.4g}"
    return str(value)


def render(metrics: dict, events: pd.DataFrame, decisions: pd.DataFrame) -> str:
    policy = metrics["policy"]
    lines = ["# HydraNet detection: evaluation report", "",
             f"Alert: a rule hit, an event with surprise ≥ {policy['tau_event']:.2f}, severity ≥ "
             f"{policy['tau_alert']:.2f}, or envelope score ≥ {policy['tau_anomaly']:.2f}. "
             f"Isolate: severity ≥ {policy['tau_isolate']:.2f} with a rule hit. An event raises the severity when its "
             f"surprise is above {policy['surprise_floor']:.2f}.", ""]
    if "warning" in policy["calibration"]:
        lines += [f"> **Calibration warning:** {policy['calibration']['warning']}", ""]

    lines += ["## Acceptance criteria (test split; held-out variants on the heldout split)", "",
              "| Criterion | Value | 95% bound | Target | Status |", "| --- | --- | --- | --- | --- |"]
    for name, row in metrics["acceptance"].items():
        lines.append(f"| {name} | {_fmt(row['value'])} | {_fmt(row['bound95'])} | {row['target']} | "
                     f"**{row['status']}** |")
    lines += ["", "UNRESOLVED: the point estimate meets the target but the data are too few to show it at 95% "
              "confidence (for example, zero false alerts in 700 events bounds the rate only below 0.43%).", ""]

    lines += ["## Per split", "", "Benign columns cover Pods that were never attacked.", "",
              "| Split | Benign events | Alert rate | Highest severity | False isolations | Pod-hours | "
              "Envelope alerts | Incidents | Detected | Isolated | Alert after (s) | Isolation after (s) |",
              "| --- |" + " --- |" * 11]
    for split, s in metrics["splits"].items():
        inc, env = s["incidents"], s["envelope"]
        lines.append(f"| {split} | {s['benign_events']} | {_fmt(s.get('benign_alert_rate'))} | "
                     f"{_fmt(s.get('highest_benign_severity'))} | {_fmt(s.get('false_isolations'))} | "
                     f"{_fmt(s.get('benign_pod_hours'))} | {env['benign_alerts']} of {env['benign_windows']} windows | "
                     f"{inc['incidents']} | {_fmt(inc.get('detected'))} | {_fmt(inc.get('isolated'))} | "
                     f"{_fmt(inc.get('median_alert_s'))} | {_fmt(inc.get('median_isolate_s'))} |")

    for split in ("test", "heldout"):
        s = metrics["splits"].get(split)
        if not s or not s["incidents"].get("by_class"):
            continue
        lines += ["", f"## Incidents by class ({split})", "", "Times are medians from the incident's first event.", "",
                  "| Class | Incidents | Detected | Isolated | Named by a rule | Alert after (s) | Isolation after (s) |",
                  "| --- |" + " --- |" * 6]
        for label, c in s["incidents"]["by_class"].items():
            lines.append(f"| {label} | {c['incidents']} | {c['detected']} | {c['isolated']} | {c['class_correct']} | "
                         f"{_fmt(c['median_alert_s'])} | {_fmt(c['median_isolate_s'])} |")

    if metrics["stress"]:
        lines += ["", "## Stress test (test split, sequence model without rules)", "",
                  "Share of attacks (up to 16 events each) that reach the alert threshold, and the isolation threshold. "
                  "Conditions are explained in `stress.py`. \"Order-free\" scores the same events by frequency alone.",
                  "", "| Events | Count | Alert | Isolation level | Alert, order-free | Alert by class |",
                  "| --- | --- | --- | --- | --- | --- |"]
        for row in metrics["stress"]:
            classes = ", ".join(f"{c} {v:.2f}" for c, v in row["by_class"].items()) if len(row["by_class"]) > 1 else ""
            lines.append(f"| {row['condition']} | {row['count']} | {row['sequence_model']:.4f} | "
                         f"{row['reach_isolation']:.4f} | "
                         f"{row['order_free']:.4f} | {classes} |")

    lines += ["", "## Rules (all splits)", "", "| Rule | Class | Benign hits | Attack hits | Same class |",
              "| --- | --- | --- | --- | --- |"]
    for r in metrics["rules"]:
        flag = " ⚠" if r["benign_hits"] else ""
        lines.append(f"| {r['rule']}{flag} | {r['label']} | {r['benign_hits']} | "
                     f"{r['attack_hits']} | {r['attack_hits_same_class']} |")
    lines += ["", "A rule with benign hits (⚠) must be narrowed."]

    attacked = events.groupby(KEYS)["is_attack"].transform("any")
    false_alerts = events.loc[~attacked & decisions["alert"] & (events["split"] != "train")]
    if len(false_alerts):
        lines += ["", "## False alerts outside train (first 20)", "", "| Pod | Time | Split | Decision | Explanation |",
                  "| --- | --- | --- | --- | --- |"]
        for idx, row in false_alerts.head(20).iterrows():
            d = decisions.loc[idx]
            action = "isolate" if d["isolate"] else "alert"
            lines.append(f"| {row['pod']} | {row['ts']} | {row['split']} | {action} {d['pred_class']} | "
                         f"{d['explanation']} |")
    lines += ["", f"Cluster-week projection assumes {metrics['cluster_pods']} Pods (`--cluster-pods`).", ""]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--data", type=Path, default=HERE.parent / "dataset" / "data" / "features",
                        help="output folder of build_dataset.py")
    parser.add_argument("--artifacts", type=Path, default=HERE / "artifacts" / "lab")
    parser.add_argument("--out", type=Path, help="default: <artifacts>/report")
    parser.add_argument("--cluster-pods", type=int, default=50)
    parser.add_argument("--strict", action="store_true", help="exit 1 if an acceptance criterion fails")
    args = parser.parse_args()

    events = load_events(args.data / "events.parquet")
    windows = load_windows(args.data / "windows.parquet").reset_index(drop=True)
    model = SequenceModel.load(args.artifacts / "model.json")
    policy = Policy.load(args.artifacts / "policy.json")
    envelope = Envelope.load(args.artifacts / "envelope.json")
    metrics, decisions, _ = evaluate(events, windows, model, policy, envelope, args.cluster_pods)

    out = args.out or args.artifacts / "report"
    out.mkdir(parents=True, exist_ok=True)
    (out / "metrics.json").write_text(json.dumps(metrics, indent=2, default=float))
    (out / "report.md").write_text(render(metrics, events, decisions))
    keep = ["run_id", "pod", "ts", "split", "token", "label", "is_attack"]
    pd.concat([events[keep], decisions], axis=1).to_parquet(out / "decisions.parquet", index=False)

    for name, row in metrics["acceptance"].items():
        print(f"{row['status']:10}  {name:36} {_fmt(row['value']):>8}  (95% bound {_fmt(row['bound95'])})  "
              f"target {row['target']}")
    print(f"report: {out / 'report.md'}")
    failed = any(row["status"] == "FAIL" for row in metrics["acceptance"].values())
    return 1 if args.strict and failed else 0


if __name__ == "__main__":
    sys.exit(main())
