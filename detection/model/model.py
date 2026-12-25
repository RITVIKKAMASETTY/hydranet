"""Severity per Pod: threshold calibration and the decision policy.

Every event updates its Pod's severity as it arrives:

- an unusual event adds how far its surprise (seqmodel.py) lies above
  ``surprise_floor``, at most ``event_cap``;
- a normal event takes away up to ``decay``. That is little, so that a busy Pod's
  normal events do not hide an attack among them. For the same reason all normal
  events together take away at most ``decay_per_second``;
- a rule hit adds the rule's weight (rules.py), once until the severity is back at 0.

The decision follows from the severity alone, not from how long the behaviour
lasts:

- alert   = a new rule hit, an event with a surprise of tau_event or more, or one
            that raises the severity to tau_alert or more
- isolate = an event that raises the severity to tau_isolate or more, with at
            least one rule hit since the severity was last 0. Unusual behaviour
            alone only alerts: a database's first start or an operator's debug
            session is unusual too.
- class   = the most severe rule label, else "anomaly"
- explanation = the rules and the events that raised the severity

The benign envelope (envelope.py) still counts events per window. It only alerts.

All thresholds come from benign events. No attack data is needed.
"""

from __future__ import annotations

import json
import math
from dataclasses import asdict, dataclass, field
from pathlib import Path

import numpy as np
import pandas as pd

from common import BENIGN, FEATURE_COLUMNS, KEYS
from envelope import Envelope
from rules import BY_NAME, WEAK, apply_rules, most_severe
from seqmodel import SequenceModel

ANOMALY_FLOOR = 1.0  # at least one feature a full benign-max step beyond the envelope
ANOMALY = "anomaly"

NORMAL_SHARE = 0.99  # share of benign events that never raise the severity
EVENT_CAP = 8.0  # the most one event's surprise can add
DECAY = 0.1
DECAY_PER_SECOND = 1.0
MARGIN = 1.25  # tau_isolate over the highest severity in benign data
EVIDENCE = 5  # events kept to explain a decision


@dataclass
class Policy:
    feature_columns: list[str]
    surprise_floor: float
    event_cap: float
    decay: float
    decay_per_second: float
    tau_event: float
    tau_alert: float
    tau_isolate: float
    tau_anomaly: float
    stride_s: int
    window_s: int
    calibration: dict = field(default_factory=dict)

    def save(self, path: Path) -> None:
        path.write_text(json.dumps(asdict(self), indent=2))

    @classmethod
    def load(cls, path: Path) -> Policy:
        return cls(**json.loads(path.read_text()))


@dataclass
class Step:
    """Severity after one event, and what the event changed."""

    severity: float
    raised: bool
    new_hits: list[str]
    hits: list[str]  # every rule hit since the severity was last 0
    evidence: list[int]  # latest events that raised it


def track(surprise: np.ndarray, hits: list[list[str]], times: np.ndarray | None, floor: float,
          cap: float = EVENT_CAP, decay: float = DECAY, decay_per_second: float = DECAY_PER_SECOND,
          ceiling: float = math.inf) -> list[Step]:
    """Severity along one Pod's event stream (podSeverity.add in core/detection).

    ``times`` are in nanoseconds; without them the decay per second is not limited.
    """
    severity, seen, evidence = 0.0, [], []
    allowance = decay_per_second if times is not None else math.inf  # how much may still decay now
    newest = None
    out = []
    for i, value in enumerate(surprise):
        if times is not None:
            now = int(times[i])
            if newest is not None and now > newest:
                allowance = min(decay_per_second, allowance + (now - newest) / 1e9 * decay_per_second)
            newest = now if newest is None else max(newest, now)
        change = min(max(float(value) - floor, -min(decay, allowance)), cap)
        allowance += min(change, 0.0)
        severity = max(0.0, severity + change)
        if severity == 0:
            seen, evidence = [], []
        new = [name for name in hits[i] if name not in seen]
        if new:
            seen = seen + new
            severity += sum(BY_NAME[name].weight for name in new)
        severity = min(severity, ceiling)  # so that a Pod can calm down again
        if change > 0:
            evidence = [*evidence, i][-EVIDENCE:]
        out.append(Step(severity, change > 0 or bool(new), new, seen, evidence))
    return out


def event_times(events: pd.DataFrame) -> np.ndarray:
    """Event times in nanoseconds."""
    return events["ts"].dt.tz_convert(None).to_numpy(dtype="datetime64[ns]").astype(np.int64)


def pod_streams(events: pd.DataFrame) -> list[np.ndarray]:
    """Row numbers of each Pod's events, in time order."""
    rows = events[KEYS].assign(row=np.arange(len(events)), ts=events["ts"].to_numpy())
    return [g["row"].to_numpy() for _, g in rows.sort_values("ts", kind="stable").groupby(KEYS, sort=True)]


def benign_events(events: pd.DataFrame, split: str) -> pd.DataFrame:
    """Events of Pods that were never attacked, without unattributed test activity."""
    attacked = events.groupby(KEYS)["is_attack"].transform("any")
    return events[(events["split"] == split) & ~attacked & ~events["in_attack_window"]].reset_index(drop=True)


def benign_streams(events: pd.DataFrame, split: str) -> list[list[str]]:
    benign = benign_events(events, split)
    return [benign["token"].iloc[rows].tolist() for rows in pod_streams(benign)]


def threshold(scores: np.ndarray, allowed: int) -> float:
    """Lowest threshold that at most ``allowed`` of the scores reach."""
    ordered = np.sort(scores)[::-1]
    return float(np.nextafter(ordered[allowed], np.inf)) if allowed < len(ordered) else 0.0


def severity_thresholds(train: list[tuple], val: list[tuple], target_alert_rate: float) -> tuple[float, float, float, float]:
    """(surprise_floor, tau_event, tau_alert, tau_isolate) from benign (surprise, rule hits, times) streams.

    The severity has no ceiling here, because the ceiling follows from tau_isolate.
    decide() uses 2 * tau_isolate, at least 2 * MARGIN times the highest severity seen
    here, so the ceiling would not have changed any of these streams.
    """
    floor = float(np.quantile(np.concatenate([s for s, *_ in val]), NORMAL_SHARE))
    steps = [[step for stream in part for step in track(*stream, floor)] for part in (train, val)]
    highest = max(step.severity for part in steps for step in part)
    # One very unusual event with a WEAK rule hit must stay below the threshold.
    isolate = max(MARGIN * highest, float(np.nextafter(EVENT_CAP + WEAK, np.inf)))
    # The two ways to alert without a rule share the allowed false alerts.
    allowed = int(target_alert_rate / 2 * len(steps[1]))
    event = threshold(np.concatenate([s for s, *_ in val]), allowed)
    alert = threshold(np.array([step.severity for step in steps[1] if step.raised]), allowed)
    return floor, event, min(max(alert, WEAK), isolate), isolate


def severity_summary(streams: list[tuple[str, tuple]], floor: float) -> dict:
    """Highest severity per benign Pod: quantiles over all Pods and the maximum per workload."""
    peaks = pd.DataFrame([(workload, max(step.severity for step in track(*stream, floor)))
                          for workload, stream in streams], columns=["workload", "peak"])
    return {"pods": len(peaks), **{f"q{q:g}": float(peaks["peak"].quantile(q)) for q in (0.5, 0.9, 0.99)},
            "max": float(peaks["peak"].max()),
            "max_by_workload": {str(w): float(v) for w, v in peaks.groupby("workload")["peak"].max().items()}}


def calibrate(events: pd.DataFrame, windows: pd.DataFrame, model: SequenceModel, envelope: Envelope,
              stride_s: int, window_s: int, target_alert_rate: float = 0.001) -> Policy:
    parts, peaks = [], []
    for split in ("train", "val"):
        benign = benign_events(events, split)
        hits, times = apply_rules(benign), event_times(benign)
        streams = pod_streams(benign)
        surprises = model.surprises([benign["token"].iloc[rows].tolist() for rows in streams])
        parts.append([(s, [hits[i] for i in rows], times[rows]) for s, rows in zip(surprises, streams, strict=True)])
        peaks += [(benign["workload"].iloc[rows[0]], stream) for rows, stream in zip(streams, parts[-1], strict=True)]
    val_windows = benign_windows(windows, "val")
    if not parts[1] or val_windows.empty:
        raise ValueError("no benign validation data to calibrate the thresholds on")
    n = sum(len(s) for s, *_ in parts[1])
    calibration: dict = {"target_alert_rate": target_alert_rate, "benign_val_events": n,
                         "benign_val_windows": len(val_windows)}
    if n < 2 / target_alert_rate:
        calibration["warning"] = (f"only {n} benign validation events: a {target_alert_rate:.1%} "
                                  "alert rate cannot be resolved; the alert thresholds are above every benign event")
    floor, event, alert, isolate = severity_thresholds(*parts, target_alert_rate)
    calibration["benign_severity"] = severity_summary(peaks, floor)
    excess = envelope.score(val_windows)
    return Policy(feature_columns=list(FEATURE_COLUMNS), surprise_floor=floor, event_cap=EVENT_CAP, decay=DECAY,
                  decay_per_second=DECAY_PER_SECOND,
                  tau_event=event, tau_alert=alert, tau_isolate=isolate,
                  tau_anomaly=max(ANOMALY_FLOOR, threshold(excess, int(target_alert_rate * len(excess)))),
                  stride_s=stride_s, window_s=window_s, calibration=calibration)


def benign_windows(windows: pd.DataFrame, split: str) -> pd.DataFrame:
    return windows[(windows["split"] == split) & (windows["y_primary"] == BENIGN)
                   & (windows["exclude_recommended"] == 0)]


def decide(events: pd.DataFrame, model: SequenceModel, policy: Policy) -> pd.DataFrame:
    """One decision per event."""
    tokens = events["token"].tolist()
    hits = apply_rules(events)
    streams, times = pod_streams(events), event_times(events)
    columns: dict[str, list] = {
        "surprise": [0.0] * len(events), "severity": [0.0] * len(events), "rule_hits": [[]] * len(events),
        "alert": [False] * len(events), "isolate": [False] * len(events), "pred_class": [BENIGN] * len(events),
        "explanation": [""] * len(events)}
    for rows, surprise in zip(streams, model.surprises([[tokens[i] for i in r] for r in streams]), strict=True):
        steps = track(surprise, [hits[i] for i in rows], times[rows], policy.surprise_floor, policy.event_cap,
                      policy.decay, policy.decay_per_second, 2 * policy.tau_isolate)
        for i, value, step in zip(rows, surprise, steps, strict=True):
            columns["surprise"][i], columns["severity"][i] = float(value), step.severity
            columns["rule_hits"][i] = step.new_hits
            unusual = step.raised and (step.severity >= policy.tau_alert or value >= policy.tau_event)
            if not (step.new_hits or unusual):
                continue
            columns["alert"][i] = True
            columns["isolate"][i] = bool(step.hits) and step.severity >= policy.tau_isolate
            columns["pred_class"][i] = most_severe(step.hits) if step.hits else ANOMALY
            reasons = ["rules: " + ", ".join(step.hits)] if step.hits else []
            if step.evidence:
                reasons.append("sequence: " + ", ".join(f"{tokens[rows[j]]} ({surprise[j]:.1f})"
                                                        for j in step.evidence))
            columns["explanation"][i] = " | ".join(reasons) + f"; severity={step.severity:.1f}"
    return pd.DataFrame(columns, index=events.index)


def decide_windows(windows: pd.DataFrame, envelope: Envelope, policy: Policy) -> pd.DataFrame:
    """The envelope's alerts, one row per window."""
    score = envelope.score(windows)
    alert = score >= policy.tau_anomaly
    explanation = np.full(len(windows), "", dtype=object)
    flagged = np.flatnonzero(alert)
    for i, text in zip(flagged, envelope.explain(windows.iloc[flagged]), strict=True):
        explanation[i] = f"{text}; score={score[i]:.2f}"
    return pd.DataFrame({"anomaly_score": score, "alert": alert, "explanation": explanation}, index=windows.index)
