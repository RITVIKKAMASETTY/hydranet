"""Does the sequence model detect attacks, or the way they were recorded?

The lab attacks ran in Pods of their own, driven by a few tools. A detector can
score well on them by recognising those Pods or tools. This module replays the
test attacks under harder conditions, always after a stretch of normal events:

- alone:          the attack's events, without those of the tools that drove it
- in backend:     the same after normal backend events, as if the attack ran
                  inside the application Pod
- in busy backend: with BUSY normal events between every two attack events
- familiar only:  as "in backend", but only events whose type also occurs in
                  benign training data, so only their order is odd

The streams carry no times, so the decay per second is not limited (model.py track).
Rules are left out, so the numbers are the sequence model's own. Each condition
is also scored without the GRU, by token frequency alone ("order-free"). Where
that does as well, the order of events added nothing.

The mixing is synthetic. It does not replace attacks recorded inside real
application Pods.
"""

from __future__ import annotations

import re

import numpy as np
import pandas as pd

from model import Policy, benign_streams, pod_streams, severity_thresholds, track
from seqmodel import UNK, SequenceModel

HOST = "backend"
LEAD_IN = 50  # normal events before the attack
BUSY = 10
ATTACK_EVENTS = 16  # longer attacks are cut into several
TOOL_EVENT = re.compile(r":(?:sleep|seq|event-generator|falco-[^:]*):")


def splice(attack: list[str], host: list[str], between: int) -> list[str]:
    """Attack events after LEAD_IN host events, with ``between`` host events before each further one."""
    out, rest = list(host[:LEAD_IN]), host[LEAD_IN:]
    for i, event in enumerate(attack):
        if i and between:
            start = (i - 1) * between
            out += [rest[(start + j) % len(rest)] for j in range(between)]
        out.append(event)
    return out


def order_free(model: SequenceModel, streams: list[list[str]]) -> list[np.ndarray]:
    return [np.array([-model.unigram[model.index.get(t, UNK)] for t in s]) for s in streams]


def _peaks(surprises: list[np.ndarray], floor: float) -> np.ndarray:
    return np.array([max((step.severity for step in track(s, [[]] * len(s), None, floor)), default=0.0) for s in surprises])


def _alerts(surprises: list[np.ndarray], floor: float, tau_event: float, tau_alert: float) -> np.ndarray:
    highest = np.array([s.max(initial=0.0) for s in surprises])
    return (_peaks(surprises, floor) >= tau_alert) | (highest >= tau_event)


def stress_test(events: pd.DataFrame, model: SequenceModel, policy: Policy, seed: int = 0) -> list[dict]:
    """Share of attacks that reach the alert and the isolation threshold."""
    test = events[events["split"] == "test"].reset_index(drop=True)
    attacks = []
    for rows in pod_streams(test):
        pod = test.iloc[rows]
        pod = pod[pod["is_attack"] & ~pod["token"].str.contains(TOOL_EVENT)]
        for i in range(0, len(pod), ATTACK_EVENTS):
            piece = pod.iloc[i:i + ATTACK_EVENTS]
            attacks.append((piece["label"].mode().iloc[0], piece["token"].tolist()))
    host_rows = test["workload"] == HOST
    hosts = [s for s in benign_streams(test[host_rows], "test") if len(s) >= 2 * LEAD_IN] if host_rows.any() else []
    if not attacks or not hosts:
        return []

    rng = np.random.default_rng(seed)

    def stretch(length: int) -> list[str]:
        host = hosts[rng.integers(len(hosts))]
        start = int(rng.integers(0, len(host) - 2 * LEAD_IN + 1))
        return host[start:start + length]

    familiar = [(label, [t for t in tokens if t in model.index]) for label, tokens in attacks]
    conditions = [
        ("attack: alone", attacks),
        (f"attack: in {HOST}", [(c, splice(t, stretch(200), 0)) for c, t in attacks]),
        (f"attack: in busy {HOST}", [(c, splice(t, stretch(200), BUSY)) for c, t in attacks]),
        (f"attack: in {HOST}, familiar only", [(c, splice(t, stretch(200), 0)) for c, t in familiar]),
    ]
    free = [[(s, [[]] * len(s), None) for s in order_free(model, benign_streams(events, split))] for split in ("train", "val")]
    free_floor, free_event, free_alert, _ = severity_thresholds(*free, policy.calibration["target_alert_rate"])
    out = []
    for name, rows in conditions:
        labels = np.array([label for label, _ in rows])
        streams = [tokens for _, tokens in rows]
        surprises = model.surprises(streams)
        flagged = _alerts(surprises, policy.surprise_floor, policy.tau_event, policy.tau_alert)
        isolating = _peaks(surprises, policy.surprise_floor) >= policy.tau_isolate
        out.append({"condition": name, "count": len(rows), "sequence_model": float(flagged.mean()),
                    "reach_isolation": float(isolating.mean()),
                    "order_free": float(_alerts(order_free(model, streams), free_floor, free_event, free_alert).mean()),
                    "by_class": {str(c): float(flagged[labels == c].mean()) for c in np.unique(labels)}})
    return out
